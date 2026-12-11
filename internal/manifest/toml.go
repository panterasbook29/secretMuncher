package manifest

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A minimal TOML reader for pyproject.toml. It understands tables, arrays of
// tables, dotted and quoted keys, the four string forms, arrays and inline
// tables. Numbers, booleans and dates are skipped as opaque scalars. Any
// syntax it does not understand, a duplicate key or nesting deeper than
// tomlMaxDepth fails the whole document: an unknown shape yields nothing.

const tomlMaxDepth = 32

var errTOML = errors.New("toml: unsupported syntax")

// tomlScalar stands for a number, boolean or date. Its text is not needed.
type tomlScalar struct{}

// tomlTable is one [table] or one [[array table]] instance. kv keys are the
// dotted key relative to the table.
type tomlTable struct {
	name  string
	array bool
	kv    map[string]any
}

type tomlDoc []*tomlTable

// get returns a value by its full dotted name ("project.name"), looking in
// the plain tables only.
func (d tomlDoc) get(full string) (any, bool) {
	for _, t := range d {
		if t.array {
			continue
		}
		key := full
		if t.name != "" {
			if !strings.HasPrefix(full, t.name+".") {
				continue
			}
			key = full[len(t.name)+1:]
		}
		if v, ok := t.kv[key]; ok {
			return v, true
		}
	}
	return nil, false
}

func (d tomlDoc) str(full string) (string, bool) {
	v, _ := d.get(full)
	s, ok := v.(string)
	return s, ok
}

func (d tomlDoc) list(full string) []any {
	v, _ := d.get(full)
	l, _ := v.([]any)
	return l
}

// tables returns every instance of an array of tables, plus an array of
// inline tables written as a plain key ("source = [{...}]").
func (d tomlDoc) tables(name string) []map[string]any {
	var out []map[string]any
	for _, t := range d {
		if t.array && t.name == name {
			out = append(out, t.kv)
		}
	}
	for _, v := range d.list(name) {
		if m, ok := v.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

type tomlParser struct {
	s   string
	pos int
}

func parseTOML(s string) (tomlDoc, error) {
	p := &tomlParser{s: s}
	root := &tomlTable{kv: map[string]any{}}
	doc := tomlDoc{root}
	cur := root
	headers := map[string]bool{}
	for {
		p.skipBlank()
		if p.eof() {
			return doc, nil
		}
		switch {
		case strings.HasPrefix(p.s[p.pos:], "[["):
			p.pos += 2
			name, err := p.header("]]")
			if err != nil {
				return nil, err
			}
			cur = &tomlTable{name: name, array: true, kv: map[string]any{}}
			doc = append(doc, cur)
		case p.s[p.pos] == '[':
			p.pos++
			name, err := p.header("]")
			if err != nil {
				return nil, err
			}
			if headers[name] {
				return nil, errTOML
			}
			headers[name] = true
			cur = &tomlTable{name: name, kv: map[string]any{}}
			doc = append(doc, cur)
		default:
			if err := p.keyValue(cur.kv, 0); err != nil {
				return nil, err
			}
		}
		if err := p.endLine(); err != nil {
			return nil, err
		}
	}
}

func (p *tomlParser) eof() bool { return p.pos >= len(p.s) }

func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.pos]
}

func (p *tomlParser) skipSpace() {
	for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *tomlParser) skipComment() {
	if p.peek() == '#' {
		for !p.eof() && p.s[p.pos] != '\n' {
			p.pos++
		}
	}
}

// skipBlank skips whitespace, newlines and comments.
func (p *tomlParser) skipBlank() {
	for {
		p.skipSpace()
		p.skipComment()
		switch p.peek() {
		case '\n':
			p.pos++
		case '\r':
			if !strings.HasPrefix(p.s[p.pos:], "\r\n") {
				return
			}
			p.pos += 2
		default:
			return
		}
	}
}

func (p *tomlParser) endLine() error {
	p.skipSpace()
	p.skipComment()
	switch {
	case p.eof():
	case p.s[p.pos] == '\n':
		p.pos++
	case strings.HasPrefix(p.s[p.pos:], "\r\n"):
		p.pos += 2
	default:
		return errTOML
	}
	return nil
}

func (p *tomlParser) header(close string) (string, error) {
	p.skipSpace()
	parts, err := p.key()
	if err != nil {
		return "", err
	}
	p.skipSpace()
	if !strings.HasPrefix(p.s[p.pos:], close) {
		return "", errTOML
	}
	p.pos += len(close)
	return strings.Join(parts, "."), nil
}

// key reads a dotted key of bare and quoted parts.
func (p *tomlParser) key() ([]string, error) {
	var parts []string
	for {
		p.skipSpace()
		var part string
		switch c := p.peek(); {
		case c == '"':
			s, err := p.basicString()
			if err != nil {
				return nil, err
			}
			part = s
		case c == '\'':
			s, err := p.literalString()
			if err != nil {
				return nil, err
			}
			part = s
		default:
			start := p.pos
			for !p.eof() && bareKeyChar(p.s[p.pos]) {
				p.pos++
			}
			if p.pos == start {
				return nil, errTOML
			}
			part = p.s[start:p.pos]
		}
		parts = append(parts, part)
		p.skipSpace()
		if p.peek() != '.' {
			return parts, nil
		}
		p.pos++
	}
}

func bareKeyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *tomlParser) keyValue(kv map[string]any, depth int) error {
	parts, err := p.key()
	if err != nil {
		return err
	}
	p.skipSpace()
	if p.peek() != '=' {
		return errTOML
	}
	p.pos++
	p.skipSpace()
	v, err := p.value(depth)
	if err != nil {
		return err
	}
	k := strings.Join(parts, ".")
	if _, dup := kv[k]; dup {
		return errTOML
	}
	kv[k] = v
	return nil
}

func (p *tomlParser) value(depth int) (any, error) {
	if depth > tomlMaxDepth {
		return nil, errTOML
	}
	rest := p.s[p.pos:]
	switch {
	case strings.HasPrefix(rest, `"""`):
		return p.multiline(`"""`, true)
	case strings.HasPrefix(rest, "'''"):
		return p.multiline("'''", false)
	case p.peek() == '"':
		return p.basicString()
	case p.peek() == '\'':
		return p.literalString()
	case p.peek() == '[':
		return p.array(depth)
	case p.peek() == '{':
		return p.inlineTable(depth)
	}
	return p.scalar()
}

// scalar consumes a number, boolean or date up to a delimiter.
func (p *tomlParser) scalar() (any, error) {
	start := p.pos
	for !p.eof() && !strings.ContainsRune(",]}#\r\n", rune(p.s[p.pos])) {
		c := p.s[p.pos]
		if !(bareKeyChar(c) || c == '.' || c == ':' || c == '+' || c == ' ') {
			return nil, errTOML
		}
		p.pos++
	}
	if strings.TrimSpace(p.s[start:p.pos]) == "" {
		return nil, errTOML
	}
	return tomlScalar{}, nil
}

func (p *tomlParser) basicString() (string, error) {
	p.pos++ // opening quote
	var sb strings.Builder
	for !p.eof() {
		c := p.s[p.pos]
		switch {
		case c == '"':
			p.pos++
			return sb.String(), nil
		case c == '\n':
			return "", errTOML
		case c == '\\':
			if err := p.escape(&sb); err != nil {
				return "", err
			}
		default:
			sb.WriteByte(c)
			p.pos++
		}
	}
	return "", errTOML
}

func (p *tomlParser) escape(sb *strings.Builder) error {
	p.pos++ // backslash
	if p.eof() {
		return errTOML
	}
	c := p.s[p.pos]
	p.pos++
	switch c {
	case 'b':
		sb.WriteByte('\b')
	case 't':
		sb.WriteByte('\t')
	case 'n':
		sb.WriteByte('\n')
	case 'f':
		sb.WriteByte('\f')
	case 'r':
		sb.WriteByte('\r')
	case 'e':
		sb.WriteByte(0x1b)
	case '"', '\\':
		sb.WriteByte(c)
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.pos+n > len(p.s) {
			return errTOML
		}
		v, err := strconv.ParseUint(p.s[p.pos:p.pos+n], 16, 32)
		if err != nil || !utf8.ValidRune(rune(v)) {
			return errTOML
		}
		sb.WriteRune(rune(v))
		p.pos += n
	default:
		return errTOML
	}
	return nil
}

func (p *tomlParser) literalString() (string, error) {
	p.pos++
	end := strings.IndexAny(p.s[p.pos:], "'\n")
	if end < 0 || p.s[p.pos+end] != '\'' {
		return "", errTOML
	}
	s := p.s[p.pos : p.pos+end]
	p.pos += end + 1
	return s, nil
}

// multiline skips a multi-line basic or literal string. Its content is returned raw: no
// field this package reads is ever written that way.
func (p *tomlParser) multiline(delim string, escapes bool) (any, error) {
	p.pos += 3
	start := p.pos
	for !p.eof() {
		if escapes && p.s[p.pos] == '\\' {
			p.pos += 2
			continue
		}
		if strings.HasPrefix(p.s[p.pos:], delim) {
			s := p.s[start:p.pos]
			p.pos += 3
			// Up to two more quote characters belong to the content.
			for i := 0; i < 2 && p.peek() == delim[0]; i++ {
				p.pos++
			}
			return s, nil
		}
		p.pos++
	}
	return nil, errTOML
}

func (p *tomlParser) array(depth int) (any, error) {
	p.pos++
	out := []any{}
	for {
		p.skipBlank()
		if p.peek() == ']' {
			p.pos++
			return out, nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipBlank()
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
		default:
			return nil, errTOML
		}
	}
}

func (p *tomlParser) inlineTable(depth int) (any, error) {
	p.pos++
	out := map[string]any{}
	for {
		p.skipBlank()
		if p.peek() == '}' {
			p.pos++
			return out, nil
		}
		if err := p.keyValue(out, depth+1); err != nil {
			return nil, err
		}
		p.skipBlank()
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
		default:
			return nil, errTOML
		}
	}
}
