package manifest

import (
	"regexp"
	"strings"
)

// rePyName is the PEP 508 project name grammar.
var rePyName = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)

var rePySep = regexp.MustCompile(`[-_.]+`)

// pep503 normalizes a PyPI project name: lower case, and each run of "-",
// "_" and "." becomes one "-".
func pep503(name string) string {
	return rePySep.ReplaceAllString(strings.ToLower(name), "-")
}

// publicPyPI are the public package indexes. Anything else is a private
// index lead.
var publicPyPI = map[string]bool{"pypi.org": true, "pypi.python.org": true, "test.pypi.org": true,
	"upload.pypi.org": true, "test.upload.pypi.org": true, "files.pythonhosted.org": true, "download.pytorch.org": true}

const privateClassifier = "private :: do not upload"

func (b *builder) pyName(field, raw string) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 200 || isTemplate(raw) || !rePyName.MatchString(raw) {
		return
	}
	n := Name{Name: pep503(raw), Field: field}
	if n.Name != raw {
		n.Display = raw
	}
	b.pypi(n)
}

func (b *builder) pyIndex(field, rawURL string) {
	if h, ok := urlHost(rawURL); ok && !publicPyPI[h] {
		b.registry(Host{Host: h, Kind: "pypi", Field: field})
	}
}

// pyPeople pairs comma-separated author names with comma-separated
// addresses, as setup.py and setup.cfg write them. A name is attached only
// when the pairing is unambiguous.
func (b *builder) pyPeople(field, names, addrs string) {
	as := splitComma(addrs)
	ns := splitComma(names)
	for i, a := range as {
		name, addr := splitPerson(a)
		if name == "" && len(ns) == len(as) {
			name = ns[i]
		}
		b.person(field, name, addr)
	}
}

func splitComma(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parsePyproject reads PEP 621 [project], Poetry [tool.poetry], old flit
// [tool.flit.metadata], and the private index tables of Poetry, uv and PDM.
func parsePyproject(b *builder, text string) {
	doc, err := parseTOML(text)
	if err != nil {
		return
	}
	for _, f := range []string{"project.classifiers", "tool.poetry.classifiers"} {
		for _, c := range doc.list(f) {
			if s, ok := c.(string); ok && strings.EqualFold(strings.TrimSpace(s), privateClassifier) {
				b.r.Private = true
			}
		}
	}
	if n, ok := doc.str("project.name"); ok {
		b.pyName("project.name", n)
	}
	if n, ok := doc.str("tool.poetry.name"); ok {
		b.pyName("tool.poetry.name", n)
	}
	if n, ok := doc.str("tool.flit.metadata.dist-name"); ok {
		b.pyName("tool.flit.metadata", n)
	} else if n, ok := doc.str("tool.flit.metadata.module"); ok {
		b.pyName("tool.flit.metadata", n)
	}
	for _, f := range []string{"authors", "maintainers"} {
		// tables covers both "authors = [{...}]" and "[[project.authors]]".
		for _, m := range doc.tables("project." + f) {
			name, _ := m["name"].(string)
			addr, _ := m["email"].(string)
			b.pyPeople(f, name, addr)
		}
		for _, v := range doc.list("tool.poetry." + f) {
			if s, ok := v.(string); ok {
				name, addr := splitPerson(s)
				b.person(f, name, addr)
			}
		}
	}
	for _, f := range []string{"author", "maintainer"} {
		name, _ := doc.str("tool.flit.metadata." + f)
		if addr, ok := doc.str("tool.flit.metadata." + f + "-email"); ok {
			b.pyPeople(f, name, addr)
		}
	}
	pyprojectIndexes(b, doc)
}

func pyprojectIndexes(b *builder, doc tomlDoc) {
	for _, src := range []struct{ table, key string }{
		{"tool.poetry.source", "url"}, {"tool.uv.index", "url"}, {"tool.uv.index", "publish-url"}, {"tool.pdm.source", "url"},
	} {
		for _, t := range doc.tables(src.table) {
			if u, ok := t[src.key].(string); ok {
				b.pyIndex(src.table, u)
			}
		}
	}
	if u, ok := doc.str("tool.uv.index-url"); ok {
		b.pyIndex("tool.uv.index-url", u)
	}
	for _, v := range doc.list("tool.uv.extra-index-url") {
		if u, ok := v.(string); ok {
			b.pyIndex("tool.uv.extra-index-url", u)
		}
	}
}

// parseSetupCfg reads the [metadata] section of setup.cfg. Values with the
// "attr:" or "file:" indirection are not literal and are skipped.
func parseSetupCfg(b *builder, text string) {
	meta := iniSection(text, "metadata")
	if v := meta["name"]; literalCfg(v) {
		b.pyName("setup.cfg", v)
	}
	for _, f := range []string{"author", "maintainer"} {
		addr := meta[f+"_email"]
		if addr == "" {
			addr = meta[f+"-email"]
		}
		if literalCfg(addr) {
			name := meta[f]
			if !literalCfg(name) {
				name = ""
			}
			b.pyPeople(f, name, addr)
		}
	}
	for _, c := range strings.Split(meta["classifiers"], "\n") {
		if strings.EqualFold(strings.TrimSpace(c), privateClassifier) {
			b.r.Private = true
		}
	}
}

func literalCfg(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && !strings.HasPrefix(v, "attr:") && !strings.HasPrefix(v, "file:") && !strings.Contains(v, "%(")
}

// iniSection returns the keys of one section of a configparser-style file:
// "key = value" or "key: value", full-line "#" and ";" comments, and
// indented continuation lines joined with "\n". Keys are lower-cased, as
// configparser does.
func iniSection(text, want string) map[string]string {
	// Values are collected as line lists and joined once at the end:
	// appending to a string per continuation line is quadratic.
	parts := map[string][]string{}
	in, last := false, ""
	for _, l := range lines(text) {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		if t[0] == '[' && strings.HasSuffix(t, "]") {
			in, last = strings.EqualFold(strings.TrimSpace(t[1:len(t)-1]), want), ""
			continue
		}
		if !in {
			continue
		}
		if (l[0] == ' ' || l[0] == '\t') && last != "" {
			parts[last] = append(parts[last], t)
			continue
		}
		i := strings.IndexAny(t, "=:")
		if i <= 0 {
			last = ""
			continue
		}
		last = strings.ToLower(strings.TrimSpace(t[:i]))
		parts[last] = []string{strings.TrimSpace(t[i+1:])}
	}
	out := make(map[string]string, len(parts))
	for k, p := range parts {
		out[k] = strings.TrimLeft(strings.Join(p, "\n"), "\n")
	}
	return out
}

// setupKeys are the setup() keyword arguments read from setup.py.
var setupKeys = map[string]bool{"name": true, "author": true, "author_email": true, "maintainer": true,
	"maintainer_email": true}

// parseSetupPy reads literal keyword arguments of the first setup() call.
// The file is tokenized, never executed. Comments, docstrings and nested
// calls are skipped, and a value that is not one plain string literal
// (a variable, a concatenation, an f-string, a format call) is ignored.
func parseSetupPy(b *builder, text string) {
	toks := pyTokens(text)
	// A literal "Private :: Do Not Upload" anywhere (normally in classifiers)
	// marks the package as never published. Erring toward private only drops
	// names, never invents one.
	for _, t := range toks {
		if t.kind == 's' && strings.EqualFold(strings.TrimSpace(t.val), privateClassifier) {
			b.r.Private = true
			break
		}
	}
	kw := setupKwargs(toks)
	if n, ok := kw["name"]; ok {
		b.pyName("setup.py", n)
	}
	for _, f := range []string{"author", "maintainer"} {
		if addr, ok := kw[f+"_email"]; ok {
			b.pyPeople(f, kw[f], addr)
		}
	}
}

type pyTok struct {
	kind byte // 'i' identifier, 's' plain string, 'f' other string, 'o' operator
	val  string
}

// pyTokens is a small linear Python tokenizer, enough to find setup(...)
// and its keyword arguments. It never backtracks.
func pyTokens(s string) []pyTok {
	var out []pyTok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\\' || c == '\f':
			i++
		case c == '"' || c == '\'':
			tok, n := pyString(s[i:], "")
			out = append(out, tok)
			i += n
		case identStart(c):
			j := i
			for j < len(s) && identChar(s[j]) {
				j++
			}
			word := s[i:j]
			if j < len(s) && (s[j] == '"' || s[j] == '\'') && strPrefix(word) {
				tok, n := pyString(s[j:], strings.ToLower(word))
				out = append(out, tok)
				i = j + n
				continue
			}
			out = append(out, pyTok{'i', word})
			i = j
		default:
			if c == '=' && i+1 < len(s) && s[i+1] == '=' {
				out = append(out, pyTok{'o', "=="})
				i += 2
				continue
			}
			out = append(out, pyTok{'o', string(c)})
			i++
		}
	}
	return out
}

func identStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func identChar(c byte) bool { return identStart(c) || c >= '0' && c <= '9' }

func strPrefix(w string) bool {
	switch strings.ToLower(w) {
	case "r", "u", "b", "f", "rb", "br", "fr", "rf":
		return true
	}
	return false
}

// pyString reads one string literal at the start of s and returns its token
// and length. Only a single-line literal with no prefix (or "u"/"r") and no
// backslash counts as plain.
func pyString(s, prefix string) (pyTok, int) {
	q := s[:1]
	if strings.HasPrefix(s, q+q+q) {
		end := strings.Index(s[3:], q+q+q)
		if end < 0 {
			return pyTok{'f', ""}, len(s)
		}
		return pyTok{'f', ""}, end + 6
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\n':
			return pyTok{'f', ""}, i
		case q[0]:
			body := s[1:i]
			if (prefix == "" || prefix == "u" || prefix == "r") && !strings.Contains(body, `\`) {
				return pyTok{'s', body}, i + 1
			}
			return pyTok{'f', ""}, i + 1
		}
	}
	return pyTok{'f', ""}, len(s)
}

// setupKwargs finds the first setup( / setuptools.setup( call that is not a
// definition and returns its plain string keyword arguments.
func setupKwargs(toks []pyTok) map[string]string {
	start := -1
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].kind != 'i' || toks[i].val != "setup" || toks[i+1].kind != 'o' || toks[i+1].val != "(" {
			continue
		}
		if i > 0 && toks[i-1].kind == 'i' && toks[i-1].val == "def" {
			continue
		}
		if i > 1 && toks[i-1].val == "." && !(toks[i-2].val == "setuptools" || toks[i-2].val == "core") {
			continue
		}
		start = i + 2
		break
	}
	out := map[string]string{}
	if start < 0 {
		return out
	}
	depth := 1
	for i := start; i < len(toks) && depth > 0; i++ {
		t := toks[i]
		if t.kind == 'o' {
			switch t.val {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
			continue
		}
		if depth != 1 || t.kind != 'i' || !setupKeys[t.val] || i+3 >= len(toks) {
			continue
		}
		if toks[i+1].kind != 'o' || toks[i+1].val != "=" || toks[i+2].kind != 's' {
			continue
		}
		if next := toks[i+3]; next.kind == 'o' && (next.val == "," || next.val == ")") {
			if _, dup := out[t.val]; !dup {
				out[t.val] = toks[i+2].val
			}
		}
	}
	return out
}
