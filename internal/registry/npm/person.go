package npm

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// Person is a people field entry. author, contributors and old maintainers
// lists may hold an object {name, email, url} or the string form
// "Name <email> (url)". Maintainers in the registry use {name, email} where
// name is the npm username.
type Person struct {
	Name  string
	Email string
	URL   string
}

// UnmarshalJSON accepts both forms. Any other shape decodes to an empty Person.
func (p *Person) UnmarshalJSON(b []byte) error {
	*p = Person{}
	if s, ok := jsonString(b); ok {
		*p = ParsePerson(s)
		return nil
	}
	var o struct {
		Name     registry.Text `json:"name"`
		Username registry.Text `json:"username"`
		Email    registry.Text `json:"email"`
		Mail     registry.Text `json:"mail"`
		URL      registry.Text `json:"url"`
		Web      registry.Text `json:"web"`
	}
	if !isObject(b) || json.Unmarshal(b, &o) != nil {
		return nil
	}
	*p = Person{
		Name:  strings.TrimSpace(string(first(o.Name, o.Username))),
		Email: strings.TrimSpace(string(first(o.Email, o.Mail))),
		URL:   strings.TrimSpace(string(first(o.URL, o.Web))),
	}
	return nil
}

func first(a, b registry.Text) registry.Text {
	if a != "" {
		return a
	}
	return b
}

// People is a list of Person. It also accepts null, a single object or a
// single string, which old documents contain.
type People []Person

// UnmarshalJSON implements json.Unmarshaler.
func (ps *People) UnmarshalJSON(b []byte) error {
	*ps = nil
	var arr []json.RawMessage
	if json.Unmarshal(b, &arr) != nil {
		var p Person
		_ = p.UnmarshalJSON(b)
		if p != (Person{}) {
			*ps = People{p}
		}
		return nil
	}
	for _, raw := range arr {
		var p Person
		_ = p.UnmarshalJSON(raw)
		if p != (Person{}) {
			*ps = append(*ps, p)
		}
	}
	return nil
}

// maxPersonLen bounds the string form. Real entries are a few dozen bytes.
const maxPersonLen = 1024

// ParsePerson reads npm's person string "Name <email> (url)". Every part is
// optional. The email is kept only when it looks like an address, and the
// caller still runs it through the shared address normalizer.
func ParsePerson(s string) Person {
	if len(s) > maxPersonLen {
		s = s[:maxPersonLen]
	}
	var p Person
	name := s
	if i := strings.IndexByte(s, '<'); i >= 0 {
		name = s[:i]
		if j := strings.IndexByte(s[i+1:], '>'); j >= 0 {
			p.Email = s[i+1 : i+1+j]
		}
	}
	if i := strings.IndexByte(s, '('); i >= 0 {
		if i < len(name) {
			name = name[:i]
		}
		if j := strings.IndexByte(s[i+1:], ')'); j >= 0 {
			p.URL = s[i+1 : i+1+j]
		}
	}
	name = strings.TrimSpace(name)
	p.Email = strings.TrimSpace(p.Email)
	p.URL = strings.TrimSpace(p.URL)
	if p.Email == "" && looksLikeEmail(name) {
		// A bare "a@b.c" is an address, not a name.
		p.Email, name = name, ""
	}
	if !looksLikeEmail(p.Email) {
		p.Email = ""
	}
	if strings.ContainsAny(p.URL, "<>() \t") {
		p.URL = ""
	}
	p.Name = cleanName(name)
	return p
}

func looksLikeEmail(s string) bool {
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at == len(s)-1 || !strings.Contains(s[at:], ".") || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == '<' || r == '>' || r == '(' || r == ')' || r == ',' || !unicode.IsPrint(r)
	})
}

func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '<' || r == '>' || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
