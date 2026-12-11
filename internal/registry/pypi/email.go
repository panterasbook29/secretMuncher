package pypi

import (
	"regexp"
	"strings"
	"unicode"
)

// Address is one address pulled from a free-text email field.
type Address struct {
	Name  string
	Email string
	// Field is "author_email" or "maintainer_email".
	Field string
}

// maxEmailField bounds the scanned text. Real fields are under 1 KB.
const maxEmailField = 4096

// emailRe finds addresses in free text. The TLD must be letters, so version
// strings and decorators do not match.
var emailRe = regexp.MustCompile(`[A-Za-z0-9._%+'-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}`)

// placeholderDomains are reserved or template domains. Addresses at them name
// nobody.
var placeholderDomains = map[string]bool{
	"example.com": true, "example.org": true, "example.net": true, "localhost": true,
	"yourdomain.com": true, "your-domain.com": true, "mydomain.com": true, "domain.com": true,
	"domain.tld": true, "company.com": true, "yourcompany.com": true,
}

// placeholderTLDs are the RFC 2606 reserved names. ".local" is not here: an
// internal company domain is a useful lead.
var placeholderTLDs = []string{".example", ".invalid", ".test", ".localhost"}

// placeholderLocals are template local parts ("your.email@...").
var placeholderLocals = map[string]bool{
	"your.email": true, "youremail": true, "your-email": true, "your_email": true,
	"your.name": true, "yourname": true,
}

// ExtractAddresses pulls addresses out of an author_email or maintainer_email
// value. The four shapes seen on PyPI are "Name <a@b.c>", a comma list of
// those, a bare address, and an address followed by unrelated text. Entries
// split on commas and semicolons outside quotes and angle brackets, so
// "Doe, Jane" <j@d.c> keeps its name. Placeholders are dropped. Addresses
// keep their case. The caller runs them through the shared normalizer.
func ExtractAddresses(s string) []Address {
	if len(s) > maxEmailField {
		s = s[:maxEmailField]
	}
	var out []Address
	seen := map[string]bool{}
	for _, entry := range splitEntries(s) {
		for i, m := range emailRe.FindAllStringIndex(entry, -1) {
			email := strings.Trim(entry[m[0]:m[1]], ".'-")
			if !plausible(email) || seen[strings.ToLower(email)] {
				continue
			}
			seen[strings.ToLower(email)] = true
			a := Address{Email: email}
			if i == 0 {
				a.Name = nameBefore(entry, m[0])
			}
			out = append(out, a)
		}
	}
	return out
}

// splitEntries splits on "," and ";" that are not inside quotes or <...>.
func splitEntries(s string) []string {
	var out []string
	var quote rune
	angle := false
	start := 0
	for i, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"':
			quote = r
		case r == '<':
			angle = true
		case r == '>':
			angle = false
		case (r == ',' || r == ';') && !angle:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// nameBefore is the display name: the text before "<" when the address sits
// in angle brackets, without quotes.
func nameBefore(entry string, at int) string {
	pre := strings.TrimRightFunc(entry[:at], unicode.IsSpace)
	if !strings.HasSuffix(pre, "<") {
		return ""
	}
	pre = strings.TrimSuffix(pre, "<")
	pre = strings.Map(func(r rune) rune {
		if r == '"' || r == '<' || r == '>' || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, pre)
	name := strings.Join(strings.Fields(pre), " ")
	if len(name) > 200 {
		return ""
	}
	return name
}

func plausible(email string) bool {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") || len(email) > 254 || len(local) > 64 {
		return false
	}
	domain = strings.ToLower(domain)
	if placeholderDomains[domain] || placeholderLocals[strings.ToLower(local)] {
		return false
	}
	for _, t := range placeholderTLDs {
		if strings.HasSuffix(domain, t) {
			return false
		}
	}
	// RFC 2606 reserves the example second-level names with every subdomain.
	for _, d := range []string{".example.com", ".example.org", ".example.net"} {
		if strings.HasSuffix(domain, d) {
			return false
		}
	}
	return true
}
