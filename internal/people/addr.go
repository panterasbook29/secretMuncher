package people

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// addrTrim are the wrappers seen around addresses in commit metadata,
// manifests and web pages: ASCII and typographic quotes, angle brackets,
// parentheses, and a trailing comma or semicolon.
const addrTrim = " \t\r\n\"'`<>()[],;\u201c\u201d\u2018\u2019\u00ab\u00bb\u2039\u203a\u300c\u300d"

// addrInner are wrappers that never belong inside one address. An apostrophe
// does (o'brien@example.com), so it is only trimmed at the ends.
const addrInner = "\"<>()[],;\u201c\u201d\u00ab\u00bb\u2039\u203a\u300c\u300d"

// maxAddrLen is the longest address SMTP allows (RFC 5321 path limit).
const maxAddrLen = 254

// NormAddr normalizes an email address the same way wherever one is read
// (commit authors, commit search, manifests): wrappers trimmed, lower case.
// ok is false for something that is not one address: no single '@', an empty
// local part or host, whitespace, control characters or a wrapper left inside.
// Machine-local hosts (root@kali) are valid here. IsUnroutableHost judges them.
func NormAddr(s string) (addr string, ok bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	a := strings.ToLower(strings.Trim(s, addrTrim))
	if a == "" || len(a) > maxAddrLen || strings.Count(a, "@") != 1 {
		return "", false
	}
	local, host, _ := strings.Cut(a, "@")
	if local == "" || host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", false
	}
	for _, r := range a {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(addrInner, r) {
			return "", false
		}
	}
	return a, true
}
