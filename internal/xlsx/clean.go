package xlsx

import (
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxCellChars is Excel's limit on the characters in one cell, counted in
// UTF-16 code units.
const MaxCellChars = 32767

// TruncMarker ends a cell that was cut at MaxCellChars, so a reader can see
// that text is missing.
const TruncMarker = " [truncated]"

// maxSheetName is Excel's limit on a sheet name, in UTF-16 code units.
const maxSheetName = 31

// maxURL is the longest hyperlink address Excel accepts.
const maxURL = 2079

// xmlChar reports whether XML 1.0 allows r in a document.
func xmlChar(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

// units is the number of UTF-16 code units r takes, which is how Excel
// counts characters.
func units(r rune) int {
	if r >= 0x10000 {
		return 2
	}
	return 1
}

// Clean makes a string safe for a cell: invalid UTF-8 becomes U+FFFD and
// characters XML 1.0 forbids are dropped. Text still longer than
// MaxCellChars is cut so that the result, TruncMarker included, fits in
// MaxCellChars (one unit short when a surrogate pair straddles the cut).
// It returns the text and whether it was cut.
func Clean(s string) (string, bool) {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\ufffd")
	}
	total, valid := 0, true
	for _, r := range s {
		if !xmlChar(r) {
			valid = false
			continue
		}
		total += units(r)
	}
	if valid && total <= MaxCellChars {
		return s, false // the common case: nothing to change
	}
	limit, cut := MaxCellChars, total > MaxCellChars
	if cut {
		limit -= len(TruncMarker)
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if !xmlChar(r) {
			continue
		}
		if n+units(r) > limit {
			break
		}
		n += units(r)
		b.WriteRune(r)
	}
	if cut {
		b.WriteString(TruncMarker)
	}
	return b.String(), cut
}

// formulaLike reports text that a spreadsheet would treat as a formula when
// a user edits or retypes it. Such cells get the quotePrefix style. They are
// never formulas in the file itself: every text cell is an inline string.
func formulaLike(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsAny(s[:1], "\t\r\n") {
		return true
	}
	t := strings.TrimLeft(s, " \t\r\n")
	if t == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(t)
	return strings.ContainsRune("=+-@＝＋－＠", r)
}

// truncUnits cuts s to at most n UTF-16 units without splitting a character.
func truncUnits(s string, n int) string {
	used := 0
	for i, r := range s {
		if used+units(r) > n {
			return s[:i]
		}
		used += units(r)
	}
	return s
}

// sheetName applies Excel's rules to a sheet name: XML-safe characters,
// none of []:*?/\, no apostrophe at either end, at most 31 characters, not
// the reserved name History, and unique without regard to case. used holds
// the lower-cased names taken so far and is updated.
func sheetName(name string, used map[string]bool) string {
	n, _ := Clean(name)
	n = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`[]:*?/\`, r) {
			return '_'
		}
		if r < 0x20 {
			return ' '
		}
		return r
	}, n)
	n = trimName(truncUnits(trimName(n), maxSheetName))
	if n == "" {
		n = "Sheet"
	}
	base := n
	for i := 2; used[strings.ToLower(n)]; i++ {
		suf := " (" + strconv.Itoa(i) + ")"
		n = trimName(truncUnits(base, maxSheetName-len(suf))) + suf
	}
	used[strings.ToLower(n)] = true
	return n
}

// trimName drops what Excel refuses or hides at the ends of a sheet name.
func trimName(s string) string {
	return strings.Trim(s, "' ")
}

// reservedSheetNames are names Excel refuses for a user sheet.
var reservedSheetNames = []string{"history"}

// linkTarget returns the address to store for a hyperlink, or false when the
// link must be written as plain text. Only absolute http and https URLs with
// a host and without user information are links. Control characters,
// whitespace, backslashes and non-ASCII hosts are refused rather than
// repaired, so a crafted value cannot point a link at another host.
func linkTarget(u string) (string, bool) {
	if u == "" || len(u) > maxURL || !utf8.ValidString(u) {
		return "", false
	}
	for i := 0; i < len(u); i++ {
		if c := u[i]; c <= ' ' || c == 0x7f || c == '\\' {
			return "", false
		}
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") ||
		p.Host == "" || p.User != nil || p.Opaque != "" || !printableASCII(p.Host) {
		return "", false
	}
	// String percent-encodes a non-ASCII path or fragment but passes the
	// query through as given, so uriEscape finishes the job: a relationship
	// target must be a valid URI. A non-ASCII host was refused above.
	t := uriEscape(p.String())
	if len(t) > maxURL || !printableASCII(t) {
		return "", false
	}
	return t, true
}

// shownLink is the text of a link cell that has no text of its own: the
// stored target when linkTarget accepted u, else u as plain text. User
// information is removed from a refused address because it is often a
// credential. An address that does not parse as a hierarchical URL and
// holds an @ shows nothing, since its user part cannot be told apart.
func shownLink(u, target string, ok bool) string {
	if ok {
		return target
	}
	p, err := url.Parse(u)
	if err != nil || p.Opaque != "" {
		if strings.Contains(u, "@") {
			return ""
		}
		return u
	}
	if p.User != nil {
		p.User = nil
		return p.String()
	}
	return u
}

// uriEscape percent-encodes the bytes RFC 3986 does not allow anywhere in a
// URI (non-ASCII, "<>^`{|} and the double quote) and a % that does not start
// an escape. Bytes that are already valid are kept, so a URI that was valid
// comes back unchanged and its meaning never changes.
func uriEscape(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		bad := c >= 0x80 || strings.IndexByte("\"<>^`{|}", c) >= 0 ||
			(c == '%' && (i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2])))
		if !bad {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0xF])
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// printableASCII reports s has no control, space, backslash or non-ASCII
// byte.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || c == '\\' {
			return false
		}
	}
	return true
}
