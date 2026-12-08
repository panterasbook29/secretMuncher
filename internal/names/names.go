// Package names normalizes company names, domains and person names, and
// generates search variants and username candidates.
package names

import (
	"sort"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

var legalSuffixes = map[string]bool{
	"inc": true, "incorporated": true, "llc": true, "llp": true, "lp": true, "ltd": true, "limited": true,
	"corp": true, "corporation": true, "co": true, "company": true, "plc": true, "gmbh": true, "ag": true,
	"sa": true, "sas": true, "sarl": true, "bv": true, "nv": true, "srl": true, "spa": true, "pty": true,
	"pte": true, "kk": true, "oy": true, "ab": true, "as": true, "aps": true, "holdings": true, "holding": true,
	"group": true, "the": true, "and": true, "&": true,
}

// Generic words that make a variant too noisy to trust on its own.
var commonWords = map[string]bool{
	"global": true, "systems": true, "solutions": true, "services": true, "technologies": true, "technology": true,
	"tech": true, "digital": true, "labs": true, "health": true, "bank": true, "capital": true, "energy": true,
	"international": true, "network": true, "networks": true, "software": true, "data": true, "cloud": true,
	"security": true, "consulting": true, "partners": true, "media": true, "first": true, "united": true,
	"american": true, "national": true, "general": true, "best": true, "smart": true, "one": true, "home": true,
	"apple": true, "orange": true, "amazon": true, "delta": true, "summit": true, "pioneer": true, "eagle": true,
}

// Fold lowercases and strips diacritics ("José" -> "jose").
func Fold(s string) string {
	t := transform.Chain(norm.NFD, runes.Remove(runes.In(unicode.Mn)), norm.NFC)
	out, _, err := transform.String(t, s)
	if err != nil {
		out = s
	}
	return strings.ToLower(out)
}

// Words splits on anything that is not a letter or digit.
func Words(s string) []string {
	return strings.FieldsFunc(Fold(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// CoreWords is the company name without legal suffixes.
func CoreWords(company string) []string {
	var out []string
	for _, w := range Words(strings.ReplaceAll(company, "&", " and ")) {
		if !legalSuffixes[w] {
			out = append(out, w)
		}
	}
	if len(out) == 0 {
		return Words(company)
	}
	return out
}

// Normalize gives a comparison key: folded core words joined without separators.
func Normalize(company string) string { return strings.Join(CoreWords(company), "") }

// Registrable returns the eTLD+1 of a host or URL-ish string ("www.acme.co.uk" -> "acme.co.uk").
func Registrable(host string) string {
	h := Host(host)
	if h == "" {
		return ""
	}
	r, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return h
	}
	return r
}

// Host extracts a lowercase hostname from a URL, email or bare host.
func Host(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndex(s, "@"); i >= 0 && !strings.Contains(s, "/") {
		s = s[i+1:]
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, ".")
}

// DomainLabel is the registrable domain without its public suffix ("acme.co.uk" -> "acme").
func DomainLabel(domain string) string {
	r := Registrable(domain)
	suffix, _ := publicsuffix.PublicSuffix(r)
	return strings.TrimSuffix(strings.TrimSuffix(r, suffix), ".")
}

// Variant is a search term derived from the company name or domains.
type Variant struct {
	Value  string `json:"value"`
	Source string `json:"source"` // name | domain | acronym | alias
	Weak   bool   `json:"weak"`   // short or a common word: noisy on its own
	Slug   bool   `json:"slug"`   // usable as a handle (no spaces)
}

func weak(v string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(v, "-", ""), " ", "")
	return len(c) < 5 || commonWords[c]
}

// CompanyVariants derives search variants from the company name and domains.
func CompanyVariants(company string, domains []string) []Variant {
	seen := map[string]bool{}
	var out []Variant
	add := func(v, src string, slug bool) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, Variant{Value: v, Source: src, Weak: weak(v), Slug: slug})
	}
	core := CoreWords(company)
	if len(core) > 0 {
		add(strings.Join(core, " "), "name", len(core) == 1)
		if len(core) > 1 {
			add(strings.Join(core, ""), "name", true)
			add(strings.Join(core, "-"), "name", true)
			if len(core) >= 3 {
				var a strings.Builder
				for _, w := range core {
					a.WriteRune([]rune(w)[0])
				}
				add(a.String(), "acronym", true)
			}
		}
	}
	for _, d := range domains {
		l := DomainLabel(d)
		if l == "" {
			continue
		}
		add(l, "domain", true)
		if strings.Contains(l, "-") {
			add(strings.ReplaceAll(l, "-", ""), "domain", true)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return !out[i].Weak && out[j].Weak })
	return out
}

// Similar reports whether a candidate name (org display name, login) matches the
// company: exact on the normalized key, or contains every core word.
func Similar(candidate, company string) (exact, partial bool) {
	cn, kn := Normalize(candidate), Normalize(company)
	if cn == "" || kn == "" {
		return false, false
	}
	if cn == kn {
		return true, true
	}
	words := Words(candidate)
	has := map[string]bool{}
	for _, w := range words {
		has[w] = true
	}
	for _, w := range CoreWords(company) {
		// Short words must match a whole word ("go" is in almost anything);
		// longer ones may sit inside a joined handle ("acmecorp").
		if has[w] || (len(w) >= 5 && strings.Contains(cn, w)) {
			continue
		}
		return false, false
	}
	return false, true
}
