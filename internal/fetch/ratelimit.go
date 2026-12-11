package fetch

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RateLimit is one quota policy read from the IETF RateLimit headers. Fields
// the server did not send are -1.
type RateLimit struct {
	Policy    string        // policy name, "" when the server names none
	Remaining int64         // requests left in the window
	Reset     time.Duration // time until the window resets
	Quota     int64         // requests allowed per window
	Window    time.Duration // window length
}

// maxSeconds clamps delta-seconds so a hostile header cannot overflow a
// Duration. 1e9 s is about 31 years.
const maxSeconds = 1_000_000_000

// ParseRateLimit reads the rate-limit headers of a response in the forms
// forges send today:
//
//	RateLimit: "baseline";r=1999;t=600          (IETF draft 08 and later)
//	RateLimit-Policy: "baseline";q=2000;w=600
//	RateLimit-Policy: "fixed window";"api";q=500;w=300   (Hugging Face)
//	RateLimit: limit=100, remaining=50, reset=5  (IETF draft 06)
//	RateLimit-Limit / -Remaining / -Reset         (draft 03, GitLab)
//
// Policies are matched by name. GitLab's RateLimit-Reset is a Unix time, the
// drafts use delta seconds. A value past 1e9 is read as a Unix time. Values
// that do not parse are left at -1. The header bytes are untrusted.
func ParseRateLimit(h http.Header) []RateLimit {
	var out []RateLimit
	// An index by name keeps a hostile header with many distinct policy names
	// linear. A linear search took 25 s on a 1 MB header.
	index := map[string]int{}
	find := func(name string) *RateLimit {
		i, ok := index[name]
		if !ok {
			i = len(out)
			index[name] = i
			out = append(out, RateLimit{Policy: name, Remaining: -1, Reset: -1, Quota: -1, Window: -1})
		}
		return &out[i]
	}
	for _, m := range splitTop(strings.Join(h.Values("Ratelimit"), ","), ',') {
		parseRateLimitMember(m, find)
	}
	for _, m := range splitTop(strings.Join(h.Values("Ratelimit-Policy"), ","), ',') {
		parsePolicyMember(m, find)
	}
	parseLegacy(h, find)
	return out
}

// RateLimitWait returns how long to wait before the next request: the
// longest reset among policies with nothing remaining, or 0.
func RateLimitWait(h http.Header) time.Duration {
	var wait time.Duration
	for _, p := range ParseRateLimit(h) {
		if p.Remaining == 0 && p.Reset > wait {
			wait = p.Reset
		}
	}
	return wait
}

// parseRateLimitMember handles one comma-separated member of RateLimit. A
// draft-06 dictionary member ("remaining=50") goes to the unnamed policy.
func parseRateLimitMember(m string, find func(string) *RateLimit) {
	segs := splitTop(m, ';')
	if len(segs) == 0 {
		return
	}
	if k, v, ok := param(segs[0]); ok {
		switch k {
		case "limit":
			find("").Quota = parseCount(v)
		case "remaining":
			find("").Remaining = parseCount(v)
		case "reset":
			find("").Reset = parseSeconds(v)
		}
		return
	}
	name, params := nameAndParams(segs)
	p := find(name)
	for _, s := range params {
		k, v, _ := param(s)
		switch k {
		case "r":
			p.Remaining = parseCount(v)
		case "t":
			p.Reset = parseSeconds(v)
		}
	}
}

// parsePolicyMember handles one member of RateLimit-Policy. Draft 06 starts a
// member with the bare quota ("100;w=60").
func parsePolicyMember(m string, find func(string) *RateLimit) {
	segs := splitTop(m, ';')
	if len(segs) == 0 {
		return
	}
	quota := int64(-1)
	if q := parseCount(segs[0]); q >= 0 {
		quota, segs[0] = q, ""
	}
	name, params := nameAndParams(segs)
	p := find(name)
	if quota >= 0 {
		p.Quota = quota
	}
	for _, s := range params {
		k, v, _ := param(s)
		switch k {
		case "q":
			p.Quota = parseCount(v)
		case "w":
			p.Window = parseSeconds(v)
		}
	}
}

// nameAndParams splits segments into the policy name and its key=value
// parameters. Bare segments are names. When there are several (Hugging Face
// sends a policy type first), the last one is the name that RateLimit uses.
func nameAndParams(segs []string) (string, []string) {
	var name string
	var params []string
	for _, s := range segs {
		if s == "" {
			continue
		}
		if _, _, ok := param(s); ok {
			params = append(params, s)
			continue
		}
		name = unquote(s)
	}
	return name, params
}

func parseLegacy(h http.Header, find func(string) *RateLimit) {
	lim, rem, rst := h.Get("Ratelimit-Limit"), h.Get("Ratelimit-Remaining"), h.Get("Ratelimit-Reset")
	if lim == "" && rem == "" && rst == "" {
		return
	}
	p := find(unquote(strings.TrimSpace(h.Get("Ratelimit-Name"))))
	if lim != "" {
		p.Quota = parseCount(lim)
	}
	if rem != "" {
		p.Remaining = parseCount(rem)
	}
	if rst != "" {
		p.Reset = parseSeconds(rst)
	}
}

// param splits "k=v". A segment that starts with a quote is a name even if it
// holds "=".
func param(s string) (k, v string, ok bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"`) {
		return "", "", false
	}
	k, v, ok = strings.Cut(s, "=")
	if !ok {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(k)), unquote(strings.TrimSpace(v)), true
}

func parseCount(v string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// parseSeconds reads delta seconds, or a Unix time when the value is past
// 1e9. A Unix time in the past is a reset of 0.
func parseSeconds(v string) time.Duration {
	n := parseCount(v)
	switch {
	case n < 0:
		return -1
	case n > maxSeconds:
		d := time.Until(time.Unix(min(n, 1<<40), 0))
		if d < 0 {
			return 0
		}
		return min(d, maxSeconds*time.Second)
	}
	return time.Duration(n) * time.Second
}

// unquote strips a structured-field string's quotes and backslash escapes.
// A token is returned as is.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	var b strings.Builder
	in := s[1 : len(s)-1]
	for i := 0; i < len(in); i++ {
		if in[i] == '\\' && i+1 < len(in) {
			i++
		}
		b.WriteByte(in[i])
	}
	return b.String()
}

// splitTop splits s on sep outside double-quoted strings and trims each part.
// Empty parts are dropped.
func splitTop(s string, sep byte) []string {
	var parts []string
	start, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch {
		case quoted && s[i] == '\\':
			i++
		case s[i] == '"':
			quoted = !quoted
		case !quoted && s[i] == sep:
			parts = appendTrim(parts, s[start:i])
			start = i + 1
		}
	}
	if start <= len(s) {
		parts = appendTrim(parts, s[start:])
	}
	return parts
}

func appendTrim(parts []string, p string) []string {
	if p = strings.TrimSpace(p); p != "" {
		parts = append(parts, p)
	}
	return parts
}
