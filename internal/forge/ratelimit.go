package forge

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// Rate is the quota a forge reported: requests left and the time until the
// window resets.
type Rate struct {
	Remaining int
	Reset     time.Duration
}

// RateOf reads the remaining quota from h. It understands the IETF structured
// header (`ratelimit: "baseline";r=1995;t=600`, sent by Codeberg and Hugging
// Face) and the older split headers (`ratelimit-remaining` with
// `ratelimit-reset`, sent by GitLab, where reset is a unix time).
func RateOf(h http.Header, now time.Time) (Rate, bool) {
	if v := h.Values("Ratelimit"); len(v) > 0 {
		if r, t, ok := parseRateLimit(strings.Join(v, ",")); ok {
			return Rate{Remaining: r, Reset: time.Duration(t) * time.Second}, true
		}
	}
	rem, err := strconv.Atoi(strings.TrimSpace(h.Get("Ratelimit-Remaining")))
	if err != nil || rem < 0 {
		return Rate{}, false
	}
	out := Rate{Remaining: rem}
	if s, err := strconv.ParseInt(strings.TrimSpace(h.Get("Ratelimit-Reset")), 10, 64); err == nil && s >= 0 {
		out.Reset = resetDelta(s, now)
	}
	return out, true
}

// resetDelta reads a reset value as a unix time when it is large enough to be
// one (GitLab) and as seconds from now otherwise (the IETF drafts).
func resetDelta(s int64, now time.Time) time.Duration {
	const unixFloor = 1_000_000_000
	if s >= unixFloor {
		if d := time.Unix(s, 0).Sub(now); d > 0 {
			return d
		}
		return 0
	}
	if s > int64(365*24*time.Hour/time.Second) {
		return 0
	}
	return time.Duration(s) * time.Second
}

// parseRateLimit parses the IETF RateLimit structured field: a list of items
// `"policy";r=<remaining>;t=<seconds>`. With several policies it returns the
// one with the fewest requests left. Draft 07 sent one dictionary instead,
// `limit=10, remaining=1, reset=7`. Its members are merged into one item.
// It stays separate from fetch.ParseRateLimit: RateOf takes the clock as an
// argument so a unix reset time is testable, and callers here want the one
// tightest policy, not the list.
func parseRateLimit(v string) (remaining, reset int, ok bool) {
	consider := func(r, t int, got bool) {
		if got && (!ok || r < remaining) {
			remaining, reset, ok = r, t, true
		}
	}
	var dict []string
	for _, item := range splitOutsideQuotes(v, ',') {
		item = strings.TrimSpace(item)
		if !strings.Contains(item, ";") && strings.Contains(item, "=") {
			dict = append(dict, item)
			continue
		}
		consider(parseRateItem(item))
	}
	if len(dict) > 0 {
		consider(parseRateItem(strings.Join(dict, ";")))
	}
	return remaining, reset, ok
}

func parseRateItem(item string) (r, t int, ok bool) {
	t = 0
	haveR := false
	for _, p := range splitOutsideQuotes(item, ';') {
		k, val, found := strings.Cut(strings.TrimSpace(p), "=")
		if !found {
			continue
		}
		n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(val), `"`))
		if err != nil || n < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "r", "remaining":
			r, haveR = n, true
		case "t", "reset":
			t = n
		}
	}
	return r, t, haveR
}

// splitOutsideQuotes splits s on sep, ignoring separators inside a quoted string.
func splitOutsideQuotes(s string, sep byte) []string {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case sep:
			if !quoted {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// retryHint is the wait the headers ask for: Retry-After, GitLab's
// RateLimit-ResetTime, or the reset of an empty quota. 0 when none says.
func retryHint(h http.Header, now time.Time) time.Duration {
	if d := fetch.RetryAfter(h); d > 0 {
		return d
	}
	if v := h.Get("Ratelimit-Resettime"); v != "" {
		if t, err := http.ParseTime(v); err == nil && t.After(now) {
			return t.Sub(now)
		}
	}
	if r, ok := RateOf(h, now); ok && r.Remaining == 0 {
		return r.Reset
	}
	return 0
}
