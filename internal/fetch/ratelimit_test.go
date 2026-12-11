package fetch

import (
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

func TestParseRateLimit(t *testing.T) {
	s := time.Second
	future := time.Now().Add(90 * s).Unix()
	for _, tc := range []struct {
		name string
		h    http.Header
		want []RateLimit
	}{
		{"codeberg", hdr("ratelimit-policy", `"baseline";q=2000;w=600`, "ratelimit", `"baseline";r=1999;t=600`),
			[]RateLimit{{"baseline", 1999, 600 * s, 2000, 600 * s}}},
		{"huggingface", hdr("RateLimit-Policy", `"fixed window";"api";q=500;w=300`, "RateLimit", `"api";r=0;t=42`),
			[]RateLimit{{"api", 0, 42 * s, 500, 300 * s}}},
		{"two policies", hdr("RateLimit", `"day";r=10;t=3600, "min";r=0;t=7`),
			[]RateLimit{{"day", 10, 3600 * s, -1, -1}, {"min", 0, 7 * s, -1, -1}}},
		{"token name", hdr("RateLimit", `default;r=3;t=1`),
			[]RateLimit{{"default", 3, s, -1, -1}}},
		{"draft 06", hdr("RateLimit", "limit=100, remaining=50, reset=5", "RateLimit-Policy", "100;w=60"),
			[]RateLimit{{"", 50, 5 * s, 100, 60 * s}}},
		{"draft 03", hdr("RateLimit-Limit", "500", "RateLimit-Remaining", "499", "RateLimit-Reset", "30"),
			[]RateLimit{{"", 499, 30 * s, 500, -1}}},
		{"quoted comma", hdr("RateLimit", `"a,b";r=1;t=2`),
			[]RateLimit{{"a,b", 1, 2 * s, -1, -1}}},
		{"junk", hdr("RateLimit", `"x";r=-5;t=abc;zz`),
			[]RateLimit{{"zz", -1, -1, -1, -1}}},
		{"none", hdr("Retry-After", "5"), nil},
	} {
		if got := ParseRateLimit(tc.h); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}

	// GitLab sends a Unix time in RateLimit-Reset.
	got := ParseRateLimit(hdr("RateLimit-Name", "throttle_unauthenticated_api", "RateLimit-Remaining", "0",
		"RateLimit-Reset", strconv.FormatInt(future, 10)))
	if len(got) != 1 || got[0].Policy != "throttle_unauthenticated_api" || got[0].Reset < 80*s || got[0].Reset > 91*s {
		t.Errorf("gitlab unix reset: %+v", got)
	}
	if d := RateLimitWait(hdr("RateLimit", `"api";r=0;t=42, "day";r=0;t=7`)); d != 42*s {
		t.Errorf("RateLimitWait = %s", d)
	}
	if d := RateLimitWait(hdr("RateLimit", `"api";r=1;t=42`)); d != 0 {
		t.Errorf("RateLimitWait with quota left = %s", d)
	}
}

func FuzzParseRateLimit(f *testing.F) {
	f.Add(`"baseline";r=1999;t=600`, `"baseline";q=2000;w=600`, "")
	f.Add(`"api";r=0;t=42`, `"fixed window";"api";q=500;w=300`, "")
	f.Add("limit=100, remaining=50, reset=5", "100;w=60", "1999999999")
	f.Add(`"a\"b;c";r=1`, `;;,,"`, "99999999999999999999")
	f.Fuzz(func(t *testing.T, rl, policy, reset string) {
		h := hdr("RateLimit", rl, "RateLimit-Policy", policy, "RateLimit-Reset", reset)
		for _, p := range ParseRateLimit(h) {
			if p.Remaining < -1 || p.Quota < -1 || p.Reset < -1 || p.Window < -1 {
				t.Fatalf("negative field: %+v", p)
			}
			if p.Reset > maxSeconds*time.Second || p.Window > maxSeconds*time.Second {
				t.Fatalf("unclamped duration: %+v", p)
			}
		}
		if RateLimitWait(h) < 0 {
			t.Fatal("negative wait")
		}
	})
}

// Many distinct policy names must parse in linear time: the header comes
// from an untrusted server and may be megabytes long.
func TestParseRateLimitManyPolicies(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() < 1<<20; i++ {
		fmt.Fprintf(&b, "p%d;r=1,", i)
	}
	start := time.Now()
	got := ParseRateLimit(hdr("RateLimit", b.String()))
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("1 MB header took %s", d)
	}
	if len(got) < 50000 || got[0].Policy != "p0" || got[len(got)-1].Remaining != 1 {
		t.Errorf("parsed %d policies", len(got))
	}
}
