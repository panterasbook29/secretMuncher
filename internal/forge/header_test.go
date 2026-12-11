package forge

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseLink(t *testing.T) {
	cases := []struct {
		in   string
		want []Link
	}{
		{`<https://a/x?page=2>; rel="next", <https://a/x?page=9>; rel="last"`, []Link{{"https://a/x?page=2", "next"}, {"https://a/x?page=9", "last"}}},
		{`<https://a/x?c=a,b>; rel=next`, []Link{{"https://a/x?c=a,b", "next"}}},
		{`<https://a/1>; title="x, y"; rel="next"`, []Link{{"https://a/1", "next"}}},
		{`<https://a/1>;rel="prev next"`, []Link{{"https://a/1", "prev next"}}},
		{`garbage`, nil},
		{`<https://a/1`, nil},
		{`<a>; rel="next"<b>; rel="last"`, []Link{{"a", "next"}, {"b", "last"}}},
	}
	for _, tc := range cases {
		got := ParseLink(tc.in)
		if len(got) != len(tc.want) {
			t.Errorf("ParseLink(%q) = %v", tc.in, got)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("ParseLink(%q)[%d] = %v, want %v", tc.in, i, got[i], tc.want[i])
			}
		}
	}
	h := http.Header{}
	h.Add("Link", `<https://a/first>; rel="first"`)
	h.Add("Link", `<https://a/2>; rel="prev next"`)
	if got := LinkNext(h); got != "https://a/2" {
		t.Errorf("LinkNext = %q", got)
	}
	if LinkNext(http.Header{}) != "" {
		t.Error("LinkNext on no header")
	}
}

func TestParseRateLimit(t *testing.T) {
	cases := []struct {
		in   string
		r, t int
		ok   bool
	}{
		{`"baseline";r=1995;t=600`, 1995, 600, true},
		{`"api";r=0;t=42`, 0, 42, true},
		{`"a";r=5;t=10, "b";r=2;t=99`, 2, 99, true},
		{`"semi;colon,comma";r=7;t=1`, 7, 1, true},
		{`limit=100, remaining=50, reset=5`, 50, 5, true},
		{`"x";t=5`, 0, 0, false},
		{`"x";r=-1;t=5`, 0, 0, false},
		{``, 0, 0, false},
		{`"x";r=abc`, 0, 0, false},
	}
	for _, tc := range cases {
		r, tt, ok := parseRateLimit(tc.in)
		if r != tc.r || tt != tc.t || ok != tc.ok {
			t.Errorf("parseRateLimit(%q) = %d,%d,%v want %d,%d,%v", tc.in, r, tt, ok, tc.r, tc.t, tc.ok)
		}
	}
}

func TestRateOfGitLabHeaders(t *testing.T) {
	// Values from samples/gl_group.h: reset is a unix time.
	now := time.Unix(1796899800-30, 0)
	h := http.Header{"Ratelimit-Remaining": {"495"}, "Ratelimit-Reset": {"1796899800"}, "Ratelimit-Limit": {"500"}}
	r, ok := RateOf(h, now)
	if !ok || r.Remaining != 495 || r.Reset != 30*time.Second {
		t.Fatalf("RateOf = %+v %v", r, ok)
	}
	h = http.Header{"Ratelimit-Remaining": {"0"}, "Ratelimit-Reset": {"20"}}
	if d := retryHint(h, now); d != 20*time.Second {
		t.Errorf("retryHint = %v", d)
	}
	if _, ok := RateOf(http.Header{"Ratelimit-Remaining": {"x"}}, now); ok {
		t.Error("junk remaining accepted")
	}
	// IETF header wins over the split ones.
	h = http.Header{"Ratelimit": {`"api";r=3;t=9`}, "Ratelimit-Remaining": {"100"}}
	if r, _ := RateOf(h, now); r.Remaining != 3 {
		t.Errorf("RateOf preferred the split header: %+v", r)
	}
}

func TestServerMessage(t *testing.T) {
	for in, want := range map[string]string{
		`{"message":"403 Forbidden - Not authorized!"}`:           "403 Forbidden - Not authorized!",
		`{"error":"Invalid username or password."}`:               "Invalid username or password.",
		`{"type":"error","error":{"message":"No workspace"}}`:     "No workspace",
		`{"message":{"base":["x"]}}`:                              "",
		"Search and filtering is seeing\na high influx":           "Search and filtering is seeing a high influx",
		`<html><title>sign in</title></html>`:                     "",
		``:                                                        "",
		`{"message":"` + strings.Repeat("é", 300) + `"}`:          strings.Repeat("é", 100) + "...",
		`{"message":"line1\u0000line2\u001b[31m"}`:                "line1 line2 [31m",
		`{"message":"user redirect does not exist [name: zz9q]"}`: "user redirect does not exist [name: zz9q]",
	} {
		if got := ServerMessage([]byte(in)); got != want {
			t.Errorf("ServerMessage(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckJSON(t *testing.T) {
	for in, ok := range map[string]bool{
		`[]`: true, ` {}`: true, "\xef\xbb\xbf[]": true, ``: false, `null`: false, `"x"`: false, `<html>`: false,
	} {
		if err := CheckJSON([]byte(in), "application/json"); (err == nil) != ok {
			t.Errorf("CheckJSON(%q) = %v", in, err)
		}
	}
}

func FuzzParseLink(f *testing.F) {
	f.Add(`<https://gitlab.com/api/v4/groups?page=2&per_page=3>; rel="next", <https://gitlab.com/api/v4/groups?page=1>; rel="first"`)
	f.Add(`<https://codeberg.org/api/v1/orgs/forgejo/repos?limit=2&page=2>; rel="next",<https://codeberg.org/api/v1/orgs/forgejo/repos?limit=2&page=10>; rel="last"`)
	f.Add(`<https://huggingface.co/api/models?author=x&cursor=eyJ9>; rel="next"`)
	f.Add(`<a>; title="\"<,>"; rel=next`)
	f.Fuzz(func(t *testing.T, v string) {
		for _, l := range ParseLink(v) {
			if strings.ContainsAny(l.URL, "<>") && !strings.Contains(v, l.URL) {
				t.Fatalf("URL %q not taken from input", l.URL)
			}
		}
		_ = LinkNext(http.Header{"Link": {v}})
	})
}

func FuzzParseRateLimit(f *testing.F) {
	f.Add(`"baseline";r=1995;t=600`)
	f.Add(`"api";r=0;t=300, "pages";r=10;t=300`)
	f.Add(`limit=100, remaining=50, reset=5`)
	f.Add(`"a\";r=1";r=2`)
	f.Fuzz(func(t *testing.T, v string) {
		r, tt, ok := parseRateLimit(v)
		if ok && (r < 0 || tt < 0) {
			t.Fatalf("negative values from %q: %d %d", v, r, tt)
		}
		rate, ok := RateOf(http.Header{"Ratelimit": {v}, "Ratelimit-Remaining": {v}, "Ratelimit-Reset": {v}}, time.Unix(1_700_000_000, 0))
		if ok && (rate.Remaining < 0 || rate.Reset < 0) {
			t.Fatalf("negative rate from %q: %+v", v, rate)
		}
	})
}

func FuzzServerMessage(f *testing.F) {
	f.Add([]byte(`{"type": "error", "error": {"message": "No workspace with identifier 'x'."}}`))
	f.Add([]byte(`{"message":"403 Forbidden"}`))
	f.Add([]byte("plain text\x00body"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m := ServerMessage(b)
		if len(m) > 203 {
			t.Fatalf("message too long: %d", len(m))
		}
		for _, r := range m {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("control character in %q", m)
			}
		}
		_ = CheckJSON(b, "")
		var v any
		_ = json.Unmarshal(b, &v)
	})
}
