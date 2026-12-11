package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

func resp(status int, body string, h ...string) *fetch.Response {
	hdr := http.Header{}
	for i := 0; i+1 < len(h); i += 2 {
		hdr.Set(h[i], h[i+1])
	}
	return &fetch.Response{URL: "https://registry.test/x", Status: status, Header: hdr, Body: []byte(body)}
}

func TestCheckClassifies(t *testing.T) {
	cases := []struct {
		name string
		r    *fetch.Response
		err  error
		want error
	}{
		{"ok", resp(200, "{}"), nil, nil},
		{"404 object", resp(404, `{"error":"Not found"}`), nil, ErrNotFound},
		{"404 bare string", resp(404, `"version not found: 9.9.9"`), nil, ErrNotFound},
		{"410", resp(410, ``), nil, ErrNotFound},
		{"429", resp(429, ``, "Retry-After", "30"), nil, ErrRateLimited},
		{"403 with retry", resp(403, ``, "Retry-After", "5"), nil, ErrRateLimited},
		{"truncated", &fetch.Response{Status: 200, Truncated: true}, nil, ErrTooLarge},
		{"nil response", nil, nil, ErrMalformed},
		{"fetch gave up on 429", nil, fmt.Errorf("%w: %w", fetch.ErrGiveUp, &fetch.HTTPError{Status: 429, URL: "https://x/y"}), ErrRateLimited},
		{"429 returned with long wait", resp(429, ``, "Retry-After", "9999"), fmt.Errorf("%w: wait", fetch.ErrGiveUp), ErrRateLimited},
		{"403 returned with long wait", resp(403, ``, "Retry-After", "9999"), fmt.Errorf("%w: wait", fetch.ErrGiveUp), ErrRateLimited},
	}
	for _, c := range cases {
		got := Check(c.r, c.err)
		if c.want == nil && got != nil || c.want != nil && !errors.Is(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	var rl *RateLimitedError
	if err := Check(resp(429, ``, "Retry-After", "30"), nil); !errors.As(err, &rl) || rl.RetryAfter != 30*time.Second {
		t.Errorf("retry after not carried: %v", err)
	}
}

func TestCheckStatusErrorText(t *testing.T) {
	err := Check(resp(400, `{"error":"'from' query parameter must be an integer","code":"ERR_FROM_INVALID"}`), nil)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 400 || !strings.Contains(se.Msg, "must be an integer") {
		t.Fatalf("got %v", err)
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrRateLimited) {
		t.Fatal("400 misclassified")
	}
	err = Check(resp(500, `{"message":"`+strings.Repeat("x\x01", 500)+`"}`), nil)
	if !errors.As(err, &se) || len(se.Msg) > 210 || strings.ContainsRune(se.Msg, '\x01') {
		t.Fatalf("message not clipped and cleaned: %q", se.Msg)
	}
	if err := Check(resp(403, `<html>sign in</html>`), nil); !errors.As(err, &se) || se.Msg != "" {
		t.Fatalf("403 without retry: %v", err)
	}
}

func TestDecodeJSON(t *testing.T) {
	var v map[string]any
	if err := DecodeJSON(resp(200, `<!DOCTYPE html><title>x</title>`), nil, &v); !errors.Is(err, ErrMalformed) {
		t.Fatalf("HTML: %v", err)
	}
	if err := DecodeJSON(resp(200, `{"a":`, "Content-Type", "application/json"), nil, &v); !errors.Is(err, ErrMalformed) {
		t.Fatalf("broken JSON: %v", err)
	}
	if err := DecodeJSON(resp(200, ` {"a":1}`, "Content-Type", "text/html; charset=utf-8"), nil, &v); !errors.Is(err, ErrMalformed) {
		t.Fatalf("html content type: %v", err)
	}
	if err := DecodeJSON(resp(200, `{"a":1}`), nil, &v); err != nil || v["a"] != 1.0 {
		t.Fatalf("plain: %v %v", err, v)
	}
}

func TestText(t *testing.T) {
	var v struct{ A, B, C, D, E Text }
	if err := json.Unmarshal([]byte(`{"A":"s","B":12,"C":true,"D":null,"E":{"x":1}}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.A != "s" || v.B != "12" || v.C != "true" || v.D != "" || v.E != "" {
		t.Fatalf("%+v", v)
	}
}

func TestFetchPoster(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.Header.Get("Content-Type"), b)
	}))
	defer srv.Close()
	c := fetch.New("")
	c.MinInterval = 0
	r, err := FetchPoster{C: c}.Post(context.Background(), srv.URL, map[string]string{"Content-Type": "text/xml"}, []byte("<x/>"))
	if err != nil || string(r.Body) != "POST text/xml <x/>" {
		t.Fatalf("%v %q", err, r.Body)
	}
}

func TestCheckURL(t *testing.T) {
	p := URLPolicy{Hosts: []string{"registry.npmjs.org"}, Base: "http://127.0.0.1:4873"}
	cases := []struct {
		url string
		ok  bool
	}{
		{"https://registry.npmjs.org/express/-/express-5.3.0.tgz", true},
		{"https://REGISTRY.npmjs.org/express/-/express-5.3.0.tgz", true},
		{"http://127.0.0.1:4873/express/-/express-5.3.0.tgz", true},
		{"https://127.0.0.1:4873/x.tgz", true},
		{"http://registry.npmjs.org/express/-/express-5.3.0.tgz", false},
		{"https://evil.example/express-5.3.0.tgz", false},
		{"https://registry.npmjs.org.evil.example/x.tgz", false},
		{"https://registry.npmjs.org:8443/x.tgz", false},
		{"https://user:s3cr3tvalue@registry.npmjs.org/x.tgz", false},
		{"https://tok@registry.npmjs.org/x.tgz", false},
		{"ftp://registry.npmjs.org/x.tgz", false},
		{"file:///etc/passwd", false},
		{"javascript:alert(1)", false},
		{"/express/-/express-5.3.0.tgz", false},
		{"", false},
		{"http://127.0.0.1:4874/x.tgz", false},
	}
	for _, c := range cases {
		err := p.CheckURL(c.url)
		if (err == nil) != c.ok {
			t.Errorf("%q: got %v, want ok=%v", c.url, err, c.ok)
		}
		if err != nil && (!errors.Is(err, ErrUnsafeURL) || strings.Contains(err.Error(), "s3cr3t")) {
			t.Errorf("%q: bad error %v", c.url, err)
		}
	}
}

func TestParseRepo(t *testing.T) {
	cases := []struct {
		in            string
		platform, key string
		ok            bool
		host          string
	}{
		{"git+https://github.com/expressjs/express.git", "github", "expressjs/express", true, "github.com"},
		{"https://github.com/psf/requests", "github", "psf/requests", true, "github.com"},
		{"git://github.com/Owner/Repo.git", "github", "Owner/Repo", true, "github.com"},
		{"git+ssh://git@github.com/o/r.git", "github", "o/r", true, "github.com"},
		{"git@github.com:o/r.git", "github", "o/r", true, "github.com"},
		{"https://user:tok@github.com/o/r", "github", "o/r", true, "github.com"},
		{"https://www.github.com/o/r/tree/main/packages/x#readme", "github", "o/r", true, "github.com"},
		{"https://github.com/pypa/virtualenv/issues", "github", "pypa/virtualenv", true, "github.com"},
		{"github.com/o/r", "github", "o/r", true, "github.com"},
		{"github:o/r", "github", "o/r", true, "github.com"},
		{"o/r", "github", "o/r", true, "github.com"},
		{"gitlab:group/sub/proj", "gitlab", "group/sub/proj", true, "gitlab.com"},
		{"https://gitlab.com/g/s/p/-/tree/main", "gitlab", "g/s/p", true, "gitlab.com"},
		{"https://gitlab.com/g/p/tree/master", "gitlab", "g/p", true, "gitlab.com"},
		{"https://gitlab.com/g/p.git", "gitlab", "g/p", true, "gitlab.com"},
		{"bitbucket:ws/repo", "bitbucket", "ws/repo", true, "bitbucket.org"},
		{"https://bitbucket.org/ws/repo/src/main/", "bitbucket", "ws/repo", true, "bitbucket.org"},
		{"https://codeberg.org/forgejo/forgejo", "codeberg", "forgejo/forgejo", true, "codeberg.org"},
		{"gist:0123abcd", "gist", "0123abcd", true, "gist.github.com"},
		{"https://gist.github.com/someone/0123ABCDEF", "gist", "0123abcdef", true, "gist.github.com"},
		{"https://github.com/sponsors/someone", "", "", false, "github.com"},
		{"https://github.com/orgs/x/people", "", "", false, "github.com"},
		{"https://github.com/onlyowner", "", "", false, "github.com"},
		{"https://git.corp.example/team/app.git", "", "", false, "git.corp.example"},
		{"https://tidelift.com/funding/github/pypi/virtualenv", "", "", false, "tidelift.com"},
		{"https://github.com/o/..", "", "", false, "github.com"},
		{"", "", "", false, ""},
		{"not a url", "", "", false, ""},
	}
	for _, c := range cases {
		ref, ok := ParseRepo(c.in)
		if ok != c.ok || ref.Platform != c.platform || ref.Key != c.key || ref.Host != c.host {
			t.Errorf("%q: got %+v %v", c.in, ref, ok)
		}
	}
}

func day(n int) time.Time { return time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, n) }

func versions(rs []Release) string {
	var s []string
	for _, r := range rs {
		s = append(s, r.Version)
	}
	return strings.Join(s, ",")
}

func TestSelect(t *testing.T) {
	rs := []Release{
		{Version: "1.0.0", Time: day(0)},
		{Version: "1.1.0", Time: day(10)},
		{Version: "2.0.0", Time: day(20), Skip: true},
		{Version: "1.2.0", Time: day(30)},
		{Version: "0.9.0-backport", Time: day(40)},
		{Version: "1.3.0", Time: day(40)},
		{Version: "1.2.0", Time: day(30)},
	}
	cases := []struct {
		n    int
		want string
	}{
		{0, ""},
		{1, "1.3.0,1.0.0"},
		{2, "1.3.0,0.9.0-backport,1.0.0"},
		{3, "1.3.0,0.9.0-backport,1.2.0,1.0.0"},
		{5, "1.3.0,0.9.0-backport,1.2.0,1.1.0,1.0.0"},
		{50, "1.3.0,0.9.0-backport,1.2.0,1.1.0,1.0.0"},
	}
	for _, c := range cases {
		if got := versions(Select(rs, c.n)); got != c.want {
			t.Errorf("n=%d: got %s, want %s", c.n, got, c.want)
		}
	}
	// Stable for any input order.
	rev := append([]Release(nil), rs...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	if versions(Select(rev, 2)) != versions(Select(rs, 2)) {
		t.Fatal("order depends on input order")
	}
}

func TestSelectUndated(t *testing.T) {
	rs := []Release{{Version: "1.10.0"}, {Version: "1.9.0"}, {Version: "1.2.0"}, {Version: "2.0.0-rc.1"}, {Version: "2.0.0"}}
	if got := versions(Select(rs, 2)); got != "2.0.0,2.0.0-rc.1,1.2.0" {
		t.Fatalf("got %s", got)
	}
	// A dated release outranks undated ones and is also the first release.
	rs = append(rs, Release{Version: "0.1.0", Time: day(1)})
	if got := versions(Select(rs, 1)); got != "0.1.0" {
		t.Fatalf("got %s", got)
	}
	if Select([]Release{{Version: "x", Skip: true}}, 3) != nil {
		t.Fatal("skipped release selected")
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.10.0", "1.9.0", 1},
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0", "1.0rc1", 1},
		{"v2", "1.9", 1},
		{"1.0.0", "1.0.0", 0},
		{"1.0", "1.0.0", 0},
		{"abc", "abd", -1},
		{"99999999999999999999999", "1", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: got %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("%s vs %s: not antisymmetric", c.b, c.a)
		}
	}
}

func FuzzParseRepo(f *testing.F) {
	for _, s := range []string{"git+https://github.com/o/r.git", "gitlab:a/b/c", "git@github.com:o/r", "o/r", "https://gitlab.com/a/-/b", "gist:abcdef"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ref, ok := ParseRepo(s)
		if !ok {
			return
		}
		if ref.Platform == "" || ref.Key == "" || strings.Contains(ref.Key, "@") ||
			strings.HasPrefix(ref.Key, "/") || strings.ContainsAny(ref.Key, " \t\n\x00?#:%") {
			t.Fatalf("%q -> %+v", s, ref)
		}
		// MirrorPath refuses "." and ".." components. "a..b" is a legal name.
		for _, seg := range strings.Split(ref.Key, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("%q -> unsafe segment in %q", s, ref.Key)
			}
		}
	})
}

func FuzzCheckURL(f *testing.F) {
	for _, s := range []string{
		"https://registry.npmjs.org/x/-/x-1.tgz", "https://u:p@registry.npmjs.org/x", "http://registry.npmjs.org/x",
		"https://registry.npmjs.org.evil.example/x", "//registry.npmjs.org/x", "https://registry.npmjs.org\\@evil.example/",
	} {
		f.Add(s)
	}
	p := URLPolicy{Hosts: []string{"registry.npmjs.org"}, Base: "https://registry.npmjs.org"}
	f.Fuzz(func(t *testing.T, s string) {
		if p.CheckURL(s) != nil {
			return
		}
		u, err := url.Parse(s)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || !strings.EqualFold(u.Host, "registry.npmjs.org") {
			t.Fatalf("unsafe URL passed: %q", s)
		}
	})
}

func TestSafeFilename(t *testing.T) {
	for _, ok := range []string{"express-5.3.0.tgz", "requests-2.34.2-py3-none-any.whl", "a..b.tar.gz"} {
		if err := SafeFilename(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b", "a\x7fb", strings.Repeat("a", 256)} {
		if err := SafeFilename(bad); !errors.Is(err, ErrUnsafeURL) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
