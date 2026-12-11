package forge_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/forge/forgetest"
)

var ctx = context.Background()

func newClient(t *testing.T, g forge.Getter, base string) *forge.Client {
	t.Helper()
	c, err := forge.New(g, base)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// arrayPage decodes a JSON array of strings and follows Link rel="next".
func arrayPage(p *forge.Page) ([]string, string, error) {
	var items []string
	if err := jsonUnmarshal(p.Body, &items); err != nil {
		return nil, "", err
	}
	if len(items) == 0 {
		return nil, "", nil
	}
	return items, forge.LinkNext(p.Header), nil
}

func TestNewRejectsBadBase(t *testing.T) {
	for _, b := range []string{"", "ftp://x", "https://", "https://u:p@x", "https://x?a=1", "https://x/#f", "gitlab.com"} {
		if _, err := forge.New(forgetest.Fetch(), b); err == nil {
			t.Errorf("New(%q) accepted", b)
		}
	}
	if _, err := forge.New(nil, "https://x"); err == nil {
		t.Error("nil Getter accepted")
	}
	c := newClient(t, forgetest.Fetch(), "https://git.example.org/gitlab/")
	if got := c.URL("/api/v4/x", url.Values{"a": {"b c"}}); got != "https://git.example.org/gitlab/api/v4/x?a=b+c" {
		t.Errorf("URL = %s", got)
	}
}

func TestSameOrigin(t *testing.T) {
	c := newClient(t, forgetest.Fetch(), "https://gitlab.com")
	for raw, want := range map[string]bool{
		"https://gitlab.com/api/v4/x":       true,
		"https://GitLab.com:443/api":        true,
		"http://gitlab.com/api":             false,
		"https://gitlab.com:8443/api":       false,
		"https://evil.example/api":          false,
		"https://gitlab.com.evil.example/x": false,
		"https://user:pw@gitlab.com/api":    false,
		"https://sub.gitlab.com/api":        false,
	} {
		u, _ := url.Parse(raw)
		if got := c.SameOrigin(u); got != want {
			t.Errorf("SameOrigin(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestGetRefusesOtherOriginBeforeSending(t *testing.T) {
	var n atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	defer other.Close()
	srv := forgetest.New(t)
	c := newClient(t, forgetest.Fetch(), srv.URL)
	c.SetAuth("Authorization", "Bearer synthetic-token")
	_, err := c.Get(ctx, other.URL+"/api")
	if !errors.Is(err, forge.ErrOffOrigin) {
		t.Fatalf("err = %v, want ErrOffOrigin", err)
	}
	if n.Load() != 0 {
		t.Fatal("request reached the other host")
	}
}

func TestAuthHeaderOnlyToBase(t *testing.T) {
	var foreign atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreign.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`["x"]`))
	}))
	defer other.Close()
	srv := forgetest.New(t)
	srv.Handle("/list", forgetest.Route{Header: forgetest.JSON("Link", "<"+other.URL+"/list?page=2>; rel=\"next\""), Body: []byte(`["a","b"]`)})
	c := newClient(t, forgetest.Fetch(), srv.URL)
	c.SetAuth("Authorization", "Bearer synthetic-token")
	items, l, err := forge.Collect(ctx, c, srv.URL+"/list", arrayPage, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || !l.Truncated || !strings.Contains(l.Reason, "refused") {
		t.Fatalf("items=%v listing=%+v", items, l)
	}
	if foreign.Load() != 0 {
		t.Fatal("next link on another host was followed")
	}
	for _, h := range srv.Hits() {
		if h.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Errorf("base request without the token: %v", h.Header)
		}
		if h.Header.Get("Private-Token") != "" {
			t.Error("PRIVATE-TOKEN sent")
		}
	}
}

// A redirect to another host must not carry the bearer token. Go drops
// Authorization on a cross-host redirect, which is why the clients use it
// instead of PRIVATE-TOKEN. "localhost" and "127.0.0.1" are different hosts.
func TestRedirectDoesNotCarryToken(t *testing.T) {
	var leaked atomic.Value
	var reached atomic.Int32
	leaked.Store("")
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		leaked.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer b.Close()
	target := strings.Replace(b.URL, "127.0.0.1", "localhost", 1)
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+"/x", http.StatusFound)
	}))
	defer a.Close()
	c := newClient(t, forgetest.Fetch(), a.URL)
	c.SetAuth("Authorization", "Bearer synthetic-token")
	_, _ = c.Get(ctx, a.URL+"/start")
	if reached.Load() == 0 {
		t.Skip("redirect target not reachable as localhost here")
	}
	if v := leaked.Load().(string); v != "" {
		t.Fatalf("token reached the redirect target: %q", v)
	}
}

func TestCollectStops(t *testing.T) {
	srv := forgetest.New(t)
	link := func(u string) http.Header { return forgetest.JSON("Link", "<"+u+">; rel=\"next\"") }
	// loop: page 2 points back at page 1
	srv.Handle("/loop?page=1", forgetest.Route{Header: link(srv.URL + "/loop?page=2"), Body: []byte(`["a"]`)})
	srv.Handle("/loop?page=2", forgetest.Route{Header: link(srv.URL + "/loop?page=1"), Body: []byte(`["b"]`)})
	// repeat: a different URL that serves the same body
	srv.Handle("/rep?page=1", forgetest.Route{Header: link(srv.URL + "/rep?page=2"), Body: []byte(`["a"]`)})
	srv.Handle("/rep?page=2", forgetest.Route{Header: link(srv.URL + "/rep?page=1&x=1"), Body: []byte(`["b"]`)})
	srv.Handle("/rep?page=1&x=1", forgetest.Route{Header: link(srv.URL + "/rep?page=3"), Body: []byte(`["a"]`)})
	// endless: always one more page
	srv.Handle("/endless", forgetest.Route{Header: link("/endless?n=1"), Body: []byte(`["a"]`)})
	for i := 1; i < 10; i++ {
		srv.Handle("/endless?n="+itoa(i), forgetest.Route{Header: link("/endless?n=" + itoa(i+1)), Body: []byte(`["` + itoa(i) + `"]`)})
	}
	// scheme change on the same host
	https := strings.Replace(srv.URL, "http://", "https://", 1)
	srv.Handle("/scheme", forgetest.Route{Header: link(https + "/scheme?page=2"), Body: []byte(`["a"]`)})
	// user info in next
	ui := strings.Replace(srv.URL, "http://", "http://u:p@", 1)
	srv.Handle("/userinfo", forgetest.Route{Header: link(ui + "/userinfo?page=2"), Body: []byte(`["a"]`)})
	// relative next is followed
	srv.Handle("/rel", forgetest.Route{Header: link("rel?page=2"), Body: []byte(`["a"]`)})
	srv.Handle("/rel?page=2", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`["b"]`)})
	// failure on page 2 keeps page 1
	srv.Handle("/fail", forgetest.Route{Header: link("/fail?page=2"), Body: []byte(`["a"]`)})
	srv.Handle("/fail?page=2", forgetest.Route{Status: 404, Header: forgetest.JSON(), Body: []byte(`{"message":"gone"}`)})

	c := newClient(t, forgetest.Fetch(), srv.URL)
	c.MaxPages = 5
	cases := []struct {
		path      string
		items     int
		truncated bool
		reason    string
		err       error
	}{
		{"/loop?page=1", 2, true, "loop", nil},
		{"/rep?page=1", 2, true, "repeats page 1", nil},
		{"/endless", 5, true, "page cap 5", nil},
		{"/scheme", 1, true, "refused", nil},
		{"/userinfo", 1, true, "refused", nil},
		{"/rel", 2, false, "", nil},
		{"/fail", 1, true, "page 2 failed", forge.ErrNotFound},
	}
	for _, tc := range cases {
		items, l, err := forge.Collect(ctx, c, srv.URL+tc.path, arrayPage, nil)
		if !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
			t.Errorf("%s: err = %v, want %v", tc.path, err, tc.err)
		}
		if len(items) != tc.items || l.Truncated != tc.truncated || !strings.Contains(l.Reason, tc.reason) {
			t.Errorf("%s: items=%v listing=%+v", tc.path, items, l)
		}
	}
}

func TestCollectSkipsItemsWithoutKey(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/k", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`["a","","b"]`)})
	c := newClient(t, forgetest.Fetch(), srv.URL)
	items, l, err := forge.Collect(ctx, c, srv.URL+"/k", arrayPage, func(s string) bool { return s != "" })
	if err != nil || len(items) != 2 || l.Skipped != 1 || l.Items != 2 || l.Pages != 1 {
		t.Fatalf("items=%v listing=%+v err=%v", items, l, err)
	}
}

func TestBadBodies(t *testing.T) {
	srv := forgetest.New(t)
	signIn := `<!DOCTYPE html><html><body><form action="/user/login"><input type="password"></form></body></html>`
	srv.Handle("/empty", forgetest.Route{Header: forgetest.JSON()})
	srv.Handle("/space", forgetest.Route{Header: forgetest.JSON(), Body: []byte(" \n\t")})
	srv.Handle("/html", forgetest.Route{Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(signIn)})
	srv.Handle("/page", forgetest.Route{Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(`<html><body>hello</body></html>`)})
	srv.Handle("/big", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`["` + strings.Repeat("a", 10<<20) + `"]`)})
	srv.Handle("/bom", forgetest.Route{Header: forgetest.JSON(), Body: []byte("\xef\xbb\xbf[\"a\"]")})
	srv.Handle("/garbage", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`[1,2`)})
	c := newClient(t, forgetest.Fetch(), srv.URL)
	for path, want := range map[string][]error{
		"/empty":   {forge.ErrBadResponse},
		"/space":   {forge.ErrBadResponse},
		"/html":    {forge.ErrBadResponse, forge.ErrAuth},
		"/page":    {forge.ErrBadResponse},
		"/big":     {forge.ErrBadResponse},
		"/garbage": {forge.ErrBadResponse},
	} {
		_, _, err := forge.Collect(ctx, c, srv.URL+path, arrayPage, nil)
		for _, w := range want {
			if !errors.Is(err, w) {
				t.Errorf("%s: err = %v, want %v", path, err, w)
			}
		}
		if path == "/page" && errors.Is(err, forge.ErrAuth) {
			t.Errorf("/page: a plain HTML page is not a sign-in page")
		}
	}
	var v []string
	if err := c.GetJSON(ctx, srv.URL+"/bom", &v); err == nil {
		t.Error("BOM body decoded by encoding/json, expected a decode error")
	}
	// The fetch client's own cap marks the body truncated.
	fc := forgetest.Fetch()
	fc.MaxBody = 1 << 10
	small := newClient(t, fc, srv.URL)
	if _, err := small.Get(ctx, srv.URL+"/big"); !errors.Is(err, forge.ErrBadResponse) {
		t.Errorf("truncated body: err = %v", err)
	}
}

func TestClassify(t *testing.T) {
	now := time.Now()
	cases := []struct {
		status int
		header http.Header
		body   string
		kind   error
		retry  bool
		msg    string
	}{
		{404, nil, `{"error":"404 Not Found"}`, forge.ErrNotFound, false, "404 Not Found"},
		{410, nil, ``, forge.ErrNotFound, false, ""},
		{401, nil, `{"message":"401 Unauthorized"}`, forge.ErrAuth, false, "401 Unauthorized"},
		{401, nil, ``, forge.ErrAuth, false, ""},
		{403, nil, `{"message":"403 Forbidden - Not authorized!"}`, forge.ErrAuth, false, "403 Forbidden - Not authorized!"},
		{403, http.Header{"Retry-After": {"30"}}, `{}`, forge.ErrRateLimited, true, ""},
		{403, http.Header{"Ratelimit": {`"api";r=0;t=12`}}, `{}`, forge.ErrRateLimited, true, ""},
		{429, http.Header{"Ratelimit": {`"api";r=0;t=12`}}, `{"error":"slow down"}`, forge.ErrRateLimited, true, "slow down"},
		{429, http.Header{"Ratelimit-Resettime": {now.Add(time.Minute).UTC().Format(http.TimeFormat)}}, ``, forge.ErrRateLimited, true, ""},
		{429, http.Header{"Content-Type": {"text/plain"}}, "Search and filtering is seeing a high influx", forge.ErrRateLimited, false, "Search and filtering"},
		{500, nil, `{"message":"500 Internal Server Error"}`, nil, false, "500 Internal Server Error"},
		{404, nil, `{"type": "error", "error": {"message": "No workspace with identifier 'zz'."}}`, forge.ErrNotFound, false, "No workspace"},
		{502, nil, `<html>bad gateway</html>`, nil, false, ""},
	}
	for _, tc := range cases {
		h := tc.header
		if h == nil {
			h = http.Header{}
		}
		e := forge.DefaultClassify(&fetch.Response{URL: "https://x/api/v4/groups?search=a", Status: tc.status, Header: h, Body: []byte(tc.body)})
		if e.Kind != tc.kind {
			t.Errorf("%d %s: kind %v, want %v", tc.status, tc.body, e.Kind, tc.kind)
		}
		if (e.RetryAfter > 0) != tc.retry {
			t.Errorf("%d %v: retry %v", tc.status, tc.header, e.RetryAfter)
		}
		if !strings.HasPrefix(e.Message, tc.msg) {
			t.Errorf("%d: message %q, want prefix %q", tc.status, e.Message, tc.msg)
		}
		if e.Path != "/api/v4/groups" || strings.Contains(e.Error(), "search=") {
			t.Errorf("error leaks the query or lost the path: %q", e.Error())
		}
	}
}

// fetch.Client retries a 429 or 5xx and then returns no response. The status
// must still be classified.
func TestFetchGiveUpIsClassified(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/limited", forgetest.Route{Status: 429, Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte("load shed")})
	srv.Handle("/broken", forgetest.Route{Status: 500, Header: forgetest.JSON(), Body: []byte(`{"message":"500 Internal Server Error"}`)})
	srv.Handle("/wait", forgetest.Route{Status: 429, Header: forgetest.JSON("Retry-After", "3600"), Body: []byte(`{}`)})
	c := newClient(t, forgetest.Fetch(), srv.URL)
	_, err := c.Get(ctx, srv.URL+"/limited?q=x")
	if !errors.Is(err, forge.ErrRateLimited) || !errors.Is(err, fetch.ErrGiveUp) || forge.StatusOf(err) != 429 {
		t.Errorf("429: err = %v", err)
	}
	_, err = c.Get(ctx, srv.URL+"/broken")
	if forge.StatusOf(err) != 500 || errors.Is(err, forge.ErrRateLimited) {
		t.Errorf("500: err = %v", err)
	}
	// A wait longer than MaxWait comes back with the response.
	_, err = c.Get(ctx, srv.URL+"/wait")
	if !errors.Is(err, forge.ErrRateLimited) || forge.RetryAfterOf(err) != time.Hour {
		t.Errorf("long wait: err = %v retry %v", err, forge.RetryAfterOf(err))
	}
	// A Getter without retries returns the 500 itself.
	p := newClient(t, forgetest.Plain{}, srv.URL)
	_, err = p.Get(ctx, srv.URL+"/broken")
	var fe *forge.Error
	if !errors.As(err, &fe) || fe.Status != 500 || fe.Message != "500 Internal Server Error" {
		t.Errorf("plain 500: err = %v", err)
	}
}

func TestRateRecorded(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/r", forgetest.Route{Header: forgetest.JSON("Ratelimit", `"baseline";r=1995;t=600`, "Ratelimit-Policy", `"baseline";q=2000;w=600`), Body: []byte(`{}`)})
	c := newClient(t, forgetest.Fetch(), srv.URL)
	if _, ok := c.Rate(); ok {
		t.Fatal("rate before any request")
	}
	if _, err := c.Get(ctx, srv.URL+"/r"); err != nil {
		t.Fatal(err)
	}
	r, ok := c.Rate()
	if !ok || r.Remaining != 1995 || r.Reset != 600*time.Second {
		t.Fatalf("rate = %+v %v", r, ok)
	}
}

func TestSegmentEscaping(t *testing.T) {
	if got, err := forge.Path("group/sub group/proj"); err != nil || got != "group%2Fsub%20group%2Fproj" {
		t.Errorf("Path = %q %v", got, err)
	}
	if got, err := forge.Path("Grp.Name/Sub.Group/My.Proj"); err != nil || got != "Grp.Name%2FSub.Group%2FMy.Proj" {
		t.Errorf("Path = %q %v", got, err)
	}
	if got, err := forge.Segment("{9196eaf9-6f9d}"); err != nil || got != "%7B9196eaf9-6f9d%7D" {
		t.Errorf("Segment = %q %v", got, err)
	}
	if got, err := forge.Segments("ns/my model", 2); err != nil || got != "ns/my%20model" {
		t.Errorf("Segments = %q %v", got, err)
	}
	for _, bad := range []string{"", ".", "..", "a\x00b", "a\nb"} {
		if _, err := forge.Segment(bad); !errors.Is(err, forge.ErrBadName) {
			t.Errorf("Segment(%q) accepted", bad)
		}
	}
	for _, bad := range []string{"a/../b", "a//b", "/a", "a/"} {
		if _, err := forge.Path(bad); !errors.Is(err, forge.ErrBadName) {
			t.Errorf("Path(%q) accepted", bad)
		}
	}
	if _, err := forge.Segments("a/b/c", 2); !errors.Is(err, forge.ErrBadName) {
		t.Error("Segments accepted 3 parts")
	}
}

func TestWithKind(t *testing.T) {
	e := &forge.Error{Status: 401, Kind: forge.ErrNotFound}
	got := forge.WithKind(e, forge.ErrAuth)
	if !errors.Is(got, forge.ErrAuth) || errors.Is(got, forge.ErrNotFound) || e.Kind != forge.ErrNotFound {
		t.Fatalf("WithKind = %v, original %v", got, e)
	}
	plain := errors.New("x")
	if forge.WithKind(plain, forge.ErrAuth) != plain {
		t.Fatal("WithKind changed a non-forge error")
	}
}

// A Getter that does not follow redirects hands the 3xx to the classifier.
func TestRedirectClassified(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/api/v1/orgs/x", forgetest.Route{Status: 302, Header: http.Header{"Location": {"/user/login?redirect_to=%2Fapi"}}})
	srv.Handle("/api/v4/groups", forgetest.Route{Status: 302, Header: http.Header{"Location": {"https://other.example/x"}}})
	noFollow := forgetest.Plain{HTTP: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	c := newClient(t, noFollow, srv.URL)
	_, err := c.Get(ctx, srv.URL+"/api/v1/orgs/x")
	if !errors.Is(err, forge.ErrAuth) || forge.StatusOf(err) != 302 {
		t.Errorf("sign-in redirect: %v", err)
	}
	_, err = c.Get(ctx, srv.URL+"/api/v4/groups")
	var fe *forge.Error
	if !errors.As(err, &fe) || fe.Kind != nil || fe.Status != 302 {
		t.Errorf("other redirect: %v", err)
	}
}

// A transport failure must not carry the request query into the error text.
func TestTransportErrorDropsURL(t *testing.T) {
	srv := forgetest.New(t)
	c := newClient(t, forgetest.Plain{}, srv.URL)
	srv.Close()
	_, err := c.Get(ctx, srv.URL+"/api/v4/groups?search=secret-term")
	if err == nil || strings.Contains(err.Error(), "secret-term") {
		t.Fatalf("err = %v", err)
	}
	if forge.StatusOf(err) != 0 {
		t.Errorf("status from a dead server: %d", forge.StatusOf(err))
	}
}

// fetch.Client wraps the transport error with %v when it gives up, so the
// *url.Error and its full URL end up in plain text. The query must still go.
func TestFetchTransportErrorDropsQuery(t *testing.T) {
	srv := forgetest.New(t)
	c := newClient(t, forgetest.Fetch(), srv.URL)
	srv.Close()
	_, err := c.Get(ctx, srv.URL+"/api/v4/groups?search=secret-term#frag")
	if err == nil || strings.Contains(err.Error(), "secret-term") || strings.Contains(err.Error(), "frag") {
		t.Fatalf("err = %v", err)
	}
	if !errors.Is(err, fetch.ErrGiveUp) || !strings.Contains(err.Error(), "/api/v4/groups") {
		t.Errorf("err = %v", err)
	}
}
