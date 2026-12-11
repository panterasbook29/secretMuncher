package pypi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// rpcAnswer is what the fake XML-RPC endpoint sends for one argument.
type rpcAnswer struct {
	status int
	file   string
	body   string
	header map[string]string
}

// rpcServer answers POST /pypi by the string argument in the call body and
// records what it was sent.
type rpcServer struct {
	mu      sync.Mutex
	bodies  []string
	ctypes  []string
	paths   []string
	hits    atomic.Int64
	answers map[string]rpcAnswer
	srv     *httptest.Server
}

func newRPC(t *testing.T, answers map[string]rpcAnswer) *rpcServer {
	s := &rpcServer{answers: answers}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.bodies = append(s.bodies, string(b))
		s.ctypes = append(s.ctypes, r.Header.Get("Content-Type"))
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		var a rpcAnswer
		found := false
		for arg, ans := range s.answers {
			if strings.Contains(string(b), "<string>"+arg+"</string>") {
				a, found = ans, true
			}
		}
		if !found {
			w.WriteHeader(500)
			return
		}
		body := []byte(a.body)
		if a.file != "" {
			var err error
			if body, err = os.ReadFile(filepath.Join("testdata", a.file)); err != nil {
				t.Error(err)
			}
		}
		for k, v := range a.header {
			w.Header().Set(k, v)
		}
		if a.status == 0 {
			a.status = 200
		}
		w.WriteHeader(a.status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func rpcClient(s *rpcServer) *Client {
	fc := fetch.New("")
	fc.MinInterval = 0
	fc.MaxRetries = 0
	return &Client{G: fc, P: registry.FetchPoster{C: fc}, Base: s.srv.URL}
}

func TestUserPackages(t *testing.T) {
	s := newRPC(t, map[string]rpcAnswer{
		"nateprewitt": {file: "pypi_xmlrpc_user_packages_nateprewitt.xml"},
		"nobody":      {file: "pypi_xmlrpc_user_packages_unknown.xml"},
	})
	c := rpcClient(s)
	ctx := context.Background()
	got, err := c.UserPackages(ctx, "nateprewitt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 || got[0] != (Role{Role: "Owner", Project: "pipenv"}) || got[5] != (Role{Role: "Maintainer", Project: "httpbin"}) {
		t.Fatalf("%+v", got)
	}
	empty, err := c.UserPackages(ctx, "nobody")
	if err != nil || len(empty) != 0 {
		t.Fatalf("unknown user: %+v %v", empty, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paths[0] != "POST /pypi" || s.ctypes[0] != "text/xml" {
		t.Fatalf("sent %q %q", s.paths[0], s.ctypes[0])
	}
	want := "<?xml version='1.0'?><methodCall><methodName>user_packages</methodName><params><param><value><string>nateprewitt</string></value></param></params></methodCall>"
	if s.bodies[0] != want {
		t.Fatalf("body %q", s.bodies[0])
	}
}

func TestPackageRoles(t *testing.T) {
	s := newRPC(t, map[string]rpcAnswer{"requests": {file: "pypi_xmlrpc_package_roles_requests.xml"}})
	got, err := rpcClient(s).PackageRoles(context.Background(), "requests")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1] != (Role{Role: "Owner", User: "Lukasa"}) {
		t.Fatalf("%+v", got)
	}
}

func TestXMLRPCFaultsAndErrors(t *testing.T) {
	challenge, err := os.ReadFile(filepath.Join("testdata", "pypi_user_page_client_challenge.html"))
	if err != nil {
		t.Fatal(err)
	}
	s := newRPC(t, map[string]rpcAnswer{
		"faulty":    {file: "pypi_xmlrpc_fault.xml"},
		"limited":   {status: 429, header: map[string]string{"Retry-After": "2"}},
		"gone":      {status: 404},
		"challenge": {body: string(challenge), header: map[string]string{"Content-Type": "text/html"}},
		"scalar":    {body: `<methodResponse><params><param><value><int>3</int></value></param></params></methodResponse>`},
		"triple":    {body: `<methodResponse><params><param><value><array><data><value><array><data><value>a</value><value>b</value><value>c</value></data></array></value></data></array></value></param></params></methodResponse>`},
		"notstring": {body: `<methodResponse><params><param><value><array><data><value><array><data><value><int>1</int></value><value>b</value></data></array></value></data></array></value></param></params></methodResponse>`},
	})
	c := rpcClient(s)
	ctx := context.Background()

	_, err = c.UserPackages(ctx, "faulty")
	var f *Fault
	if !errors.As(err, &f) || f.Code != -32601 || !strings.Contains(f.String, "method not found") {
		t.Fatalf("fault: %v", err)
	}
	if _, err := c.UserPackages(ctx, "limited"); !errors.Is(err, registry.ErrRateLimited) {
		t.Fatalf("429: %v", err)
	}
	if _, err := c.UserPackages(ctx, "gone"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
	if _, err := c.UserPackages(ctx, "challenge"); !errors.Is(err, ErrChallenge) {
		t.Fatalf("challenge: %v", err)
	}
	for _, u := range []string{"scalar", "triple", "notstring"} {
		if _, err := c.UserPackages(ctx, u); !errors.Is(err, registry.ErrMalformed) {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestXMLRPCOff(t *testing.T) {
	s := newRPC(t, nil)
	c := rpcClient(s)
	c.P = nil
	if _, err := c.UserPackages(context.Background(), "someone"); !errors.Is(err, ErrNoXMLRPC) {
		t.Fatalf("%v", err)
	}
	if s.hits.Load() != 0 {
		t.Fatal("request sent with XML-RPC off")
	}
}

func TestXMLRPCRateLimitWait(t *testing.T) {
	s := newRPC(t, map[string]rpcAnswer{
		"first": {file: "pypi_xmlrpc_user_packages_unknown.xml", header: map[string]string{
			"Ratelimit": `"xmlrpc.client-0";r=4;t=0, "xmlrpc.client-1";r=0;t=37`,
		}},
		"second": {file: "pypi_xmlrpc_user_packages_unknown.xml"},
	})
	c := rpcClient(s)
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	ctx := context.Background()
	if _, err := c.UserPackages(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 0 {
		t.Fatalf("waited before the first call: %v", waits)
	}
	if _, err := c.UserPackages(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 || waits[0] < 30*time.Second || waits[0] > 37*time.Second {
		t.Fatalf("waits %v", waits)
	}
	// A cancelled context stops the wait.
	c.sleep = nil
	c.notBefore = time.Now().Add(time.Hour)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.UserPackages(cctx, "second"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestExhaustedWait(t *testing.T) {
	cases := map[string]time.Duration{
		`"xmlrpc.client-0";r=4;t=0, "xmlrpc.client-1";r=49;t=59`: 0,
		`"xmlrpc.client-0";r=0;t=1, "xmlrpc.client-1";r=49;t=59`: time.Second,
		`"xmlrpc.client-0";r=0;t=1, "xmlrpc.client-1";r=0;t=59`:  59 * time.Second,
		`"xmlrpc.client-1";r=0;t=99999`:                          maxXMLRPCWait,
		`"x";r=0;t=-5`:                                           0,
		`"x";r=0`:                                                0,
		`"x";t=9`:                                                0,
		`garbage;;;=,,r=0;t=3`:                                   0,
		``:                                                       0,
		`"x"; r = 0 ; t = 3`:                                     3 * time.Second,
	}
	for h, want := range cases {
		if got := exhaustedWait(h); got != want {
			t.Errorf("%q: got %s, want %s", h, got, want)
		}
	}
}

func TestDecodeResponseHostile(t *testing.T) {
	ok := `<?xml version='1.0'?><methodResponse><params><param><value><string>a &amp; b</string></value></param></params></methodResponse>`
	if v, err := DecodeResponse([]byte(ok)); err != nil || v.Str != "a & b" {
		t.Fatalf("%+v %v", v, err)
	}
	bare := `<methodResponse><params><param><value>untyped</value></param></params></methodResponse>`
	if v, err := DecodeResponse([]byte(bare)); err != nil || v.Kind != KString || v.Str != "untyped" {
		t.Fatalf("bare: %+v %v", v, err)
	}
	laughs := `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>` +
		`<methodResponse><params><param><value><string>&lol2;</string></value></param></params></methodResponse>`
	external := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` +
		`<methodResponse><params><param><value><string>&xxe;</string></value></param></params></methodResponse>`
	undefined := `<methodResponse><params><param><value><string>&xxe;</string></value></param></params></methodResponse>`
	deep := `<methodResponse><params><param><value>` + strings.Repeat(`<array><data><value>`, 10000) + `x` +
		strings.Repeat(`</value></data></array>`, 10000) + `</value></param></params></methodResponse>`
	wide := `<methodResponse><params><param><value><array><data>` + strings.Repeat(`<value>x</value>`, maxXMLValues+1) +
		`</data></array></value></param></params></methodResponse>`
	cases := map[string]string{
		"entity expansion": laughs,
		"external entity":  external,
		"undefined entity": undefined,
		"10000 deep":       deep,
		"too many values":  wide,
		"two params":       `<methodResponse><params><param><value>a</value></param><param><value>b</value></param></params></methodResponse>`,
		"trailing":         `<methodResponse><params><param><value>a</value></param></params></methodResponse><x/>`,
		"unknown type":     `<methodResponse><params><param><value><blob>a</blob></value></param></params></methodResponse>`,
		"bad int":          `<methodResponse><params><param><value><int>x</int></value></param></params></methodResponse>`,
		"bad bool":         `<methodResponse><params><param><value><boolean>2</boolean></value></param></params></methodResponse>`,
		"two types":        `<methodResponse><params><param><value><int>1</int><int>2</int></value></param></params></methodResponse>`,
		"text and type":    `<methodResponse><params><param><value>x<int>1</int></value></param></params></methodResponse>`,
		"markup in string": `<methodResponse><params><param><value><string><b/></string></value></param></params></methodResponse>`,
		"empty":            ``,
		"html":             `<html><body>hi</body></html>`,
		"fault not struct": `<methodResponse><fault><value><string>x</string></value></fault></methodResponse>`,
		"truncated":        `<methodResponse><params><param><value><array><data>`,
	}
	for name, body := range cases {
		start := time.Now()
		_, err := DecodeResponse([]byte(body))
		if !errors.Is(err, registry.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
		if strings.Contains(errString(err), "lollollol") {
			t.Errorf("%s: entity expanded", name)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestDecodeResponseScalars(t *testing.T) {
	body := `<methodResponse><params><param><value><struct>
	  <member><name>i</name><value><i4> 42 </i4></value></member>
	  <member><name>b</name><value><boolean>1</boolean></value></member>
	  <member><name>d</name><value><double>1.5</double></value></member>
	  <member><name>n</name><value><nil/></value></member>
	  <member><name>t</name><value><dateTime.iso8601>20200101T00:00:00</dateTime.iso8601></value></member>
	  <member><name>e</name><value><array><data></data></array></value></member>
	</struct></value></param></params></methodResponse>`
	v, err := DecodeResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	m := v.Struct
	if v.Kind != KStruct || m["i"].Int != 42 || !m["b"].Bool || m["d"].Str != "1.5" || m["n"].Kind != KNil ||
		m["t"].Kind != KDateTime || m["e"].Kind != KArray || len(m["e"].Array) != 0 {
		t.Fatalf("%+v", v)
	}
}

func FuzzDecodeResponse(f *testing.F) {
	for _, n := range []string{
		"pypi_xmlrpc_user_packages_nateprewitt.xml", "pypi_xmlrpc_user_packages_unknown.xml",
		"pypi_xmlrpc_fault.xml", "pypi_xmlrpc_package_roles_requests.xml",
	} {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "b">]><methodResponse/>`))
	f.Add([]byte(`<methodResponse><params><param><value><struct><member><name>a</name><value><nil/></value></member></struct></value></param></params></methodResponse>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := DecodeResponse(b)
		if err != nil {
			var fault *Fault
			if !errors.As(err, &fault) && !errors.Is(err, registry.ErrMalformed) {
				t.Fatalf("unclassified error: %v", err)
			}
			if fault != nil && len(fault.String) > 203 {
				t.Fatalf("fault text not clipped: %d bytes", len(fault.String))
			}
			return
		}
		if d := depth(v); d > maxXMLDepth+1 {
			t.Fatalf("depth %d passed the cap", d)
		}
	})
}

func depth(v Value) int {
	d := 0
	for _, c := range v.Array {
		d = max(d, depth(c))
	}
	for _, c := range v.Struct {
		d = max(d, depth(c))
	}
	return d + 1
}
