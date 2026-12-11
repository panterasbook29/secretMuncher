package fetch

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// signedQuery mimics the bearer parts of Azure SAS, AWS and GitHub signed links.
const signedQuery = "sig=SECRETSIG&se=2030-01-01&X-Amz-Signature=SECRETAMZ&signature=1.SECRETGH"

// hostServer is an httptest server reachable under a fake host name.
type hostServer struct {
	*httptest.Server
	hits atomic.Int64
	mu   sync.Mutex
	seen []http.Header // request headers, in order
}

func (h *hostServer) headers() []http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]http.Header(nil), h.seen...)
}

// fakeNet maps "<name>:<port>" to loopback servers so tests can use distinct
// host names (a.test, b.test) without DNS.
type fakeNet struct {
	addrs map[string]string
}

func newFakeNet() *fakeNet { return &fakeNet{addrs: map[string]string{}} }

func (f *fakeNet) serve(t *testing.T, host string, fn http.HandlerFunc) *hostServer {
	t.Helper()
	hs := &hostServer{}
	hs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hs.hits.Add(1)
		hs.mu.Lock()
		hs.seen = append(hs.seen, r.Header.Clone())
		hs.mu.Unlock()
		fn(w, r)
	}))
	t.Cleanup(hs.Close)
	f.addrs[host+":80"] = hs.Listener.Addr().String()
	return hs
}

func (f *fakeNet) client(t *testing.T) *Client {
	t.Helper()
	d := &net.Dialer{}
	c := New("")
	c.MinInterval = 0
	c.MaxRetries = 0
	c.HTTP = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			real, ok := f.addrs[addr]
			if !ok {
				return nil, errors.New("fakeNet: unknown host " + addr)
			}
			return d.DialContext(ctx, network, real)
		},
	}}
	return c
}

func refuse(hosts ...string) func(string) error {
	return func(h string) error {
		for _, x := range hosts {
			if h == x {
				return errors.New("not in rules of engagement")
			}
		}
		return nil
	}
}

func assertNoSecret(t *testing.T, s string) {
	t.Helper()
	for _, bad := range []string{"SECRET", "sig=", "se=", "X-Amz-Signature", "signature="} {
		if strings.Contains(s, bad) {
			t.Errorf("text holds signed query part %q: %s", bad, s)
		}
	}
}

func TestGuardInitialHost(t *testing.T) {
	n := newFakeNet()
	b := n.serve(t, "b.test", func(w http.ResponseWriter, r *http.Request) {})
	c := n.client(t)
	c.MaxRetries = 4 // a guard refusal must not be retried
	c.Guard = refuse("b.test")
	start := time.Now()
	_, err := c.Get(context.Background(), "http://B.test/x?"+signedQuery, nil)
	if !errors.Is(err, ErrGuard) {
		t.Fatalf("err = %v, want ErrGuard", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("guard refusal was retried (%s)", time.Since(start))
	}
	if b.hits.Load() != 0 {
		t.Errorf("guarded host got %d requests", b.hits.Load())
	}
	assertNoSecret(t, err.Error())

	if _, err := c.Get(AllowHost(context.Background()), "http://b.test/x", nil); err != nil {
		t.Fatalf("AllowHost request: %v", err)
	}
	if b.hits.Load() != 1 {
		t.Errorf("approved request not sent")
	}
}

func TestGuardRedirectHop(t *testing.T) {
	n := newFakeNet()
	b := n.serve(t, "b.test", func(w http.ResponseWriter, r *http.Request) {})
	a := n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-b":
			http.Redirect(w, r, "http://b.test/blob?"+signedQuery, http.StatusFound)
		case "/to-a":
			http.Redirect(w, r, "/final?"+signedQuery, http.StatusFound)
		default:
			w.Write([]byte("ok"))
		}
	})
	c := n.client(t)
	c.RawDir = t.TempDir()
	var asked []string
	var mu sync.Mutex
	c.Guard = func(h string) error {
		mu.Lock()
		asked = append(asked, h)
		mu.Unlock()
		return refuse("b.test")(h)
	}

	_, err := c.Get(context.Background(), "http://a.test/to-b", nil)
	if !errors.Is(err, ErrGuard) {
		t.Fatalf("A to B: err = %v, want ErrGuard", err)
	}
	if b.hits.Load() != 0 {
		t.Errorf("guarded redirect target got %d requests", b.hits.Load())
	}
	assertNoSecret(t, err.Error())

	r, err := c.Get(context.Background(), "http://a.test/to-a", nil)
	if err != nil || string(r.Body) != "ok" {
		t.Fatalf("A to A: %v", err)
	}
	if a.hits.Load() != 3 {
		t.Errorf("a.test hits = %d, want 3", a.hits.Load())
	}
	if strings.Join(asked, ",") != "a.test,b.test,a.test,a.test" {
		t.Errorf("guard asked about %v", asked)
	}
	// The archive is named by a hash and holds only the body.
	assertDirHasNoSecret(t, c.RawDir)

	if _, err := c.Get(AllowHost(context.Background()), "http://a.test/to-b", nil); err != nil {
		t.Errorf("AllowHost redirect: %v", err)
	}
}

func assertDirHasNoSecret(t *testing.T, dir string) {
	t.Helper()
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		assertNoSecret(t, p)
		if !info.IsDir() {
			b, _ := os.ReadFile(p)
			assertNoSecret(t, string(b))
		}
		return nil
	})
}

func TestCredentialsNeverCrossHosts(t *testing.T) {
	for _, header := range []string{"PRIVATE-TOKEN", "Authorization", "X-Subscription-Token", "X-API-KEY"} {
		t.Run(header, func(t *testing.T) {
			n := newFakeNet()
			b := n.serve(t, "b.test", func(w http.ResponseWriter, r *http.Request) {})
			sub := n.serve(t, "x.a.test", func(w http.ResponseWriter, r *http.Request) {})
			a := n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/other":
					http.Redirect(w, r, "http://b.test/", http.StatusFound)
				case "/sub":
					http.Redirect(w, r, "http://x.a.test/", http.StatusFound)
				case "/same":
					http.Redirect(w, r, "/done", http.StatusMovedPermanently)
				}
			})
			c := n.client(t)
			h := map[string]string{header: "tok-synthetic"}
			for _, path := range []string{"/other", "/sub"} {
				_, err := c.Get(context.Background(), "http://a.test"+path, h)
				if !errors.Is(err, ErrRedirectRefused) {
					t.Errorf("%s: err = %v, want ErrRedirectRefused", path, err)
				}
			}
			if b.hits.Load()+sub.hits.Load() != 0 {
				t.Errorf("second host got a request carrying %s", header)
			}
			if _, err := c.Get(context.Background(), "http://a.test/same", h); err != nil {
				t.Fatalf("same-host redirect: %v", err)
			}
			seen := a.headers()
			if got := seen[len(seen)-1].Get(header); got != "tok-synthetic" {
				t.Errorf("same-host hop lost %s", header)
			}
			// Without credentials a cross-host redirect is still followed.
			if _, err := c.Get(context.Background(), "http://a.test/other", nil); err != nil || b.hits.Load() != 1 {
				t.Errorf("plain cross-host redirect: %v, hits %d", err, b.hits.Load())
			}
		})
	}
}

func TestCredentialURLRefused(t *testing.T) {
	n := newFakeNet()
	a := n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://user:pw@a.test/x", http.StatusFound)
	})
	c := n.client(t)
	_, err := c.Get(context.Background(), "http://user:SECRETPW@a.test/", nil)
	if !errors.Is(err, ErrCredentialURL) || strings.Contains(err.Error(), "SECRETPW") {
		t.Errorf("userinfo URL: %v", err)
	}
	if a.hits.Load() != 0 {
		t.Errorf("request with userinfo was sent")
	}
	if _, err := c.Get(context.Background(), "http://a.test/", nil); !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("redirect to userinfo URL: %v", err)
	}
}

func TestHostIntervalOverride(t *testing.T) {
	n := newFakeNet()
	n.serve(t, "slow.test", func(w http.ResponseWriter, r *http.Request) {})
	n.serve(t, "fast.test", func(w http.ResponseWriter, r *http.Request) {})
	c := n.client(t)
	c.SetHostInterval("SLOW.test", 300*time.Millisecond)
	timed := func(host string) time.Duration {
		start := time.Now()
		for range 3 {
			if _, err := c.Get(context.Background(), "http://"+host+"/", nil); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start)
	}
	if d := timed("slow.test"); d < 550*time.Millisecond {
		t.Errorf("slow.test: 3 requests in %s, want >= 600ms of pacing", d)
	}
	if d := timed("fast.test"); d > 250*time.Millisecond {
		t.Errorf("fast.test: 3 requests in %s, override leaked", d)
	}
	if got := c.intervalFor(mustURL(t, "http://other.test:8080/")); got != c.MinInterval {
		t.Errorf("default interval = %s", got)
	}
	c.SetHostInterval("other.test:8080", time.Second)
	if got := c.intervalFor(mustURL(t, "http://other.test:8080/")); got != time.Second {
		t.Errorf("host:port override = %s", got)
	}
}

func TestDoRetriesUnchanged(t *testing.T) {
	n := newFakeNet()
	var calls atomic.Int64
	n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	c := n.client(t)
	c.MaxRetries = 1
	r, err := c.Get(context.Background(), "http://a.test/", nil)
	if err != nil || string(r.Body) != "ok" || calls.Load() != 2 {
		t.Fatalf("retry: %v, calls %d", err, calls.Load())
	}
}

func TestDoErrorHasNoQuery(t *testing.T) {
	n := newFakeNet()
	n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	c := n.client(t)
	_, err := c.Get(context.Background(), "http://a.test/p?"+signedQuery, nil)
	if !errors.Is(err, ErrGiveUp) {
		t.Fatalf("err = %v", err)
	}
	assertNoSecret(t, err.Error())
	_, err = c.Get(context.Background(), "http://nowhere.test/p?"+signedQuery, nil)
	if err == nil {
		t.Fatal("unknown host succeeded")
	}
	assertNoSecret(t, err.Error())
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@h.test/a/b?sig=x#frag": "https://h.test/a/b?(query removed)",
		"https://h.test/a":                  "https://h.test/a",
		"https://h.test/a?":                 "https://h.test/a?(query removed)",
		"::":                                "(unparsable url)",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNoRedirectClient(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("/elsewhere", http.StatusFound))
	defer srv.Close()
	resp, err := NoRedirectClient().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/elsewhere" {
		t.Errorf("got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestWithoutRedirects(t *testing.T) {
	n := newFakeNet()
	b := n.serve(t, "b.test", func(w http.ResponseWriter, r *http.Request) {})
	n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://b.test/x?"+signedQuery, http.StatusFound)
	})
	c := n.client(t)
	c.RawDir = t.TempDir()
	req, _ := http.NewRequest(http.MethodGet, "http://a.test/", nil)
	r, err := c.Once(WithoutRedirects(context.Background()), req)
	if err != nil || r.Status != http.StatusFound {
		t.Fatalf("got %v %v", r, err)
	}
	if b.hits.Load() != 0 || r.RawPath != "" {
		t.Errorf("redirect followed or archived")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// "b.test." is the same host as "b.test" to DNS. The trailing dot must not
// slip past the guard, on the first request or on a redirect hop.
func TestGuardTrailingDot(t *testing.T) {
	n := newFakeNet()
	b := n.serve(t, "b.test", func(w http.ResponseWriter, r *http.Request) {})
	n.addrs["b.test.:80"] = n.addrs["b.test:80"]
	n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://B.test./x", http.StatusFound)
	})
	c := n.client(t)
	c.Guard = refuse("b.test")
	if _, err := c.Get(context.Background(), "http://b.test./", nil); !errors.Is(err, ErrGuard) {
		t.Errorf("initial host with trailing dot: %v", err)
	}
	if _, err := c.Get(context.Background(), "http://a.test/", nil); !errors.Is(err, ErrGuard) {
		t.Errorf("hop to host with trailing dot: %v", err)
	}
	if _, err := c.Download(context.Background(), "http://b.test./f", io.Discard, 10, ""); !errors.Is(err, ErrGuard) {
		t.Errorf("download from host with trailing dot: %v", err)
	}
	if b.hits.Load() != 0 {
		t.Errorf("guarded host got %d requests", b.hits.Load())
	}
}

// A client whose own policy does not follow redirects gets the 3xx back. The
// hop contacts nobody, so neither the guard nor the credential rule refuses it.
func TestCallerRedirectPolicyFirst(t *testing.T) {
	n := newFakeNet()
	b := n.serve(t, "b.test", func(w http.ResponseWriter, r *http.Request) {})
	n.serve(t, "a.test", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://b.test/x?"+signedQuery, http.StatusFound)
	})
	c := n.client(t)
	c.HTTP.CheckRedirect = NoRedirectClient().CheckRedirect
	c.Guard = refuse("b.test")
	for _, h := range []map[string]string{nil, {"PRIVATE-TOKEN": "tok-synthetic"}} {
		r, err := c.Get(context.Background(), "http://a.test/", h)
		if err != nil || r.Status != http.StatusFound {
			t.Errorf("headers %v: got %v, %v, want the 302", h, r, err)
		}
	}
	if b.hits.Load() != 0 {
		t.Errorf("redirect target contacted")
	}
}

func TestGiveUpCarriesStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := New("")
	c.MaxRetries = 0
	_, err := c.Get(context.Background(), srv.URL+"/x?token=synthetic", nil)
	var he *HTTPError
	if !errors.Is(err, ErrGiveUp) || !errors.As(err, &he) || he.Status != http.StatusTooManyRequests {
		t.Fatalf("want ErrGiveUp wrapping HTTPError 429, got %v", err)
	}
	if strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("query string leaked into the error: %v", err)
	}
}
