package selfhosted

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

// Every test that sends a request goes to an httptest server on 127.0.0.1,
// reached only because testPolicy lists 127.0.0.1/32 explicitly. The default
// policy of the package refuses loopback, so nothing here can reach anything
// else even by mistake.

// svcHost is a name the stub resolver maps to 127.0.0.1. Tests use it where a
// real host name matters (proxy selection, rebinding, Host header).
const svcHost = "svc.example.test"

type testPolicy struct {
	hosts    map[string]bool
	nets     []netip.Prefix
	ports    []int
	insecure map[string]bool
}

func (p *testPolicy) AllowsHost(h string) bool { return p.hosts[h] }

func (p *testPolicy) AllowsIP(ip netip.Addr) bool {
	for _, n := range p.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *testPolicy) ExtraPorts() []int             { return p.ports }
func (p *testPolicy) InsecureTLS(h string) bool     { return p.insecure[h] }
func (p *testPolicy) allowPort(port int)            { p.ports = append(p.ports, port) }
func (p *testPolicy) allowHost(hosts ...string)     { setAll(&p.hosts, hosts) }
func (p *testPolicy) allowInsecure(hosts ...string) { setAll(&p.insecure, hosts) }

func setAll(m *map[string]bool, keys []string) {
	if *m == nil {
		*m = map[string]bool{}
	}
	for _, k := range keys {
		(*m)[k] = true
	}
}

// loopPolicy allows 127.0.0.1 only, under its own name and svcHost.
func loopPolicy() *testPolicy {
	p := &testPolicy{nets: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	p.allowHost("127.0.0.1", svcHost)
	return p
}

// stubResolver answers from a table. A function entry lets a test change the
// answer between calls (DNS rebinding).
type stubResolver struct {
	mu    sync.Mutex
	calls map[string]int
	table map[string]func(call int) []netip.Addr
}

func newResolver() *stubResolver {
	r := &stubResolver{calls: map[string]int{}, table: map[string]func(int) []netip.Addr{}}
	r.set(svcHost, "127.0.0.1")
	return r
}

func (r *stubResolver) set(host string, addrs ...string) {
	var ips []netip.Addr
	for _, a := range addrs {
		ips = append(ips, netip.MustParseAddr(a))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.table[host] = func(int) []netip.Addr { return ips }
}

func (r *stubResolver) setFunc(host string, f func(call int) []netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.table[host] = f
}

func (r *stubResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func (r *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls[host]++
	f, ok := r.table[host]
	if !ok {
		return nil, errors.New("stub resolver: no such host")
	}
	return f(r.calls[host]), nil
}

// counting wraps a handler and counts the requests that reached it.
type counting struct {
	n atomic.Int64
	h http.Handler
}

func (c *counting) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.n.Add(1)
	c.h.ServeHTTP(w, r)
}

// loopServer starts a counting httptest server on 127.0.0.1.
func loopServer(t *testing.T, h http.Handler) (*httptest.Server, *counting) {
	t.Helper()
	c := &counting{h: h}
	s := httptest.NewServer(c)
	t.Cleanup(s.Close)
	return s, c
}

func serverPort(t testing.TB, s *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// svcURL is the server's URL under svcHost.
func svcURL(t testing.TB, s *httptest.Server) *url.URL {
	t.Helper()
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(svcHost, strconv.Itoa(serverPort(t, s)))}
}

// newLoopClient builds a client for tests: no spacing between requests, the
// stub resolver, and a request log in a temp dir. opt fields that are set win.
func newLoopClient(t *testing.T, p *testPolicy, opt Options) (*Client, *stubResolver) {
	t.Helper()
	res, ok := opt.Resolver.(*stubResolver)
	if !ok || res == nil {
		res = newResolver()
		opt.Resolver = res
	}
	if opt.MinInterval == 0 {
		opt.MinInterval = -1
	}
	if opt.LogPath == "" {
		opt.LogPath = filepath.Join(t.TempDir(), "requests.jsonl")
	}
	c, err := NewClient(p, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, res
}

// serve builds a mux from path to handler func.
func serve(routes map[string]http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	for p, f := range routes {
		mux.HandleFunc(p, f)
	}
	return mux
}
