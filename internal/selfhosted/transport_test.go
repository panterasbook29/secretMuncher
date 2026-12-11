package selfhosted

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

func ok200(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

func TestNewClientRefusesPermissivePolicy(t *testing.T) {
	for _, n := range []string{"0.0.0.0/0", "0.0.0.0/8", "::/0"} {
		p := &testPolicy{nets: []netip.Prefix{netip.MustParsePrefix(n)}}
		if _, err := NewClient(p, Options{}); !errors.Is(err, ErrPermissivePolicy) {
			t.Errorf("policy %s: err = %v", n, err)
		}
	}
	if _, err := NewClient(nil, Options{}); err == nil {
		t.Error("nil policy accepted")
	}
}

// refusedAddrs is every range of the verifier attack list, plus the forms that
// embed an IPv4 address in IPv6.
var refusedAddrs = []string{
	"127.0.0.1", "127.255.255.254", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255",
	"192.168.0.1", "192.168.255.255", "169.254.0.1", "169.254.169.254", "100.64.0.1", "100.127.255.254",
	"100.100.100.200", "0.0.0.0", "0.1.2.3", "224.0.0.1", "239.255.255.250", "255.255.255.255",
	"240.0.0.1", "192.0.0.192", "168.63.129.16", "198.18.0.1",
	"::", "::1", "fc00::1", "fd00:ec2::254", "fdff:ffff::1", "fe80::1", "febf::1", "fec0::1", "ff02::1",
	"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0", "::ffff:8.8.8.8",
	"::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1",
	"2002:7f00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:db8::1", "100::1",
}

func TestAddrPolicyRefusesNonPublic(t *testing.T) {
	deny := &testPolicy{}
	for _, s := range refusedAddrs {
		ip := netip.MustParseAddr(s)
		if _, ok := addrAllowed(ip, deny); ok {
			t.Errorf("%s allowed by the default policy", s)
		}
		if IsPublic(ip) {
			t.Errorf("IsPublic(%s) = true", s)
		}
	}
	if _, ok := addrAllowed(netip.MustParseAddr("fe80::1%eth0"), deny); ok {
		t.Error("zoned link-local allowed")
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if _, ok := addrAllowed(netip.MustParseAddr(s), deny); !ok {
			t.Errorf("public %s refused", s)
		}
	}
}

func TestAddrPolicyExplicitNetblock(t *testing.T) {
	p := &testPolicy{nets: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16")}}
	dial, ok := addrAllowed(netip.MustParseAddr("::ffff:127.0.0.1"), p)
	if !ok || dial != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("mapped loopback through an explicit v4 netblock: %v %v", dial, ok)
	}
	if _, ok := addrAllowed(netip.MustParseAddr("10.1.2.3"), p); !ok {
		t.Error("listed private netblock refused")
	}
	for _, s := range []string{"10.2.0.1", "169.254.169.254", "64:ff9b::7f00:1", "::1"} {
		if _, ok := addrAllowed(netip.MustParseAddr(s), p); ok {
			t.Errorf("%s allowed though its netblock is not listed", s)
		}
	}
	// The unspecified address and multicast are never dialled, whatever the RoE.
	all := &testPolicy{nets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
	for _, s := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0", "224.0.0.1", "ff02::1"} {
		if _, ok := addrAllowed(netip.MustParseAddr(s), all); ok {
			t.Errorf("%s allowed", s)
		}
	}
}

// TestClientRefusesResolvedNonPublic resolves a host to each refused address
// and checks that nothing is dialled. 0.0.0.0 and the mapped forms of
// 127.0.0.1 would reach the counting server if they were dialled.
func TestClientRefusesResolvedNonPublic(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	port := serverPort(t, srv)
	p := &testPolicy{}
	p.allowHost("victim.example.test", "0.0.0.0", "::ffff:127.0.0.1", "::1", "127.0.0.1", "64:ff9b::7f00:1")
	p.allowPort(port)
	c, res := newLoopClient(t, p, Options{})
	for _, s := range refusedAddrs {
		res.set("victim.example.test", s)
		c.hosts = map[string]*hostState{} // a fresh lookup for each answer
		_, err := c.Do(context.Background(), Request{URL: "http://victim.example.test:" + strconv.Itoa(port) + "/"})
		if !errors.Is(err, ErrAddrNotAllowed) {
			t.Errorf("%s: err = %v", s, err)
		}
	}
	for _, lit := range []string{"0.0.0.0", "[::ffff:127.0.0.1]", "[::1]", "127.0.0.1", "[64:ff9b::7f00:1]"} {
		_, err := c.Do(context.Background(), Request{URL: "http://" + lit + ":" + strconv.Itoa(port) + "/"})
		if !errors.Is(err, ErrAddrNotAllowed) {
			t.Errorf("literal %s: err = %v", lit, err)
		}
	}
	if n := cnt.n.Load(); n != 0 {
		t.Fatalf("%d requests reached the server", n)
	}
}

func TestMixedAnswerRefused(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	for _, order := range [][]string{{"127.0.0.1", "10.0.0.5"}, {"192.168.1.1", "127.0.0.1"}, {"127.0.0.1", "169.254.169.254"}} {
		c, res := newLoopClient(t, p, Options{})
		res.set(svcHost, order...)
		_, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/"})
		if !errors.Is(err, ErrAddrNotAllowed) {
			t.Errorf("%v: err = %v", order, err)
		}
	}
	if n := cnt.n.Load(); n != 0 {
		t.Fatalf("%d requests reached the server", n)
	}
}

// TestDNSRebindingPinned answers the allowed address first and a private one
// after. The client must resolve once and keep dialling the first answer.
func TestDNSRebindingPinned(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	res := newResolver()
	res.setFunc(svcHost, func(call int) []netip.Addr {
		if call == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	})
	// Keep-alives off, so every request dials again.
	c, _ := newLoopClient(t, p, Options{Resolver: res})
	c.secure.Transport.(*http.Transport).DisableKeepAlives = true
	for i := 0; i < 3; i++ {
		r, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/"})
		if err != nil || r.Status != 200 {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if got := res.count(svcHost); got != 1 {
		t.Fatalf("resolved %d times, want 1", got)
	}
	if cnt.n.Load() != 3 {
		t.Fatalf("server saw %d requests", cnt.n.Load())
	}
}

func TestRedirectsNeverFollowed(t *testing.T) {
	other, otherCnt := loopServer(t, http.HandlerFunc(ok200))
	var otherPathHits atomic.Int64
	var srvURL string
	srv, cnt := loopServer(t, serve(map[string]http.HandlerFunc{
		"/to-other-host": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, svcURL(t, other).String()+"/", http.StatusFound)
		},
		"/to-other-port": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/", http.StatusFound)
		},
		"/to-same-host": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srvURL+"/landing", http.StatusMovedPermanently)
		},
		"/to-file": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		},
		"/to-metadata": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://169.254.169.254/latest/", http.StatusTemporaryRedirect)
		},
		"/landing": func(w http.ResponseWriter, r *http.Request) { otherPathHits.Add(1) },
	}))
	srvURL = svcURL(t, srv).String()
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	p.allowPort(serverPort(t, other))
	c, _ := newLoopClient(t, p, Options{})
	paths := []string{"/to-other-host", "/to-other-port", "/to-same-host", "/to-file", "/to-metadata"}
	for _, path := range paths {
		r, err := c.Do(context.Background(), Request{URL: srvURL + path})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if r.Status < 300 || r.Status > 399 || r.Header.Get("Location") == "" {
			t.Errorf("%s: status %d location %q; the redirect must come back as data", path, r.Status, r.Header.Get("Location"))
		}
	}
	if otherCnt.n.Load() != 0 || otherPathHits.Load() != 0 {
		t.Fatalf("a redirect was followed: other server %d, same-host target %d", otherCnt.n.Load(), otherPathHits.Load())
	}
	if cnt.n.Load() != int64(len(paths)) {
		t.Fatalf("server saw %d requests, want %d", cnt.n.Load(), len(paths))
	}
}

func TestProxyEnvironmentIgnored(t *testing.T) {
	proxy, proxyCnt := loopServer(t, http.HandlerFunc(ok200))
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	p.allowPort(serverPort(t, proxy))
	c, _ := newLoopClient(t, p, Options{})
	for _, hc := range []*http.Client{c.secure, c.insecure} {
		if hc.Transport.(*http.Transport).Proxy != nil {
			t.Fatal("transport has a proxy function")
		}
	}
	if _, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/"}); err != nil {
		t.Fatal(err)
	}
	if proxyCnt.n.Load() != 0 || cnt.n.Load() != 1 {
		t.Fatalf("proxy saw %d, origin saw %d", proxyCnt.n.Load(), cnt.n.Load())
	}
}

func TestPortsOnlyDefaultAndListed(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	c, _ := newLoopClient(t, loopPolicy(), Options{})
	_, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/"})
	if !errors.Is(err, ErrPortNotAllowed) {
		t.Fatalf("unlisted port: err = %v", err)
	}
	if cnt.n.Load() != 0 {
		t.Fatal("request sent to an unlisted port")
	}
	if !c.ports["80"] || !c.ports["443"] || len(c.ports) != 2 {
		t.Fatalf("default ports = %v", c.ports)
	}
}

func TestPolicyRefusingHostSendsNothing(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := &testPolicy{nets: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{})
	origin := svcURL(t, srv)
	ctx := context.Background()
	if _, err := c.Do(ctx, Request{URL: origin.String() + "/"}); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("Do: %v", err)
	}
	if _, err := Identify(ctx, c, origin.Host, []Product{ProductGitLab, ProductGitea}); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("Identify: %v", err)
	}
	if _, err := ListGitLab(ctx, c, origin, 0); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("ListGitLab: %v", err)
	}
	if _, err := ListGitea(ctx, c, origin, ProductGitea, 0); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("ListGitea: %v", err)
	}
	if _, _, err := ListJenkins(ctx, c, origin); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("ListJenkins: %v", err)
	}
	if _, err := DetectDotGit(ctx, c, origin); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("DetectDotGit: %v", err)
	}
	if n := cnt.n.Load(); n != 0 {
		t.Fatalf("server saw %d requests with the host refused", n)
	}
}

// TestRequestHygiene checks what reaches the server: GET or HEAD, no body, no
// cookie (even after Set-Cookie), no credential header, the generic agent.
func TestRequestHygiene(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	var bodies [][]byte
	srv, cnt := loopServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen, bodies = append(seen, r.Clone(context.Background())), append(bodies, b)
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "_gitlab_session", Value: "abc"})
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{})
	base := svcURL(t, srv).String()
	ctx := context.Background()
	for _, m := range []string{http.MethodGet, http.MethodGet, http.MethodHead} {
		if _, err := c.Do(ctx, Request{Method: m, URL: base + "/x"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Get(ctx, base+"/y", map[string]string{"accept": "application/json"}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, "PATCH", "OPTIONS", "CONNECT"} {
		if _, err := c.Do(ctx, Request{Method: m, URL: base + "/x"}); !errors.Is(err, ErrMethod) {
			t.Errorf("%s: err = %v", m, err)
		}
	}
	for _, h := range []string{"Authorization", "Cookie", "PRIVATE-TOKEN", "Proxy-Authorization", "X-Api-Key"} {
		if _, err := c.Get(ctx, base+"/x", map[string]string{h: "synthetic-token"}); !errors.Is(err, ErrHeaderNotAllow) {
			t.Errorf("header %s: err = %v", h, err)
		}
	}
	if cnt.n.Load() != 4 {
		t.Fatalf("server saw %d requests, want 4", cnt.n.Load())
	}
	for i, r := range seen {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			t.Errorf("request %d method %s", i, r.Method)
		}
		if len(bodies[i]) != 0 || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
			t.Errorf("request %d carried a body", i)
		}
		for _, h := range []string{"Cookie", "Authorization", "Proxy-Authorization", "Private-Token"} {
			if r.Header.Get(h) != "" {
				t.Errorf("request %d carried %s", i, h)
			}
		}
		if ua := r.Header.Get("User-Agent"); ua != fetch.DefaultUA {
			t.Errorf("request %d user agent %q", i, ua)
		}
	}
}

func TestUserinfoAndSchemeNeverRequested(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	logPath := t.TempDir() + "/requests.jsonl"
	c, _ := newLoopClient(t, p, Options{LogPath: logPath})
	port := strconv.Itoa(serverPort(t, srv))
	ctx := context.Background()
	for _, u := range []string{
		"http://user:synthetic-pass-0001@" + svcHost + ":" + port + "/",
		"http://synthetic-token-0001@" + svcHost + ":" + port + "/",
		"http://" + svcHost + ":" + port + "@127.0.0.1:" + port + "/",
	} {
		_, err := c.Do(ctx, Request{URL: u})
		if !errors.Is(err, ErrUserinfo) {
			t.Errorf("%s: err = %v", u, err)
		}
		if err != nil && strings.Contains(err.Error(), "synthetic") {
			t.Errorf("error repeats the credential: %v", err)
		}
	}
	for _, u := range []string{"file:///etc/passwd", "ftp://" + svcHost + "/", "gopher://" + svcHost + "/", "//" + svcHost + "/", "https:" + svcHost} {
		if _, err := c.Do(ctx, Request{URL: u}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if cnt.n.Load() != 0 {
		t.Fatal("a refused URL reached the server")
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Fatalf("refused requests were logged as sent: %s", b)
	}
}

func readLog(t *testing.T, path string) []logEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []logEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e logEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("log line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

func TestRequestLog(t *testing.T) {
	srv, _ := loopServer(t, serve(map[string]http.HandlerFunc{
		"/ok":   func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "12345") },
		"/gone": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) },
		"/slow": func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
	}))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	logPath := t.TempDir() + "/sub/requests.jsonl"
	c, _ := newLoopClient(t, p, Options{LogPath: logPath})
	base := svcURL(t, srv).String()
	ctx := context.Background()
	if _, err := c.Do(ctx, Request{URL: base + "/ok?private_token=synthetic-0001&x=1#frag"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(ctx, Request{Method: http.MethodHead, URL: base + "/gone"}); err != nil {
		t.Fatal(err)
	}
	_, err := c.Do(ctx, Request{URL: base + "/slow?sig=synthetic-0002", Timeout: 200 * time.Millisecond})
	if err == nil {
		t.Fatal("slow request did not time out")
	}
	if strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("error holds the query: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(logPath)
	if bytes.Contains(raw, []byte("synthetic")) || bytes.Contains(raw, []byte("frag")) {
		t.Fatalf("log holds a query or fragment: %s", raw)
	}
	es := readLog(t, logPath)
	if len(es) != 3 {
		t.Fatalf("%d log lines, want 3", len(es))
	}
	want := []logEntry{
		{Method: "GET", URL: base + "/ok", Status: 200, Bytes: 5},
		{Method: "HEAD", URL: base + "/gone", Status: 410},
		{Method: "GET", URL: base + "/slow", Status: 200},
	}
	for i, w := range want {
		e := es[i]
		if e.Method != w.Method || e.URL != w.URL || e.Status != w.Status || e.Bytes != w.Bytes {
			t.Errorf("line %d = %+v, want %+v", i, e, w)
		}
		if _, err := time.Parse(time.RFC3339Nano, e.Time); err != nil {
			t.Errorf("line %d time %q", i, e.Time)
		}
	}
	if es[2].Error == "" {
		t.Error("the timed-out request has no error in the log")
	}
}

func TestBodyCapOnLargePage(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 9<<20)
	srv, _ := loopServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(big) }))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{})
	r, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Truncated || len(r.Body) != 8<<20 {
		t.Fatalf("truncated=%v len=%d, want the 8 MiB default cap", r.Truncated, len(r.Body))
	}
}

// TestGzipBombCappedOnDecodedBytes serves 64 MiB of zeros gzip-compressed (about
// 64 KiB on the wire). The cap must stop the decoded stream.
func TestGzipBombCappedOnDecodedBytes(t *testing.T) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	chunk := make([]byte, 1<<20)
	for i := 0; i < 64; i++ {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()
	bomb := buf.Bytes()
	var asked atomic.Bool
	srv, _ := loopServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"))
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(bomb)
	}))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{})
	r, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/", MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if !asked.Load() {
		t.Fatal("transport did not ask for gzip, so it would not decode")
	}
	if !r.Truncated || len(r.Body) != 1<<20 || r.Body[0] != 0 {
		t.Fatalf("truncated=%v len=%d first=%v: the cap must apply to decoded bytes", r.Truncated, len(r.Body), r.Body[:1])
	}
}

func TestSlowBodyAndSlowHeadersCut(t *testing.T) {
	srv, _ := loopServer(t, serve(map[string]http.HandlerFunc{
		"/loris": func(w http.ResponseWriter, r *http.Request) {
			for {
				if _, err := w.Write([]byte("x")); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		},
		"/late": func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		},
	}))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{HeaderTimeout: 200 * time.Millisecond})
	base := svcURL(t, srv).String()
	start := time.Now()
	r, err := c.Do(context.Background(), Request{URL: base + "/loris", Timeout: 300 * time.Millisecond})
	if err == nil || r == nil || !r.Truncated {
		t.Fatalf("slow body: resp=%v err=%v; want a cut, truncated response", r != nil, err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("slow body took %v", el)
	}
	start = time.Now()
	if _, err := c.Do(context.Background(), Request{URL: base + "/late"}); err == nil {
		t.Fatal("slow headers: no error")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("slow headers took %v", el)
	}
}

type fakeCounter struct {
	mu    sync.Mutex
	total int64
}

func (f *fakeCounter) AddMetaInt(key string, d int64) (int64, error) {
	if key != MetaKeyRequests {
		return 0, errors.New("unexpected key")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.total += d
	return f.total, nil
}

func TestRequestCaps(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	base := svcURL(t, srv).String()
	ctx := context.Background()

	c, _ := newLoopClient(t, p, Options{MaxPerHost: 3})
	for i := 0; i < 3; i++ {
		if _, err := c.Do(ctx, Request{URL: base + "/"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Do(ctx, Request{URL: base + "/"}); !errors.Is(err, ErrHostBudget) {
		t.Fatalf("per-host cap: %v", err)
	}
	c.LimitHost(svcHost, 10) // never raises
	if _, err := c.Do(ctx, Request{URL: base + "/"}); !errors.Is(err, ErrHostBudget) {
		t.Fatalf("LimitHost raised the cap: %v", err)
	}
	if c.Sent(svcHost) != 3 || cnt.n.Load() != 3 {
		t.Fatalf("sent %d, server %d", c.Sent(svcHost), cnt.n.Load())
	}

	// The run cap spans hosts, and the meta counter carries it across reruns.
	ctr := &fakeCounter{total: 8}
	c2, _ := newLoopClient(t, p, Options{MaxRequests: 10, Counter: ctr})
	other := "http://127.0.0.1:" + strconv.Itoa(serverPort(t, srv)) + "/"
	for _, u := range []string{base + "/", other} {
		if _, err := c2.Do(ctx, Request{URL: u}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c2.Do(ctx, Request{URL: other}); !errors.Is(err, ErrRunBudget) {
		t.Fatalf("run cap: %v", err)
	}
	if cnt.n.Load() != 5 {
		t.Fatalf("server saw %d", cnt.n.Load())
	}

	c3, _ := newLoopClient(t, p, Options{})
	c3.LimitHost(svcHost, 1)
	_, _ = c3.Do(ctx, Request{URL: base + "/"})
	if _, err := c3.Do(ctx, Request{URL: base + "/"}); !errors.Is(err, ErrHostBudget) {
		t.Fatalf("LimitHost: %v", err)
	}
}

func TestHostWallClock(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	var now atomic.Int64
	now.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	c, _ := newLoopClient(t, p, Options{Now: func() time.Time { return time.Unix(0, now.Load()) }})
	base := svcURL(t, srv).String() + "/"
	if _, err := c.Do(context.Background(), Request{URL: base}); err != nil {
		t.Fatal(err)
	}
	now.Add(int64(11 * time.Minute))
	if _, err := c.Do(context.Background(), Request{URL: base}); !errors.Is(err, ErrHostWallClock) {
		t.Fatalf("err = %v", err)
	}
	if cnt.n.Load() != 1 {
		t.Fatal("request sent after the wall clock")
	}
}

func TestMinIntervalAndOneAtATime(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	var inFlight, maxInFlight atomic.Int64
	srv, _ := loopServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		inFlight.Add(-1)
	}))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	const gap = 80 * time.Millisecond
	c, _ := newLoopClient(t, p, Options{MinInterval: gap})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Do(context.Background(), Request{URL: svcURL(t, srv).String() + "/"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if maxInFlight.Load() != 1 {
		t.Fatalf("%d requests in flight at once to one host", maxInFlight.Load())
	}
	for i := 1; i < len(times); i++ {
		if d := times[i].Sub(times[i-1]); d < gap-10*time.Millisecond {
			t.Fatalf("requests %d and %d only %v apart", i-1, i, d)
		}
	}
}

func TestRateLimitStopsHost(t *testing.T) {
	srv, cnt := loopServer(t, serve(map[string]http.HandlerFunc{
		"/429": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
		"/503": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	}))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	ctx := context.Background()
	for _, path := range []string{"/429", "/503"} {
		c, _ := newLoopClient(t, p, Options{})
		r, err := c.Do(ctx, Request{URL: svcURL(t, srv).String() + path})
		if err != nil || r.Status < 429 {
			t.Fatalf("%s: %v", path, err)
		}
		if _, err := c.Do(ctx, Request{URL: svcURL(t, srv).String() + "/"}); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("%s: next request err = %v", path, err)
		}
	}
	if cnt.n.Load() != 2 {
		t.Fatalf("server saw %d", cnt.n.Load())
	}
	c, _ := newLoopClient(t, p, Options{})
	stop := errors.New("blocked page")
	c.StopHost(svcHost, stop)
	if _, err := c.Do(ctx, Request{URL: svcURL(t, srv).String() + "/"}); !errors.Is(err, stop) {
		t.Fatalf("StopHost: %v", err)
	}
}

func tlsServer(t *testing.T) (*httptest.Server, *counting) {
	t.Helper()
	c := &counting{h: http.HandlerFunc(ok200)}
	s := httptest.NewUnstartedServer(c)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, c
}

func TestTLSVerifiedByDefault(t *testing.T) {
	srv, cnt := tlsServer(t)
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{})
	_, err := c.Do(context.Background(), Request{URL: srv.URL + "/"})
	var te *TLSError
	if !errors.As(err, &te) {
		t.Fatalf("err = %v, want *TLSError", err)
	}
	if st, ok := StateOf(err); !ok || st != StateTLSError {
		t.Fatalf("StateOf = %q %v", st, ok)
	}
	if te.Issuer == "" || !strings.Contains(strings.Join(te.SANs, ","), "127.0.0.1") {
		t.Errorf("certificate evidence missing: %+v", te)
	}
	if cnt.n.Load() != 0 {
		t.Fatal("a request went through an unverified connection")
	}

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c2, _ := newLoopClient(t, p, Options{RootCAs: pool})
	if r, err := c2.Do(context.Background(), Request{URL: srv.URL + "/"}); err != nil || r.Status != 200 {
		t.Fatalf("trusted root: %v", err)
	}

	pi := loopPolicy()
	pi.allowPort(serverPort(t, srv))
	pi.allowInsecure("127.0.0.1")
	c3, _ := newLoopClient(t, pi, Options{})
	if r, err := c3.Do(context.Background(), Request{URL: srv.URL + "/"}); err != nil || r.Status != 200 {
		t.Fatalf("insecure_tls host: %v", err)
	}
	if c3.secure.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
		t.Fatal("the default transport skips verification")
	}
}

// TestTLSErrorStopsHost checks that a certificate failure is not retried: the
// next request returns the same *TLSError without a new connection.
func TestTLSErrorStopsHost(t *testing.T) {
	var conns atomic.Int64
	s := httptest.NewUnstartedServer(http.HandlerFunc(ok200))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	p := loopPolicy()
	p.allowPort(serverPort(t, s))
	c, _ := newLoopClient(t, p, Options{})
	for i := 0; i < 3; i++ {
		_, err := c.Do(context.Background(), Request{URL: s.URL + "/"})
		if st, ok := StateOf(err); !ok || st != StateTLSError {
			t.Fatalf("request %d: err = %v", i, err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections, want 1: a TLS failure was retried", n)
	}
	if c.Sent("127.0.0.1") != 1 {
		t.Fatalf("sent = %d", c.Sent("127.0.0.1"))
	}
}

// TestTrailingDotSharesHostState checks that `host.` and `host` are one host
// for the cap, the spacing and the policy.
func TestTrailingDotSharesHostState(t *testing.T) {
	srv, cnt := loopServer(t, http.HandlerFunc(ok200))
	p := loopPolicy()
	p.allowPort(serverPort(t, srv))
	c, _ := newLoopClient(t, p, Options{MaxPerHost: 2})
	port := strconv.Itoa(serverPort(t, srv))
	ctx := context.Background()
	for _, h := range []string{svcHost, svcHost + "."} {
		if _, err := c.Do(ctx, Request{URL: "http://" + h + ":" + port + "/"}); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
	_, err := c.Do(ctx, Request{URL: "http://" + strings.ToUpper(svcHost) + ".:" + port + "/"})
	if !errors.Is(err, ErrHostBudget) {
		t.Fatalf("third spelling: err = %v, want the shared per-host cap", err)
	}
	if cnt.n.Load() != 2 || c.Sent(svcHost+".") != 2 {
		t.Fatalf("server saw %d, sent %d", cnt.n.Load(), c.Sent(svcHost+"."))
	}
}

func TestIsDialError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	p := loopPolicy()
	p.allowPort(port)
	c, _ := newLoopClient(t, p, Options{})
	_, err = c.Do(context.Background(), Request{URL: "http://" + svcHost + ":" + strconv.Itoa(port) + "/"})
	if err == nil || !IsDialError(err) {
		t.Fatalf("closed port: err = %v, IsDialError = %v", err, IsDialError(err))
	}
	if IsDialError(ErrAddrNotAllowed) || IsDialError(&TLSError{}) {
		t.Fatal("a refusal or a TLS error counts as a dial error")
	}
}
