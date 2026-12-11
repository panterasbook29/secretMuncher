// Package forgetest replays saved forge responses from an httptest server, so
// the forge clients are tested offline against the forges/SPEC.md samples.
// It is imported by tests only.
package forgetest

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// Route is one canned response.
type Route struct {
	Status int
	Header http.Header
	Body   []byte
}

type route struct {
	path  string     // escaped request path, compared exactly
	query url.Values // every listed parameter must match
	resp  Route
}

// Hit is one request the server saw.
type Hit struct {
	Path   string // escaped path as sent
	Query  url.Values
	Header http.Header
}

// Server replays routes. Strings registered with Rewrite are replaced by the
// server URL in served headers and bodies, so saved absolute links point back
// at the test server.
type Server struct {
	*httptest.Server
	mu       sync.Mutex
	routes   []route
	rewrites []string
	hits     []Hit
}

// New starts a server and stops it when the test ends.
func New(t testing.TB) *Server {
	s := &Server{}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Rewrite makes the server replace from with its own URL in responses.
func (s *Server) Rewrite(from string) *Server {
	s.mu.Lock()
	s.rewrites = append(s.rewrites, from)
	s.mu.Unlock()
	return s
}

// Handle registers resp for pattern, "path" or "path?k=v&k2=v2". The path is
// compared with the escaped request path. The route with the most matching
// query parameters wins.
func (s *Server) Handle(pattern string, resp Route) {
	p, q, _ := strings.Cut(pattern, "?")
	vals, _ := url.ParseQuery(q)
	if resp.Status == 0 {
		resp.Status = 200
	}
	s.mu.Lock()
	s.routes = append(s.routes, route{path: p, query: vals, resp: resp})
	s.mu.Unlock()
}

// Hits returns the requests seen so far.
func (s *Server) Hits() []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Hit(nil), s.hits...)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	q := r.URL.Query()
	s.mu.Lock()
	s.hits = append(s.hits, Hit{Path: path, Query: q, Header: r.Header.Clone()})
	best, bestN := -1, -1
	for i, rt := range s.routes {
		if rt.path != path || !matches(rt.query, q) {
			continue
		}
		if len(rt.query) > bestN {
			best, bestN = i, len(rt.query)
		}
	}
	var resp Route
	if best >= 0 {
		resp = s.routes[best].resp
	}
	rewrites := append([]string(nil), s.rewrites...)
	s.mu.Unlock()
	if best < 0 {
		http.Error(w, `{"message":"no test route"}`, http.StatusTeapot)
		return
	}
	body := resp.Body
	for k, vs := range resp.Header {
		for _, v := range vs {
			for _, from := range rewrites {
				v = strings.ReplaceAll(v, from, s.URL)
			}
			w.Header().Add(k, v)
		}
	}
	for _, from := range rewrites {
		body = bytes.ReplaceAll(body, []byte(from), []byte(s.URL))
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(body)
}

func matches(want, got url.Values) bool {
	for k, vs := range want {
		g := append([]string(nil), got[k]...)
		w := append([]string(nil), vs...)
		sort.Strings(g)
		sort.Strings(w)
		if strings.Join(g, "\x00") != strings.Join(w, "\x00") {
			return false
		}
	}
	return true
}

// Read returns testdata/<name>.
func Read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Headers parses a saved header dump (testdata/<name>, "HTTP/2 200" then
// "key: value" lines). Framing headers are dropped because the body is served
// by the test server.
func Headers(t testing.TB, name string) http.Header {
	t.Helper()
	h := http.Header{}
	sc := bufio.NewScanner(bytes.NewReader(Read(t, name)))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "HTTP/") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "content-length", "content-encoding", "transfer-encoding":
			continue
		}
		h.Add(k, strings.TrimSpace(v))
	}
	return h
}

// Replay builds a route from a saved body and, when header is not "", a saved
// header dump whose status line sets the status.
func Replay(t testing.TB, body, header string) Route {
	t.Helper()
	r := Route{Status: 200, Body: Read(t, body), Header: JSON()}
	if header == "" {
		return r
	}
	r.Header = Headers(t, header)
	first, _, _ := strings.Cut(string(Read(t, header)), "\n")
	if f := strings.Fields(first); len(f) >= 2 && strings.HasPrefix(f[0], "HTTP/") {
		n, err := strconv.Atoi(f[1])
		if err != nil {
			t.Fatalf("%s: status line %q", header, first)
		}
		r.Status = n
	}
	return r
}

// JSON is a header set with a JSON content type plus extra pairs.
func JSON(kv ...string) http.Header {
	h := http.Header{"Content-Type": {"application/json"}}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

// Fetch returns the production HTTP client with pacing and retries off.
func Fetch() *fetch.Client {
	c := fetch.New("")
	c.MinInterval = 0
	c.MaxRetries = 0
	return c
}

// Plain is a Getter that makes one request and returns any status as is. It
// stands for a Getter without retries (the self-hosted safe client).
type Plain struct{ HTTP *http.Client }

// Get implements forge.Getter.
func (p Plain) Get(ctx context.Context, u string, headers map[string]string) (*fetch.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	c := p.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return &fetch.Response{URL: u, Status: resp.StatusCode, Header: resp.Header, Body: body}, nil
}
