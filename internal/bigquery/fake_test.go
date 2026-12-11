package bigquery

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBQ is a scripted BigQuery REST server.
type fakeBQ struct {
	mu        sync.Mutex
	dryRuns   int
	queries   int // jobs.query calls that were not dry runs
	results   int // jobs.getQueryResults calls
	jobGets   int
	cancels   int
	bodies    [][]byte // jobs.query bodies, dry runs excluded
	auths     []string
	dryBytes  string
	billed    string // jobs.get totalBytesBilled, "" = absent
	onQuery   func(n int, body map[string]any) (int, string)
	onResults func(n int, r *http.Request) (int, string)
}

func (f *fakeBQ) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/projects/test-project")
	status, out := http.StatusNotFound, `{"error":{"code":404,"message":"no route","errors":[{"reason":"notFound","message":"no route"}]}}`
	switch {
	case r.Method == http.MethodPost && path == "/queries":
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		if m["dryRun"] == true {
			f.mu.Lock()
			f.dryRuns++
			f.mu.Unlock()
			status, out = 200, `{"jobComplete":true,"totalBytesProcessed":"`+f.dryBytes+`","schema":{"fields":[]}}`
			break
		}
		f.mu.Lock()
		f.queries++
		n := f.queries
		f.bodies = append(f.bodies, body)
		f.mu.Unlock()
		status, out = f.onQuery(n, m)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/queries/"):
		f.mu.Lock()
		f.results++
		n := f.results
		f.mu.Unlock()
		status, out = f.onResults(n, r)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/cancel"):
		f.mu.Lock()
		f.cancels++
		f.mu.Unlock()
		status, out = 200, `{}`
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/jobs/"):
		f.mu.Lock()
		f.jobGets++
		f.mu.Unlock()
		status, out = 200, `{"statistics":{"query":{"totalBytesBilled":"`+f.billed+`"}}}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, out)
}

func (f *fakeBQ) counts() (dry, queries, results int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dryRuns, f.queries, f.results
}

// staticTokens is a TokenSource for tests.
type staticTokens struct {
	mu   sync.Mutex
	tok  string
	inv  int
	next string // token after Invalidate, "" = keep
}

func (s *staticTokens) Token(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tok, nil
}

func (s *staticTokens) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inv++
	if s.next != "" {
		s.tok = s.next
	}
}

func newFake(t *testing.T, f *fakeBQ) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New("test-project", "US", &staticTokens{tok: "synthetic-token-0001"})
	if err != nil {
		t.Fatal(err)
	}
	c.BaseURL = srv.URL
	c.PollInterval = time.Millisecond
	c.RetryBase = time.Millisecond
	c.PollTimeout = time.Second
	c.MaxWait = 3 * time.Second
	return c
}

// memMeta is an in-memory Counter that records the highest total it held.
type memMeta struct {
	mu  sync.Mutex
	v   map[string]int64
	max int64
}

func newMeta() *memMeta { return &memMeta{v: map[string]int64{}} }

func (m *memMeta) AddMetaInt(k string, d int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v[k] += d
	if m.v[k] > m.max {
		m.max = m.v[k]
	}
	return m.v[k], nil
}

func (m *memMeta) get() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.v[MetaKey]
}

// Responses of the ghdata 2.7 fixture sequence.
const (
	incompleteJ1 = `{"jobComplete":false,"jobReference":{"projectId":"test-project","jobId":"j1","location":"US"}}`
	schemaGH     = `{"fields":[{"name":"email","type":"STRING"},{"name":"author_name","type":"STRING"},{"name":"repo","type":"STRING"},{"name":"sha","type":"STRING"},{"name":"actors","type":"STRING","mode":"REPEATED"},{"name":"first_seen","type":"TIMESTAMP"},{"name":"last_seen","type":"TIMESTAMP"}]}`
	page1        = `{"jobComplete":true,"schema":` + schemaGH + `,"rows":[{"f":[{"v":"dev@example.com"},{"v":"Example Dev"},{"v":"octocat/Hello-World"},{"v":"568c1eefa4dc9fd321a20d8f2601ea71265d9e15"},{"v":[{"v":"octocat"}]},{"v":"1756684800000000"},{"v":"1756684800000000"}]}],"totalRows":"2","pageToken":"t2","jobReference":{"projectId":"test-project","jobId":"j1","location":"US"}}`
	page2        = `{"jobComplete":true,"schema":` + schemaGH + `,"rows":[{"f":[{"v":"ops@example.com"},{"v":null},{"v":"octocat/Spoon-Knife"},{"v":"0000000000000000000000000000000000000001"},{"v":[]},{"v":"1756684800000000"},{"v":"1756771200000000"}]}],"totalRows":"2","jobReference":{"projectId":"test-project","jobId":"j1","location":"US"}}`
)

func ghQuery() Query {
	return Query{
		SQL:    "SELECT 1 FROM `githubarchive.month.*` WHERE _TABLE_SUFFIX BETWEEN '202401' AND '202401' AND STRPOS(LOWER(payload), @needle) > 0",
		Params: []Param{StringArrayParam("domains", []string{"example.com", "example.org"}), StringParam("needle", "@example.com")},
	}
}
