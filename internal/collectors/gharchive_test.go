package collectors

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/bigquery"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// arcTestEnv is testEnv for fuzz targets, which have a testing.F.
func arcTestEnv(tb testing.TB) *engine.Env {
	tb.Helper()
	d, err := run.Create(filepath.Join(tb.TempDir(), "r"), run.Config{Company: "Acme Corp", Domains: []string{"acme.com"}})
	if err != nil {
		tb.Fatal(err)
	}
	s, err := store.Open(d.DB())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	return &engine.Env{Run: d, Store: s, HTTP: fetch.New(""), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// arcFake is a scripted BigQuery REST server for the GH Archive collector.
type arcFake struct {
	mu        sync.Mutex
	requests  int
	dry       int
	queries   int
	results   int
	dryBytes  string
	bodies    []map[string]any // jobs.query bodies, dry runs excluded
	onQuery   func(n int, month string, body map[string]any) (int, string)
	onResults func(n int, r *http.Request) (int, string)
}

var arcSuffixRe = regexp.MustCompile(`_TABLE_SUFFIX = '([0-9]{6})'`)

func (f *arcFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.requests++
	f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/projects/test-project")
	status, out := 404, `{"error":{"code":404,"message":"no route","errors":[{"reason":"notFound","message":"no route"}]}}`
	switch {
	case r.Method == http.MethodPost && path == "/queries":
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		f.mu.Lock()
		if m["dryRun"] == true {
			f.dry++
			status, out = 200, `{"jobComplete":true,"totalBytesProcessed":"`+f.dryBytes+`","schema":{"fields":[]}}`
			f.mu.Unlock()
			break
		}
		f.queries++
		n := f.queries
		f.bodies = append(f.bodies, m)
		f.mu.Unlock()
		month := ""
		if sql, _ := m["query"].(string); arcSuffixRe.MatchString(sql) {
			month = arcSuffixRe.FindStringSubmatch(sql)[1]
		}
		status, out = f.onQuery(n, month, m)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/queries/"):
		f.mu.Lock()
		f.results++
		n := f.results
		f.mu.Unlock()
		status, out = f.onResults(n, r)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/cancel"):
		status, out = 200, `{}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, out)
}

func (f *arcFake) count() (requests, dry, queries, results int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, f.dry, f.queries, f.results
}

func (f *arcFake) body(i int) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[i]
}

const arcSchemaJSON = `{"fields":[{"name":"email","type":"STRING"},{"name":"author_name","type":"STRING"},{"name":"repo","type":"STRING"},{"name":"sha","type":"STRING"},` +
	`{"name":"pushes","type":"RECORD","mode":"REPEATED","fields":[{"name":"actor","type":"STRING"},{"name":"pushed_at","type":"TIMESTAMP"},{"name":"dist","type":"STRING"},{"name":"push_size","type":"INTEGER"},{"name":"listed","type":"INTEGER"}]}]}`

// arcFixPush is one push of a fixture row. at is Unix seconds.
type arcFixPush struct {
	actor        string
	at           int64
	dist         string // "" = NULL
	size, listed int64
}

type arcFixRow struct {
	email, name, repo, sha string
	pushes                 []arcFixPush
}

func arcCell(v string) string {
	q, _ := json.Marshal(v)
	return `{"v":` + string(q) + `}`
}

func (r arcFixRow) json() string {
	var ps []string
	for _, p := range r.pushes {
		dist := `{"v":null}`
		if p.dist != "" {
			dist = arcCell(p.dist)
		}
		size, listed := arcCell(strconv.FormatInt(p.size, 10)), arcCell(strconv.FormatInt(p.listed, 10))
		if p.size == 0 {
			size, listed = `{"v":null}`, `{"v":null}`
		}
		ps = append(ps, `{"v":{"f":[`+arcCell(p.actor)+`,`+arcCell(strconv.FormatInt(p.at*1e6, 10))+`,`+dist+`,`+size+`,`+listed+`]}}`)
	}
	return `{"f":[` + arcCell(r.email) + `,` + arcCell(r.name) + `,` + arcCell(r.repo) + `,` + arcCell(r.sha) + `,{"v":[` + strings.Join(ps, ",") + `]}]}`
}

// arcPage renders a complete results page billed at billed bytes.
func arcPage(rows []arcFixRow, billed, token string) string {
	var b strings.Builder
	b.WriteString(`{"jobComplete":true,"totalBytesBilled":"` + billed + `","jobReference":{"projectId":"test-project","jobId":"j1","location":"US"},"schema":` + arcSchemaJSON + `,"rows":[`)
	for i, r := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(r.json())
	}
	b.WriteString(`]`)
	if token != "" {
		b.WriteString(`,"pageToken":"` + token + `"`)
	}
	b.WriteString(`}`)
	return b.String()
}

// arcSetup points the collectors at a fake server with a synthetic project
// and token, a pinned clock and fast client timings.
func arcSetup(t *testing.T, f *arcFake, vars map[string]string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if f.dryBytes == "" {
		f.dryBytes = "2147483648"
	}
	oldGet, oldTune, oldNow := arcGetenv, arcTune, arcNow
	arcGetenv = func(k string) string { return vars[k] }
	arcTune = func(c *bigquery.Client) {
		c.BaseURL = srv.URL
		c.PollInterval, c.RetryBase = time.Millisecond, time.Millisecond
		c.PollTimeout, c.MaxWait = time.Second, 3*time.Second
	}
	arcNow = func() time.Time { return time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { arcGetenv, arcTune, arcNow = oldGet, oldTune, oldNow })
}

func arcVars(extra ...string) map[string]string {
	m := map[string]string{"MUNCHER_BQ_PROJECT": "test-project", "MUNCHER_BQ_TOKEN": "synthetic-token-0001"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func arcEngine(env *engine.Env, conc int) *engine.Engine {
	return &engine.Engine{Env: env, Collectors: []engine.Collector{GHArchivePlan{}, GHArchive{}},
		Opts: engine.Options{MaxRounds: 10, MaxDepth: 8, Concurrency: conc, MaxAttempts: 3}}
}

func arcCompany(t *testing.T, s *store.Store) {
	t.Helper()
	if _, _, err := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", map[string]any{"seed": true}, 0); err != nil {
		t.Fatal(err)
	}
}

func arcGaps(t *testing.T, s *store.Store, collector string) []store.Gap {
	t.Helper()
	all, err := s.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Gap
	for _, g := range all {
		if g.Collector == collector {
			out = append(out, g)
		}
	}
	return out
}

func arcHasGap(gs []store.Gap, part string) bool {
	for _, g := range gs {
		if strings.Contains(g.Reason, part) {
			return true
		}
	}
	return false
}

func arcLookup(t *testing.T, s *store.Store, kind, platform, key string) store.Entity {
	t.Helper()
	id, err := s.Lookup(kind, platform, key)
	if err != nil || id == 0 {
		t.Fatalf("no %s %s:%s (%v)", kind, platform, key, err)
	}
	e, err := s.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func arcAbsent(t *testing.T, s *store.Store, kind, platform, key string) {
	t.Helper()
	if id, _ := s.Lookup(kind, platform, key); id != 0 {
		t.Errorf("%s %s:%s should not exist", kind, platform, key)
	}
}

func arcEvidence(t *testing.T, s *store.Store, id int64, feature string) []store.Evidence {
	t.Helper()
	ev, err := s.Evidence(id)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Evidence
	for _, e := range ev {
		if e.Feature == feature {
			out = append(out, e)
		}
	}
	return out
}

func arcMatchPts(t *testing.T, s *store.Store, pid, aid int64) (float64, bool) {
	t.Helper()
	ms, err := s.Matches(pid, aid)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Feature == featArcMatch {
			return m.Points, true
		}
	}
	return 0, false
}

func arcSHA(c string) string { return strings.Repeat(c, 40) }

func arcHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Day d of March 2024 at noon, Unix seconds.
func arcDay(d int) int64 { return time.Date(2024, 3, d, 12, 0, 0, 0, time.UTC).Unix() }

func arcParam(t *testing.T, body map[string]any, name string) []string {
	t.Helper()
	ps, _ := body["queryParameters"].([]any)
	for _, p := range ps {
		m, _ := p.(map[string]any)
		if m["name"] != name {
			continue
		}
		pv, _ := m["parameterValue"].(map[string]any)
		av, _ := pv["arrayValues"].([]any)
		var out []string
		for _, v := range av {
			vm, _ := v.(map[string]any)
			s, _ := vm["value"].(string)
			out = append(out, s)
		}
		return out
	}
	t.Fatalf("no parameter %s in %v", name, body)
	return nil
}

// Without MUNCHER_BQ_PROJECT: one gap, no request, no slice.
func TestGHArchiveNotConfigured(t *testing.T) {
	f := &arcFake{}
	arcSetup(t, f, map[string]string{})
	env := testEnv(t)
	arcCompany(t, env.Store)
	for i := 0; i < 2; i++ {
		if err := arcEngine(env, 2).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	gaps, _ := env.Store.Gaps()
	if len(gaps) != 1 || gaps[0].Collector != "gharchive_plan" || !strings.Contains(gaps[0].Reason, "MUNCHER_BQ_PROJECT") {
		t.Fatalf("gaps: %+v", gaps)
	}
	if n, _, _, _ := f.count(); n != 0 {
		t.Fatalf("%d requests without a project", n)
	}
	if ss, _ := env.Store.Entities(arcKind); len(ss) != 0 {
		t.Fatalf("slices without a project: %d", len(ss))
	}
}

func TestGHArchiveWindow(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name, from, to string
		now            time.Time
		first, last    string // newest and oldest month, "" for none
		n              int
		gap            string
		bad            bool
	}{
		{name: "default", now: now, first: "202510", last: "202210", n: 37},
		{name: "one month", from: "202403", to: "202403", now: now, first: "202403", last: "202403", n: 1},
		{name: "reversed", from: "202405", to: "202401", now: now, bad: true},
		{name: "not a month", from: "2024-01", now: now, bad: true},
		{name: "month 13", to: "202413", now: now, bad: true},
		{name: "before 2015", from: "201011", to: "201502", now: now, first: "201502", last: "201501", n: 2},
		{name: "after the trim", from: "202509", to: "202612", now: now, first: "202510", last: "202509", n: 2, gap: "after 202510"},
		{name: "future", from: "202401", to: "202412", now: time.Date(2024, 6, 15, 0, 0, 0, 0, time.UTC), first: "202406", last: "202401", n: 6, gap: "in the future"},
		{name: "zero months", from: "202511", to: "202602", now: now, n: 0, gap: "is empty"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			old := arcGetenv
			arcGetenv = func(k string) string { return map[string]string{arcFromVar: c.from, arcToVar: c.to}[k] }
			defer func() { arcGetenv = old }()
			ms, gaps, err := arcWindow(c.now)
			if c.bad {
				if !errors.Is(err, engine.ErrNotConfigured) {
					t.Fatalf("want ErrNotConfigured, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(ms) != c.n || (c.n > 0 && (ms[0] != c.first || ms[len(ms)-1] != c.last)) {
				t.Fatalf("months %v", ms)
			}
			for i := 1; i < len(ms); i++ {
				if ms[i] >= ms[i-1] {
					t.Fatalf("not newest first: %v", ms)
				}
			}
			if c.gap != "" && !strings.Contains(strings.Join(gaps, "|"), c.gap) {
				t.Fatalf("gaps %v, want %q", gaps, c.gap)
			}
		})
	}
}

// Domains are a typed array parameter: a quote or a percent sign never
// reaches the SQL text, and the month literal is validated.
func TestGHArchiveQueryParameterized(t *testing.T) {
	odd := []string{"ac'me.com", "100%.example", `x"; DROP TABLE t; --.com`}
	q, err := arcQuery("202401", odd)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range odd {
		if strings.Contains(q.SQL, d) {
			t.Fatalf("domain %q spliced into SQL", d)
		}
	}
	if !strings.Contains(q.SQL, "_TABLE_SUFFIX = '202401'") || !strings.Contains(q.SQL, "UNNEST(@domains)") || !strings.Contains(q.SQL, "`githubarchive.month.*`") {
		t.Fatalf("sql: %s", q.SQL)
	}
	b, _ := json.Marshal(q.Params)
	var ps []map[string]any
	_ = json.Unmarshal(b, &ps)
	if got := arcParam(t, map[string]any{"queryParameters": toAnySlice(ps)}, "domains"); strings.Join(got, "|") != strings.Join(odd, "|") {
		t.Fatalf("parameter values %v", got)
	}
	for _, m := range []string{"201412", "2024'1", "202413", "", "20240"} {
		if _, err := arcQuery(m, []string{"acme.com"}); err == nil {
			t.Errorf("month %q accepted", m)
		}
	}
	if _, err := arcQuery("202401", nil); err == nil {
		t.Error("a query without domains was built")
	}
	// Seed domains a query may not carry are filtered, never sent.
	if arcValidDomains(odd) {
		t.Error("odd domains passed the check")
	}
}

func toAnySlice(ms []map[string]any) []any {
	out := make([]any, len(ms))
	for i, m := range ms {
		out[i] = m
	}
	return out
}

func TestGHArchiveAccepts(t *testing.T) {
	cases := []struct {
		c    engine.Collector
		e    store.Entity
		want bool
	}{
		{GHArchive{}, store.Entity{Kind: arcKind, Platform: arcPlatform, Key: "202401"}, true},
		{GHArchive{}, store.Entity{Kind: arcKind, Platform: "forcepush", Key: "pushes"}, false},
		{GHArchive{}, store.Entity{Kind: arcKind, Platform: "forcepush", Key: "202401"}, false},
		{GHArchive{}, store.Entity{Kind: arcKind, Platform: arcPlatform, Key: "pushes"}, false},
		{GHArchivePlan{}, store.Entity{Kind: KCompany, Key: "acme"}, true},
		{GHArchivePlan{}, store.Entity{Kind: KDomain, Key: "acme.com", Data: map[string]any{"seed": true}}, true},
		{GHArchivePlan{}, store.Entity{Kind: KDomain, Key: "acme.net", Depth: 1}, false},
		{GHArchivePlan{}, store.Entity{Kind: arcKind, Platform: "forcepush", Key: "pushes"}, false},
	}
	for _, c := range cases {
		if got := c.c.Accepts(nil, c.e); got != c.want {
			t.Errorf("%s accepts %s:%s:%s = %v", c.c.Name(), c.e.Kind, c.e.Platform, c.e.Key, got)
		}
	}
	if engine.SourceOf(GHArchive{}) != "bigquery" || engine.SourceOf(GHArchivePlan{}) != "bigquery" || engine.IsActive(GHArchive{}) {
		t.Error("source or active flag wrong")
	}
}

// The fixture month of TestGHArchiveIngest.
func arcIngestRows() []arcFixRow {
	var rows []arcFixRow
	// Jane pushes her own commits on three days. A helper pushes one more.
	for i, d := range []int{2, 2, 9, 16} {
		rows = append(rows, arcFixRow{"jane.doe@acme.com", "Jane Doe", "JaneD/tools", arcSHA(fmt.Sprint(i + 1)),
			[]arcFixPush{{"janed", arcDay(d) + int64(i), "true", 1, 1}}})
	}
	rows = append(rows, arcFixRow{"jane.doe@acme.com", "Jane Doe", "JaneD/tools", arcSHA("5"),
		[]arcFixPush{{"helper1", arcDay(20), "true", 1, 1}}})
	// One login pushes the commits of five company addresses.
	for i, who := range []string{"amy", "ben", "cal", "dan", "eve"} {
		rows = append(rows, arcFixRow{who + ".lee@acme.com", strings.ToUpper(who[:1]) + who[1:] + " Lee", "acmeteam/app", arcSHA(string(rune('a' + i))),
			[]arcFixPush{{"teamlead", arcDay(3 + i), "true", 1, 1}, {"teamlead", arcDay(10 + i), "false", 1, 1}}})
	}
	// Automation pushes Bob's commits. Bob pushed one himself.
	rows = append(rows,
		arcFixRow{"bob.ray@acme.com", "Bob Ray", "bobr/site", "b0" + arcSHA("0")[2:], []arcFixPush{{"dependabot[bot]", arcDay(4), "true", 1, 1}}},
		arcFixRow{"bob.ray@acme.com", "Bob Ray", "bobr/site", "b1" + arcSHA("1")[2:], []arcFixPush{{"web-flow", arcDay(5), "true", 1, 1}}},
		arcFixRow{"bob.ray@acme.com", "Bob Ray", "bobr/site", "b2" + arcSHA("2")[2:], []arcFixPush{{"bobr", arcDay(6), "true", 1, 1}}},
	)
	// A fork sync: Carol's commit pushed first to her repo, then by two
	// other accounts into their forks.
	s := "c0" + arcSHA("c")[2:]
	rows = append(rows,
		arcFixRow{"carol.wu@acme.com", "Carol Wu", "carolw/lib", s, []arcFixPush{{"carolw", arcDay(7), "true", 1, 1}}},
		arcFixRow{"carol.wu@acme.com", "Carol Wu", "fork1/lib", s, []arcFixPush{{"fork1", arcDay(8), "true", 1, 1}}},
		arcFixRow{"carol.wu@acme.com", "Carol Wu", "fork2/lib", s, []arcFixPush{{"fork2", arcDay(9), "true", 1, 1}}},
	)
	// Dave's commits: one only ever pushed as already known (distinct=false)
	// into an unknown repo, one into a known repo, and one in a push of 35
	// commits whose payload listed 20.
	rows = append(rows,
		arcFixRow{"dave.kim@acme.com", "Dave Kim", "other/proj", "d0" + arcSHA("d")[2:], []arcFixPush{{"davek", arcDay(11), "false", 1, 1}}},
		arcFixRow{"dave.kim@acme.com", "Dave Kim", "acme-ext/known", "d1" + arcSHA("d")[2:], []arcFixPush{{"davek", arcDay(12), "false", 1, 1}}},
		arcFixRow{"dave.kim@acme.com", "Dave Kim", "davek/big", "d2" + arcSHA("d")[2:], []arcFixPush{{"davek", arcDay(13), "true", 35, 20}}},
	)
	// Hashed local parts: one of a known address (committed as written,
	// capitalized), one of nobody known.
	rows = append(rows,
		arcFixRow{arcHash("Erin.Smith") + "@acme.com", "Erin Smith", "erins/notes", "e0" + arcSHA("e")[2:], []arcFixPush{{"erins", arcDay(14), "true", 1, 1}}},
		arcFixRow{arcHash("ghost.writer") + "@acme.com", "Ghost Writer", "gw/x", "e1" + arcSHA("e")[2:], []arcFixPush{{"gw", arcDay(15), "true", 1, 1}}},
	)
	// A role mailbox and an address off the seed domains.
	rows = append(rows,
		arcFixRow{"security@acme.com", "Security Team", "acmeteam/policy", "f0" + arcSHA("f")[2:], []arcFixPush{{"secbot2", arcDay(16), "true", 1, 1}}},
		arcFixRow{"x@other.org", "Out Sider", "outsider/x", "f1" + arcSHA("f")[2:], []arcFixPush{{"outsider", arcDay(17), "true", 1, 1}}},
	)
	return rows
}

// One month through the engine: dominant, minority and shared pushers, bots,
// a fork sync, distinct=false, a cut commit list, hashed local parts matched
// and not, a role mailbox and an off-domain row.
func TestGHArchiveIngest(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	arcCompany(t, s)
	if _, _, err := s.UpsertEntity(KEmail, "", "erin.smith@acme.com", "erin.smith@acme.com", nil, 2); err != nil {
		t.Fatal(err)
	}
	known, _, _ := s.UpsertEntity(KRepo, "github", "acme-ext/known", "acme-ext/known", map[string]any{"scope": ScopeWorkEmail}, 3)
	rows := arcIngestRows()
	f := &arcFake{onQuery: func(int, string, map[string]any) (int, string) { return 200, arcPage(rows, "10485760", "") }}
	arcSetup(t, f, arcVars(arcFromVar, "202403", arcToVar, "202403"))
	if err := arcEngine(env, 2).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, dry, queries, _ := f.count()
	if dry != 1 || queries != 1 {
		t.Fatalf("dry runs %d, queries %d", dry, queries)
	}
	body := f.body(0)
	sql, _ := body["query"].(string)
	if body["useLegacySql"] != false || strings.Contains(sql, "acme.com") || !strings.Contains(sql, "_TABLE_SUFFIX = '202403'") {
		t.Fatalf("query body: %v", body)
	}
	if got := arcParam(t, body, "domains"); strings.Join(got, ",") != "acme.com" {
		t.Fatalf("domains parameter %v", got)
	}

	slice := arcLookup(t, s, arcKind, arcPlatform, "202403")
	if arcDone(slice)["acme.com"] == nil || slice.Data["pending"] != nil {
		t.Fatalf("slice data: %v", slice.Data)
	}

	// Jane: a person at the anchor depth, a dominant pusher, a minority one.
	jane := arcLookup(t, s, KEmail, "", "jane.doe@acme.com")
	if jane.Depth != engine.AnchorDepth || jane.Points < engine.Probable {
		t.Fatalf("jane email depth %d points %v", jane.Depth, jane.Points)
	}
	pid, _ := personForEmail(env, "jane.doe@acme.com")
	if pid == 0 {
		t.Fatal("no person for jane")
	}
	p, _ := s.Entity(pid)
	if p.Depth != engine.AnchorDepth || len(arcEvidence(t, s, pid, featCommitAddress)) == 0 {
		t.Fatalf("jane person %+v", p)
	}
	janed := arcLookup(t, s, KAccount, "github", "janed")
	if pts, _ := arcMatchPts(t, s, pid, janed.ID); pts != arcMatchDominant {
		t.Fatalf("janed match %v", pts)
	}
	if ev := arcEvidence(t, s, janed.ID, featArcAccount); len(ev) != 1 || ev[0].Points != arcPtsDominantAccount {
		t.Fatalf("janed account evidence %+v", ev)
	}
	helper := arcLookup(t, s, KAccount, "github", "helper1")
	if pts, _ := arcMatchPts(t, s, pid, helper.ID); pts != arcMatchMinority {
		t.Fatalf("helper1 match %v", pts)
	}
	if ev := arcEvidence(t, s, helper.ID, featArcAccount); len(ev) != 1 || ev[0].Points != arcPtsOtherAccount {
		t.Fatalf("helper1 account evidence %+v", ev)
	}

	// The shared pusher: account evidence, no match, one gap.
	lead := arcLookup(t, s, KAccount, "github", "teamlead")
	for _, w := range []string{"amy", "ben", "cal", "dan", "eve"} {
		wp, _ := personForEmail(env, w+".lee@acme.com")
		if wp == 0 {
			t.Fatalf("no person for %s", w)
		}
		if pts, ok := arcMatchPts(t, s, wp, lead.ID); ok && pts != 0 {
			t.Fatalf("shared pusher tied to %s with %v", w, pts)
		}
	}
	if ev := arcEvidence(t, s, lead.ID, featArcAccount); len(ev) != 5 || ev[0].Points != arcPtsOtherAccount {
		t.Fatalf("teamlead account evidence %+v", ev)
	}
	gaps := arcGaps(t, s, "gharchive")
	if !arcHasGap(gaps, "teamlead pushed commits of 5 company addresses") {
		t.Fatalf("no shared pusher gap: %+v", gaps)
	}

	// Bots and GitHub's own web-flow get nothing. Bob's own push is a
	// minority of his three.
	arcAbsent(t, s, KAccount, "github", "dependabot[bot]")
	arcAbsent(t, s, KAccount, "github", "web-flow")
	bob, _ := personForEmail(env, "bob.ray@acme.com")
	bobr := arcLookup(t, s, KAccount, "github", "bobr")
	if pts, _ := arcMatchPts(t, s, bob, bobr.ID); pts != arcMatchMinority {
		t.Fatalf("bobr match %v", pts)
	}

	// The fork sync: the first pusher gets the evidence, the forks are
	// neither accounts nor repos.
	carol, _ := personForEmail(env, "carol.wu@acme.com")
	cw := arcLookup(t, s, KAccount, "github", "carolw")
	if pts, _ := arcMatchPts(t, s, carol, cw.ID); pts != arcMatchMinority {
		t.Fatalf("carolw match %v", pts)
	}
	arcAbsent(t, s, KAccount, "github", "fork1")
	arcAbsent(t, s, KAccount, "github", "fork2")
	arcAbsent(t, s, KRepo, "github", "fork1/lib")
	lib := arcLookup(t, s, KRepo, "github", "carolw/lib")
	if RepoScope(lib) != ScopeWorkEmail || len(arcEvidence(t, s, lib.ID, "employee_commit_with_company_email")) != 1 {
		t.Fatalf("carolw/lib: scope %q", RepoScope(lib))
	}
	if ws, _ := lib.Data["work_shas"].(map[string]any); ws["c0"+arcSHA("c")[2:]] == nil {
		t.Fatalf("work_shas %v", lib.Data["work_shas"])
	}
	if !arcHasGap(gaps, "2 company commits were seen only as later pushes") {
		t.Fatalf("no copy gap: %+v", gaps)
	}

	// distinct=false: no new repo, but a known repo records the commit.
	arcAbsent(t, s, KRepo, "github", "other/proj")
	kn, _ := s.Entity(known)
	if ws, _ := kn.Data["work_shas"].(map[string]any); ws["d1"+arcSHA("d")[2:]] == nil {
		t.Fatalf("known repo work_shas %v", kn.Data["work_shas"])
	}
	if !arcHasGap(gaps, "1 unknown repositories received company commits only as already pushed") {
		t.Fatalf("no distinct=false gap: %+v", gaps)
	}
	// A cut commit list: gap, and the repo's commit list marked incomplete.
	big := arcLookup(t, s, KRepo, "github", "davek/big")
	if !boolean(big.Data, "work_shas_capped") || !arcHasGap(gaps, "1 pushes listed only part of their commits") {
		t.Fatalf("davek/big %v, gaps %+v", big.Data, gaps)
	}

	// Hashed local parts: the known address is matched, the other counted.
	erin := arcLookup(t, s, KEmail, "", "erin.smith@acme.com")
	if gh, _ := erin.Data["gharchive"].(map[string]any); gh["hashed_match"] != true {
		t.Fatalf("erin data %v", erin.Data)
	}
	if ep, _ := personForEmail(env, "erin.smith@acme.com"); ep == 0 {
		t.Fatal("no person for the hash-matched address")
	}
	arcAbsent(t, s, KEmail, "", arcHash("ghost.writer")+"@acme.com")
	arcAbsent(t, s, KPerson, "", "ghost writer")
	if !arcHasGap(gaps, "1 hashed addresses at acme.com not resolved") {
		t.Fatalf("no hashed gap: %+v", gaps)
	}

	// The role mailbox has no person, the off-domain row nothing.
	sec := arcLookup(t, s, KEmail, "", "security@acme.com")
	if !boolean(sec.Data, "role_address") {
		t.Fatalf("security@ data %v", sec.Data)
	}
	if sp, _ := personForEmail(env, "security@acme.com"); sp != 0 {
		t.Fatal("a role mailbox got a person")
	}
	arcAbsent(t, s, KEmail, "", "x@other.org")
	arcAbsent(t, s, KRepo, "github", "outsider/x")
	if !arcHasGap(gaps, "1 rows with an address outside the seed domains") {
		t.Fatalf("no off-domain gap: %+v", gaps)
	}

	// A second invocation has nothing left to query, and the slice's gaps
	// stay.
	if err := arcEngine(env, 2).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 1 {
		t.Fatalf("queries after rerun %d", q)
	}
}

// A dry run over MUNCHER_BQ_MAX_GB_QUERY: no job starts, and each month gets
// a gap with its price, the variable and the months left.
func TestGHArchiveBudgetRefusal(t *testing.T) {
	env := testEnv(t)
	arcCompany(t, env.Store)
	f := &arcFake{dryBytes: strconv.FormatInt(3*bigquery.GiB, 10),
		onQuery: func(int, string, map[string]any) (int, string) { return 200, arcPage(nil, "0", "") }}
	arcSetup(t, f, arcVars(arcFromVar, "202401", arcToVar, "202403", "MUNCHER_BQ_MAX_GB_QUERY", "2"))
	if err := arcEngine(env, 1).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, dry, q, _ := f.count(); dry != 3 || q != 0 {
		t.Fatalf("dry runs %d, queries %d", dry, q)
	}
	gaps := arcGaps(t, env.Store, "gharchive")
	if !arcHasGap(gaps, "GH Archive 202403 not read: the dry run prices it at 3.0 GiB") ||
		!arcHasGap(gaps, "raise MUNCHER_BQ_MAX_GB_QUERY") || !arcHasGap(gaps, "3 months left unread: 202403, 202402, 202401") {
		t.Fatalf("gaps %+v", gaps)
	}
	for _, m := range []string{"202401", "202402", "202403"} {
		sl := arcLookup(t, env.Store, arcKind, arcPlatform, m)
		if st := jobState(env.Store, "gharchive", sl.ID); st != "skipped" {
			t.Errorf("%s job %q", m, st)
		}
	}
	if n, _ := env.Store.MetaInt(bigquery.MetaKey); n != 0 {
		t.Fatalf("bytes counted for refused queries: %d", n)
	}
}

// Parallel slices share MUNCHER_BQ_MAX_GB: together they never pass it, and
// the months left over are gaps.
func TestGHArchiveParallelBudget(t *testing.T) {
	env := testEnv(t)
	arcCompany(t, env.Store)
	var mu sync.Mutex
	f := &arcFake{dryBytes: strconv.FormatInt(900<<20, 10)}
	f.onQuery = func(_ int, month string, body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		billed, _ := body["maximumBytesBilled"].(string)
		// The same address in every month exercises the shared counters.
		d, _ := strconv.Atoi(month[4:])
		rows := []arcFixRow{{"jane.doe@acme.com", "Jane Doe", "JaneD/tools", arcSHA(strconv.Itoa(d % 10)),
			[]arcFixPush{{"janed", time.Date(2024, time.Month(d), 3, 0, 0, 0, 0, time.UTC).Unix(), "true", 1, 1}}}}
		return 200, arcPage(rows, billed, "")
	}
	arcSetup(t, f, arcVars(arcFromVar, "202401", arcToVar, "202406", "MUNCHER_BQ_MAX_GB", "2"))
	if err := arcEngine(env, 4).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _, q, _ := f.count()
	spent, _ := env.Store.MetaInt(bigquery.MetaKey)
	if q != 2 || spent > 2*bigquery.GiB {
		t.Fatalf("queries %d, spent %d of %d", q, spent, 2*bigquery.GiB)
	}
	gaps := arcGaps(t, env.Store, "gharchive")
	n := 0
	for _, g := range gaps {
		if strings.Contains(g.Reason, "raise MUNCHER_BQ_MAX_GB,") {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("%d budget gaps, want 4: %+v", n, gaps)
	}
	// Jane's pushes from the months that ran: two days, two pushes.
	pid, _ := personForEmail(env, "jane.doe@acme.com")
	janed := arcLookup(t, env.Store, KAccount, "github", "janed")
	if pts, _ := arcMatchPts(t, env.Store, pid, janed.ID); pts != arcMatchDominant {
		t.Fatalf("janed match over two slices %v", pts)
	}
}

// A job whose results could not be read is resumed by the next invocation
// from its saved jobId: no second dry run, no second jobs.query.
func TestGHArchiveResume(t *testing.T) {
	env := testEnv(t)
	arcCompany(t, env.Store)
	var mu sync.Mutex
	broken := true
	rows := []arcFixRow{{"jane.doe@acme.com", "Jane Doe", "JaneD/tools", arcSHA("1"), []arcFixPush{{"janed", arcDay(2), "true", 1, 1}}}}
	f := &arcFake{
		onQuery: func(int, string, map[string]any) (int, string) {
			return 200, `{"jobComplete":false,"jobReference":{"projectId":"test-project","jobId":"j1","location":"US"}}`
		},
		onResults: func(int, *http.Request) (int, string) {
			mu.Lock()
			defer mu.Unlock()
			if broken {
				return 503, `{"error":{"code":503,"message":"backend","errors":[{"reason":"backendError","message":"backend"}]}}`
			}
			return 200, arcPage(rows, "10485760", "")
		},
	}
	arcSetup(t, f, arcVars(arcFromVar, "202403", arcToVar, "202403"))
	if err := arcEngine(env, 1).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	slice := arcLookup(t, env.Store, arcKind, arcPlatform, "202403")
	var pend arcPending
	if err := json.Unmarshal([]byte(str(slice.Data, "pending")), &pend); err != nil || pend.Job.JobID != "j1" {
		t.Fatalf("pending %v (%v)", slice.Data["pending"], err)
	}
	if st := jobState(env.Store, "gharchive", slice.ID); st != "error" {
		t.Fatalf("job state %q", st)
	}
	mu.Lock()
	broken = false
	mu.Unlock()
	if err := arcEngine(env, 1).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, dry, q, _ := f.count(); dry != 1 || q != 1 {
		t.Fatalf("dry runs %d, queries %d: the stored job was not resumed", dry, q)
	}
	slice = arcLookup(t, env.Store, arcKind, arcPlatform, "202403")
	if slice.Data["pending"] != nil || arcDone(slice)["acme.com"] == nil {
		t.Fatalf("slice %v", slice.Data)
	}
	if id, _ := env.Store.Lookup(KEmail, "", "jane.doe@acme.com"); id == 0 {
		t.Fatal("resumed rows not ingested")
	}
	if spent, _ := env.Store.MetaInt(bigquery.MetaKey); spent != 10485760 {
		t.Fatalf("spent %d", spent)
	}
}

// A seed domain added later re-runs only the slices that did not cover it,
// and their query carries only that domain.
func TestGHArchiveNewSeedDomain(t *testing.T) {
	env := testEnv(t)
	arcCompany(t, env.Store)
	f := &arcFake{onQuery: func(int, string, map[string]any) (int, string) { return 200, arcPage(nil, "10485760", "") }}
	arcSetup(t, f, arcVars(arcFromVar, "202401", arcToVar, "202402"))
	if err := arcEngine(env, 2).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 2 {
		t.Fatalf("first run queries %d", q)
	}
	// 202401 already covers the new domain (as if it ran after it was added).
	jan := arcLookup(t, env.Store, arcKind, arcPlatform, "202401")
	if err := arcSave(env, jan, map[string]any{"domains_done": map[string]any{"acme.io": true}}); err != nil {
		t.Fatal(err)
	}
	env.Run.Config.Domains = append(env.Run.Config.Domains, "acme.io")
	if _, _, err := env.Store.UpsertEntity(KDomain, "", "acme.io", "acme.io", map[string]any{"seed": true}, 0); err != nil {
		t.Fatal(err)
	}
	if err := arcEngine(env, 2).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 3 {
		t.Fatalf("queries after the new domain %d, want 3", q)
	}
	body := f.body(2)
	if sql, _ := body["query"].(string); !strings.Contains(sql, "'202402'") {
		t.Fatalf("re-ran the wrong month: %s", sql)
	}
	if got := arcParam(t, body, "domains"); strings.Join(got, ",") != "acme.io" {
		t.Fatalf("domains parameter %v", got)
	}
	feb := arcLookup(t, env.Store, arcKind, arcPlatform, "202402")
	if d := arcDone(feb); d["acme.com"] == nil || d["acme.io"] == nil {
		t.Fatalf("domains_done %v", d)
	}
	// Nothing new: no query.
	if err := arcEngine(env, 2).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 3 {
		t.Fatalf("queries on an idle rerun %d", q)
	}
}

// Over MUNCHER_BOTTOMUP_MAX_PEOPLE the ingest goes on: the address is kept
// without a person and the gap counts it.
func TestGHArchivePeopleBudget(t *testing.T) {
	t.Setenv(maxPeopleVar, "1")
	env := testEnv(t)
	slice := store.Entity{ID: 0, Kind: arcKind, Platform: arcPlatform, Key: "202403", Depth: 1}
	id, _, err := env.Store.UpsertEntity(slice.Kind, slice.Platform, slice.Key, "", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	slice.ID = id
	out := engine.NewOut(env, GHArchive{}.Name(), slice)
	rows := []GHArchiveRow{
		{Email: "amy.lee@acme.com", Name: "Amy Lee", Repo: "amyl/a", SHA: arcSHA("1"), Pushes: []GHArchivePush{{Actor: "amyl", At: time.Unix(arcDay(2), 0), Distinct: true}}},
		{Email: "amy.lee@acme.com", Name: "Amy Lee", Repo: "amyl/a", SHA: arcSHA("3"), Pushes: []GHArchivePush{{Actor: "amyl", At: time.Unix(arcDay(4), 0), Distinct: true}}},
		{Email: "ben.lee@acme.com", Name: "Ben Lee", Repo: "benl/b", SHA: arcSHA("2"), Pushes: []GHArchivePush{{Actor: "benl", At: time.Unix(arcDay(3), 0), Distinct: true}}},
	}
	res, err := IngestArchiveRows(env, out, slice, rows)
	if err != nil {
		t.Fatal(err)
	}
	if res.People != 1 || !strings.Contains(strings.Join(res.Gaps, "|"), "1 company addresses recorded without a person: MUNCHER_BOTTOMUP_MAX_PEOPLE") {
		t.Fatalf("result %+v", res)
	}
	if p, _ := personForEmail(env, "amy.lee@acme.com"); p == 0 {
		t.Fatal("the busiest address lost its person")
	}
	arcLookup(t, env.Store, KEmail, "", "ben.lee@acme.com")
	arcLookup(t, env.Store, KRepo, "github", "benl/b")
}

func TestParseGHArchiveRow(t *testing.T) {
	at := time.Date(2024, 3, 2, 0, 0, 0, 0, time.UTC)
	push := func(actor string, t time.Time, dist any) bigquery.Row {
		return bigquery.Row{"actor": actor, "pushed_at": t, "dist": dist, "push_size": int64(3), "listed": int64(3)}
	}
	base := func() bigquery.Row {
		return bigquery.Row{"email": "Dev@Acme.com", "author_name": "Dev", "repo": "Octo/Repo", "sha": strings.ToUpper(arcSHA("a")),
			"pushes": []any{push("Later", at.Add(time.Hour), "false"), push("first", at, true), bigquery.Row{"actor": "x"}, "junk"}}
	}
	r, err := ParseGHArchiveRow(base())
	if err != nil {
		t.Fatal(err)
	}
	if r.Email != "dev@acme.com" || r.SHA != arcSHA("a") || r.RepoKey() != "octo/repo" || len(r.Pushes) != 2 ||
		r.Pushes[0].Actor != "first" || r.Pushes[1].Actor != "later" || r.Pushes[1].Distinct || !r.Pushes[0].Distinct {
		t.Fatalf("parsed %+v", r)
	}
	for name, mut := range map[string]func(bigquery.Row){
		"no repo":     func(b bigquery.Row) { b["repo"] = "noslash" },
		"dot repo":    func(b bigquery.Row) { b["repo"] = "octo/.." },
		"bad owner":   func(b bigquery.Row) { b["repo"] = "-x/y" },
		"short sha":   func(b bigquery.Row) { b["sha"] = "abc" },
		"zero sha":    func(b bigquery.Row) { b["sha"] = strings.Repeat("0", 40) },
		"two at":      func(b bigquery.Row) { b["email"] = "a@b@acme.com" },
		"no at":       func(b bigquery.Row) { b["email"] = "acme.com" },
		"null email":  func(b bigquery.Row) { b["email"] = nil },
		"int sha":     func(b bigquery.Row) { b["sha"] = int64(7) },
		"long repo":   func(b bigquery.Row) { b["repo"] = "o/" + strings.Repeat("r", 101) },
		"traversal":   func(b bigquery.Row) { b["repo"] = "../etc" },
		"empty owner": func(b bigquery.Row) { b["repo"] = "/x" },
	} {
		b := base()
		mut(b)
		if _, err := ParseGHArchiveRow(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The pushes list is capped.
	b := base()
	var many []any
	for i := 0; i < arcMaxPushes+10; i++ {
		many = append(many, push("p", at.Add(time.Duration(i)*time.Minute), nil))
	}
	b["pushes"] = many
	if r, _ := ParseGHArchiveRow(b); len(r.Pushes) != arcMaxPushes {
		t.Fatalf("%d pushes kept", len(r.Pushes))
	}
}

func TestArcCaseVariants(t *testing.T) {
	got := strings.Join(arcCaseVariants("erin.smith"), ",")
	if got != "erin.smith,Erin.smith,Erin.Smith,ERIN.SMITH" {
		t.Fatalf("variants %s", got)
	}
	if strings.Join(arcCaseVariants("dev"), ",") != "dev,Dev,DEV" {
		t.Fatalf("variants %v", arcCaseVariants("dev"))
	}
}

func TestArcBotLogin(t *testing.T) {
	for _, l := range []string{"dependabot[bot]", "github-actions[bot]", "web-flow", "renovate-bot", "github-merge-queue[bot]", "github-merge-queue", "bors", "ghost", "mergify[bot]"} {
		if !arcBotLogin(l) {
			t.Errorf("%s not a bot", l)
		}
	}
	for _, l := range []string{"octocat", "janed", "teamlead", "robotics-fan"} {
		if arcBotLogin(l) {
			t.Errorf("%s is a bot", l)
		}
	}
}

// Parallel slices ingesting the same addresses and pushers under -race.
func TestGHArchiveParallelIngest(t *testing.T) {
	env := testEnv(t)
	arcCompany(t, env.Store)
	f := &arcFake{dryBytes: "10485760"}
	f.onQuery = func(_ int, month string, _ map[string]any) (int, string) {
		d, _ := strconv.Atoi(month[4:])
		var rows []arcFixRow
		for i, who := range []string{"amy", "ben", "cal"} {
			rows = append(rows, arcFixRow{who + ".lee@acme.com", strings.ToUpper(who[:1]) + who[1:] + " Lee", who + "l/repo", fmt.Sprintf("%02d%02d", d, i) + arcSHA("a")[4:],
				[]arcFixPush{{who + "l", time.Date(2024, time.Month(d), 3+i, 0, 0, 0, 0, time.UTC).Unix(), "true", 1, 1}, {"teamlead", time.Date(2024, time.Month(d), 20, 0, 0, 0, 0, time.UTC).Unix(), "false", 1, 1}}})
		}
		return 200, arcPage(rows, "10485760", "")
	}
	arcSetup(t, f, arcVars(arcFromVar, "202401", arcToVar, "202408"))
	if err := arcEngine(env, 4).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 8 {
		t.Fatalf("queries %d", q)
	}
	for _, who := range []string{"amy", "ben", "cal"} {
		pid, _ := personForEmail(env, who+".lee@acme.com")
		acc := arcLookup(t, env.Store, KAccount, "github", who+"l")
		if pts, _ := arcMatchPts(t, env.Store, pid, acc.ID); pts != arcMatchDominant {
			t.Errorf("%s match %v after 8 slices", who, pts)
		}
		e := arcLookup(t, env.Store, KEmail, "", who+".lee@acme.com")
		gh, _ := e.Data["gharchive"].(map[string]any)
		months, _ := gh["months"].(map[string]any)
		if len(months) != 8 || gh["first"] != "2024-01-0"+strconv.Itoa(3+indexOf(who))+"T00:00:00Z" {
			t.Errorf("%s gharchive data %v", who, gh)
		}
	}
	// teamlead pushed only copies (distinct=false, later) and is never credited.
	arcAbsent(t, env.Store, KAccount, "github", "teamlead")
}

func indexOf(who string) int { return strings.Index("amybencal", who) / 3 }

var arcFuzzSchema = func() bigquery.Schema {
	var s bigquery.Schema
	if err := json.Unmarshal([]byte(arcSchemaJSON), &s); err != nil {
		panic(err)
	}
	return s
}()

// FuzzParseGHArchiveRow: any row the decoder accepts parses into a row whose
// fields are safe to name entities with, or is refused.
func FuzzParseGHArchiveRow(f *testing.F) {
	for _, r := range arcIngestRows()[:6] {
		f.Add([]byte(r.json()))
	}
	f.Add([]byte(`{"f":[{"v":"a@acme.com"},{"v":null},{"v":"o/r"},{"v":"` + arcSHA("1") + `"},{"v":null}]}`))
	f.Add([]byte(`{"f":[{"v":"a@acme.com"},{"v":"n"},{"v":"o/.."},{"v":"x"},{"v":[{"v":{"f":[{"v":"a"},{"v":"1.5E9"},{"v":"false"},{"v":"-3"},{"v":null}]}}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rows, err := bigquery.DecodeRows(arcFuzzSchema, []json.RawMessage{data})
		if err != nil {
			return
		}
		for _, r := range rows {
			row, err := ParseGHArchiveRow(r)
			if err != nil {
				continue
			}
			owner, name, ok := strings.Cut(row.RepoKey(), "/")
			if !ok || !fpLoginRe.MatchString(owner) || !fpRepoNameRe.MatchString(name) || name == "." || name == ".." {
				t.Fatalf("repo %q", row.Repo)
			}
			if !isRecoverableSHA(row.SHA) || strings.Count(row.Email, "@") != 1 || len(row.Pushes) > arcMaxPushes {
				t.Fatalf("row %+v", row)
			}
			for i, p := range row.Pushes {
				if p.Size < 0 || p.Listed < 0 || p.At.IsZero() || (i > 0 && p.At.Before(row.Pushes[i-1].At)) {
					t.Fatalf("push %+v", p)
				}
			}
		}
	})
}

// FuzzArcResolve: an archive address resolves to nothing or to a normalized
// address on a seed domain.
func FuzzArcResolve(f *testing.F) {
	for _, s := range []string{"jane.doe@acme.com", arcHash("Erin.Smith") + "@acme.com", arcHash("x") + "@ACME.com.", "x@other.org",
		"\"a b\"@acme.com", "a@eng.acme.com", arcHash("y") + "@a b.acme.com", "@acme.com", "a@", "a@acme.com@x", "<jane@acme.com>"} {
		f.Add(s)
	}
	env := arcTestEnv(f)
	if _, _, err := env.Store.UpsertEntity(KEmail, "", "erin.smith@acme.com", "erin.smith@acme.com", nil, 2); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		in := &arcIngest{env: env, unhashed: map[string]map[string]bool{}}
		addr, _, ok, err := in.resolve(raw)
		if err != nil {
			t.Fatal(err)
		}
		// Unresolved hashes are counted per seed domain, a name safe in a gap.
		for d := range in.unhashed {
			if !bigquery.ValidDomain(d) || !env.Run.Config.IsSeedDomain(d) {
				t.Fatalf("%q counted under %q", raw, d)
			}
		}
		if !ok {
			return
		}
		if a, nok := normGitAddr(addr); !nok || a != addr || !env.Run.Config.IsSeedDomain(hostOf(addr)) {
			t.Fatalf("%q resolved to %q", raw, addr)
		}
	})
}

// A login that later turns out to push many company addresses loses the
// match an earlier slice gave it.
func TestGHArchiveLateSharedPusher(t *testing.T) {
	env := testEnv(t)
	ingest := func(month string, rows []GHArchiveRow) {
		t.Helper()
		id, _, err := env.Store.UpsertEntity(arcKind, arcPlatform, month, "", nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		slice, _ := env.Store.Entity(id)
		if _, err := IngestArchiveRows(env, engine.NewOut(env, GHArchive{}.Name(), slice), slice, rows); err != nil {
			t.Fatal(err)
		}
	}
	push := func(d int) []GHArchivePush {
		return []GHArchivePush{{Actor: "teamlead", At: time.Unix(arcDay(d), 0).UTC(), Distinct: true}}
	}
	ingest("202402", []GHArchiveRow{
		{Email: "amy.lee@acme.com", Name: "Amy Lee", Repo: "acmeteam/app", SHA: arcSHA("1"), Pushes: push(2)},
		{Email: "amy.lee@acme.com", Name: "Amy Lee", Repo: "acmeteam/app", SHA: arcSHA("2"), Pushes: push(5)},
	})
	pid, _ := personForEmail(env, "amy.lee@acme.com")
	lead := arcLookup(t, env.Store, KAccount, "github", "teamlead")
	if pts, _ := arcMatchPts(t, env.Store, pid, lead.ID); pts != arcMatchDominant {
		t.Fatalf("first slice match %v", pts)
	}
	var rows []GHArchiveRow
	for i, who := range []string{"ben", "cal", "dan", "eve"} {
		rows = append(rows, GHArchiveRow{Email: who + ".lee@acme.com", Name: strings.ToUpper(who[:1]) + who[1:] + " Lee", Repo: "acmeteam/app", SHA: arcSHA(string(rune('a' + i))), Pushes: push(10 + i)})
	}
	ingest("202403", rows)
	if pts, ok := arcMatchPts(t, env.Store, pid, lead.ID); !ok || pts != 0 {
		t.Fatalf("match after the login became shared: %v %v", pts, ok)
	}
	for _, ev := range arcEvidence(t, env.Store, lead.ID, featArcAccount) {
		if ev.Points != arcPtsOtherAccount {
			t.Fatalf("shared account evidence %+v", ev)
		}
	}
}

// A stored job for another query text is dropped with a gap, and a new one
// runs. The row cap stops paging with a gap.
func TestGHArchiveStaleJobAndRowCap(t *testing.T) {
	env := testEnv(t)
	arcCompany(t, env.Store)
	id, _, err := env.Store.UpsertEntity(arcKind, arcPlatform, "202403", "", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	stale, _ := json.Marshal(arcPending{Domains: []string{"acme.com"}, Job: bigquery.Job{RequestID: "r1", JobID: "old1", QueryHash: "deadbeef", Reserved: 1}})
	slice, _ := env.Store.Entity(id)
	if err := arcSave(env, slice, map[string]any{"pending": string(stale)}); err != nil {
		t.Fatal(err)
	}
	row := func(i int) arcFixRow {
		return arcFixRow{fmt.Sprintf("dev%d@acme.com", i), fmt.Sprintf("Dev Number%c", 'a'+i), fmt.Sprintf("dev%d/r", i), arcSHA(strconv.Itoa(i + 1)),
			[]arcFixPush{{fmt.Sprintf("dev%d", i), arcDay(2 + i), "true", 1, 1}}}
	}
	f := &arcFake{
		onQuery: func(int, string, map[string]any) (int, string) {
			return 200, arcPage([]arcFixRow{row(0), row(1)}, "10485760", "t2")
		},
		onResults: func(int, *http.Request) (int, string) {
			return 200, arcPage([]arcFixRow{row(2), row(3)}, "10485760", "")
		},
	}
	arcSetup(t, f, arcVars(arcFromVar, "202403", arcToVar, "202403", arcMaxRowsVar, "3"))
	if err := arcEngine(env, 1).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, dry, q, _ := f.count(); dry != 1 || q != 1 {
		t.Fatalf("dry runs %d, queries %d", dry, q)
	}
	gaps := arcGaps(t, env.Store, "gharchive")
	if !arcHasGap(gaps, "was for a different query and was dropped") || !arcHasGap(gaps, "read the first 3 rows only (MUNCHER_GHARCHIVE_MAX_ROWS)") {
		t.Fatalf("gaps %+v", gaps)
	}
	arcLookup(t, env.Store, KEmail, "", "dev2@acme.com")
	arcAbsent(t, env.Store, KEmail, "", "dev3@acme.com")
	if sl, _ := env.Store.Entity(id); sl.Data["pending"] != nil || arcDone(sl)["acme.com"] == nil {
		t.Fatalf("slice %v", sl.Data)
	}
}

// Parallel slices of the same address keep the earliest first push and the
// latest last push: the read and the write of the cumulative data happen
// under one lock.
func TestGHArchiveParallelFirstLast(t *testing.T) {
	env := testEnv(t)
	const n = 12
	slices := make([]int64, n)
	for i := range slices {
		id, _, err := env.Store.UpsertEntity(arcKind, arcPlatform, fmt.Sprintf("2023%02d", i+1), "", nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		slices[i] = id
	}
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i, id := range slices {
		wg.Add(1)
		go func(i int, id int64) {
			defer wg.Done()
			slice, err := env.Store.Entity(id)
			if err != nil {
				errs <- err
				return
			}
			at := time.Date(2023, time.Month(i+1), 5, 0, 0, 0, 0, time.UTC)
			rows := []GHArchiveRow{{Email: "jane.doe@acme.com", Name: "Jane Doe", Repo: "janed/tools", SHA: fmt.Sprintf("%02x", i+1) + arcSHA("a")[2:],
				Pushes: []GHArchivePush{{Actor: "janed", At: at, Distinct: true}}}}
			if _, err := IngestArchiveRows(env, engine.NewOut(env, GHArchive{}.Name(), slice), slice, rows); err != nil {
				errs <- err
			}
		}(i, id)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	e := arcLookup(t, env.Store, KEmail, "", "jane.doe@acme.com")
	gh, _ := e.Data["gharchive"].(map[string]any)
	if gh["first"] != "2023-01-05T00:00:00Z" || gh["last"] != "2023-12-05T00:00:00Z" {
		t.Fatalf("first %v last %v", gh["first"], gh["last"])
	}
	if months, _ := gh["months"].(map[string]any); len(months) != n {
		t.Fatalf("months %v", months)
	}
}

// Hashed rows on hosts that are not plain domain names, or on many
// subdomains, are counted per seed domain: the gap list stays bounded and no
// archive text reaches a gap.
func TestGHArchiveHashedHosts(t *testing.T) {
	env := testEnv(t)
	id, _, err := env.Store.UpsertEntity(arcKind, arcPlatform, "202403", "", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	slice, _ := env.Store.Entity(id)
	var rows []GHArchiveRow
	for i := 0; i < 50; i++ {
		rows = append(rows, GHArchiveRow{Email: arcHash(fmt.Sprint("u", i)) + fmt.Sprintf("@h%d.acme.com", i), Name: "U", Repo: "u/r", SHA: arcSHA("1")})
	}
	rows = append(rows, GHArchiveRow{Email: arcHash("x") + "@a\nb c.acme.com", Name: "X", Repo: "u/r", SHA: arcSHA("2")})
	res, err := IngestArchiveRows(env, engine.NewOut(env, GHArchive{}.Name(), slice), slice, rows)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, g := range res.Gaps {
		if strings.ContainsAny(g, "\n\r") {
			t.Fatalf("archive text in gap %q", g)
		}
		if strings.Contains(g, "hashed addresses") {
			n++
			if !strings.Contains(g, "50 hashed addresses at acme.com") {
				t.Fatalf("gap %q", g)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d hashed gaps: %v", n, res.Gaps)
	}
}

func TestArcCaseVariantsRepeatedPart(t *testing.T) {
	got := strings.Join(arcCaseVariants("ba.a"), ",")
	if got != "ba.a,Ba.a,Ba.A,BA.A" {
		t.Fatalf("variants %s", got)
	}
	if got := strings.Join(arcCaseVariants("jo-ann_lee"), ","); got != "jo-ann_lee,Jo-ann_lee,Jo-Ann_Lee,JO-ANN_LEE" {
		t.Fatalf("variants %s", got)
	}
}
