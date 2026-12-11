package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/bigquery"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/gitx"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// fpFake is a scripted BigQuery REST server for the force-push collector.
type fpFake struct {
	mu        sync.Mutex
	requests  int
	dry       int
	queries   int
	results   int
	dryBytes  string
	bodies    []map[string]any // jobs.query bodies, dry runs excluded
	onQuery   func(n int) (int, string)
	onResults func(n int, r *http.Request) (int, string)
}

func (f *fpFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		status, out = f.onQuery(n)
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

func (f *fpFake) count() (requests, dry, queries, results int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, f.dry, f.queries, f.results
}

const fpSchema = `{"fields":[{"name":"owner","type":"STRING"},{"name":"name","type":"STRING"},{"name":"before_sha","type":"STRING"},{"name":"pushed","type":"INTEGER"}]}`

// fpPage renders a complete results page. rows are owner, name, before, timestamp.
func fpPage(rows [][4]string, token string) string {
	var b strings.Builder
	b.WriteString(`{"jobComplete":true,"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j1","location":"US"},"schema":`)
	b.WriteString(fpSchema)
	b.WriteString(`,"rows":[`)
	for i, r := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		cells := make([]string, 4)
		for j, v := range r {
			q, _ := json.Marshal(v)
			cells[j] = `{"v":` + string(q) + `}`
		}
		b.WriteString(`{"f":[` + strings.Join(cells, ",") + `]}`)
	}
	b.WriteString(`]`)
	if token != "" {
		b.WriteString(`,"pageToken":"` + token + `"`)
	}
	b.WriteString(`}`)
	return b.String()
}

// fpSetup points the collector at a fake server with a synthetic project and
// token, and fast client timings.
func fpSetup(t *testing.T, f *fpFake, vars map[string]string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if f.dryBytes == "" {
		f.dryBytes = "2147483648"
	}
	oldGet, oldTune := fpGetenv, fpTune
	fpGetenv = func(k string) string { return vars[k] }
	fpTune = func(c *bigquery.Client) {
		c.BaseURL = srv.URL
		c.PollInterval, c.RetryBase = time.Millisecond, time.Millisecond
		c.PollTimeout, c.MaxWait = time.Second, 3*time.Second
	}
	t.Cleanup(func() { fpGetenv, fpTune = oldGet, oldTune })
}

var fpVars = map[string]string{"MUNCHER_BQ_PROJECT": "test-project", "MUNCHER_BQ_TOKEN": "synthetic-token-0001"}

func fpEngine(env *engine.Env, cs ...engine.Collector) *engine.Engine {
	if len(cs) == 0 {
		cs = []engine.Collector{ForcePushPlan{}, ForcePush{}, ForcePushRecover{}}
	}
	return &engine.Engine{Env: env, Collectors: cs,
		Opts: engine.Options{MaxRounds: 10, MaxDepth: 8, Concurrency: 2, MaxAttempts: 3}}
}

// fpOwnersFixture adds the company, a confirmed org and an employee account.
func fpOwnersFixture(t *testing.T, s *store.Store) {
	t.Helper()
	if _, _, err := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", map[string]any{"seed": true}, 0); err != nil {
		t.Fatal(err)
	}
	org, _, _ := s.UpsertEntity(KOrg, "github", "acmecorp", "AcmeCorp", map[string]any{"gh_type": "Organization"}, 1)
	acct, _, _ := s.UpsertEntity(KAccount, "github", "jdoe", "jdoe", map[string]any{"gh_type": "User", "exists": true}, 2)
	for _, ev := range []store.Evidence{
		{EntityID: org, Collector: "test", Feature: "verified_domain", Value: "acme.com", Points: 8},
		{EntityID: acct, Collector: "test", Feature: "public_member_of_org", Value: "acmecorp", Points: 5},
	} {
		if err := s.AddEvidence(ev); err != nil {
			t.Fatal(err)
		}
	}
}

func fpGapsBy(t *testing.T, s *store.Store, collector string) []store.Gap {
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

func fpHasGap(gs []store.Gap, subject, part string) bool {
	for _, g := range gs {
		if (subject == "" || g.Subject == subject) && strings.Contains(g.Reason, part) {
			return true
		}
	}
	return false
}

// fpDanglingFixture makes a source repo with one commit on main and two
// unrelated commits left unreachable (deleted branches), and returns it with
// their SHAs.
func fpDanglingFixture(t *testing.T) (src, head string, dangling []string) {
	t.Helper()
	src = filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	writeCommit(t, src, "README", "hello\n", "init")
	head = fpRevParse(t, src, "HEAD")
	git(t, src, nil, "checkout", "-qb", "feature")
	writeCommit(t, src, "config.env", "TOKEN=synthetic\n", "oops")
	dangling = append(dangling, fpRevParse(t, src, "HEAD"))
	// A second branch from main, so neither commit is the other's parent
	// and each needs its own fetch whatever the order.
	git(t, src, nil, "checkout", "-q", "main")
	git(t, src, nil, "checkout", "-qb", "other")
	writeCommit(t, src, "notes.txt", "draft\n", "draft")
	dangling = append(dangling, fpRevParse(t, src, "HEAD"))
	git(t, src, nil, "checkout", "-q", "main")
	git(t, src, nil, "branch", "-qD", "feature", "other")
	// GitHub serves unreachable commits by SHA. A plain repo needs this.
	git(t, src, nil, "config", "uploadpack.allowAnySHA1InWant", "true")
	return src, head, dangling
}

func fpRevParse(t *testing.T, dir, rev string) string {
	t.Helper()
	b, err := gitCmd(context.Background(), dir, "rev-parse", rev).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// fpMirroredRepo mirrors src as a company repo whose mirror and scans are done.
func fpMirroredRepo(t *testing.T, env *engine.Env, key, src string) store.Entity {
	t.Helper()
	dst := mustMirrorPath(t, env, "github", key)
	if err := MirrorFull(context.Background(), dst, "file://"+src, nil, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	id, _, err := env.Store.UpsertEntity(KRepo, "github", key, key, map[string]any{"scope": ScopeCompany, "mirror": "full", "mirror_path": dst}, 2)
	if err != nil {
		t.Fatal(err)
	}
	doneJobs(t, env.Store, id, "code_mirror", "scan_gitleaks", "scan_trufflehog", "scan_kingfisher")
	e, _ := env.Store.Entity(id)
	return e
}

func fpEntity(t *testing.T, s *store.Store, kind, platform, key string) store.Entity {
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

// Without MUNCHER_BQ_PROJECT: one gap, no request, however many owners and
// invocations.
func TestForcePushNotConfigured(t *testing.T) {
	f := &fpFake{}
	fpSetup(t, f, map[string]string{})
	env := testEnv(t)
	fpOwnersFixture(t, env.Store)
	for i := 0; i < 2; i++ {
		if err := fpEngine(env).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	gaps, _ := env.Store.Gaps()
	if len(gaps) != 1 || gaps[0].Collector != "forcepush" || !strings.Contains(gaps[0].Reason, "MUNCHER_BQ_PROJECT") {
		t.Fatalf("gaps: %+v", gaps)
	}
	if n, _, _, _ := f.count(); n != 0 {
		t.Fatalf("%d requests without a project", n)
	}
}

// A row for a mirrored repo recovers its dangling commit and re-queues the
// scanners once. A deleted repo is a gap, an unknown repo a candidate, a
// post-cutoff row "some push", and bad rows are counted.
func TestForcePushRecoversAndFiles(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	s := env.Store
	fpOwnersFixture(t, s)
	src, head, dangling := fpDanglingFixture(t)
	app := fpMirroredRepo(t, env, "acmecorp/app", src)
	old, _, _ := s.UpsertEntity(KRepo, "github", "acmecorp/old-tool", "AcmeCorp/old-tool", map[string]any{
		"scope": ScopeCompany, "mirror": "skipped", "exists": false, "skip_reason": "repository deleted or made private"}, 2)
	doneJobs(t, s, old, "code_mirror")

	sha := func(c string) string { return strings.Repeat(c, 40) }
	rows := [][4]string{
		{"AcmeCorp", "App", dangling[0], "1700000000"},
		{"AcmeCorp", "App", dangling[1], "1690000000"},
		{"acmecorp", "app", head, "1760000000"}, // after the cutoff, still reachable
		{"acmecorp", "old-tool", sha("1"), "1600000000"},
		{"ACMECORP", "New-Thing", sha("2"), "1650000000"},
		{"jdoe", "dotfiles", sha("3"), "1650000000"},
		{"acmecorp", "app", "not-a-sha", "1700000000"},
		{"acmecorp", "app", strings.Repeat("0", 40), "1700000000"},
		{"acmecorp", "../x", sha("4"), "1700000000"},
		{"someone-else", "repo", sha("5"), "1700000000"},
	}
	f := &fpFake{onQuery: func(int) (int, string) { return 200, fpPage(rows, "") }}
	fpSetup(t, f, fpVars)
	if err := fpEngine(env).Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	_, dry, queries, _ := f.count()
	if dry != 1 || queries != 1 {
		t.Fatalf("dry runs %d, queries %d", dry, queries)
	}
	// Owners are a parameter, never in the SQL text.
	body := f.bodies[0]
	sql, _ := body["query"].(string)
	if body["useLegacySql"] != false || !strings.Contains(sql, "IN UNNEST(@owners)") || strings.Contains(sql, "acmecorp") || strings.Contains(sql, "jdoe") {
		t.Fatalf("query body: %v", body)
	}
	if got := fpParamValues(t, body, "owners"); strings.Join(got, ",") != "acmecorp,jdoe" {
		t.Fatalf("owners parameter %v", got)
	}

	// The dangling commits are in the mirror under the recovered namespace.
	dst := str(app.Data, "mirror_path")
	for _, d := range dangling {
		if !hasCommit(context.Background(), dst, d) {
			t.Fatalf("commit %s not recovered", d[:8])
		}
		if fpRevParse(t, dst, recoveredRefPrefix+"recovered/"+d) != d {
			t.Fatal("recovered ref missing")
		}
	}
	for _, j := range []string{"scan_gitleaks", "scan_trufflehog", "scan_kingfisher"} {
		if st := jobState(s, j, app.ID); st != "" {
			t.Errorf("%s not re-queued: %q", j, st)
		}
	}
	if jobState(s, "code_mirror", app.ID) != "done" {
		t.Error("code_mirror was reset")
	}
	app = fpEntity(t, s, KRepo, "github", "acmecorp/app")
	if app.Data["forcepush_recovered"] != 2.0 || app.Data["forcepush_unrecoverable"] != 0.0 || app.Data["forcepush_some_push"] != 1.0 {
		t.Errorf("app data %v", app.Data)
	}

	rg := fpGapsBy(t, s, "forcepush_recover")
	if !fpHasGap(rg, "repo:github:acmecorp/old-tool", "deleted") {
		t.Errorf("deleted repo gap missing: %+v", rg)
	}
	// Unknown repos become candidates in their owner's scope. Without a
	// code_mirror in this engine, recovery waits for one.
	lead := fpEntity(t, s, KRepo, "github", "acmecorp/new-thing")
	if RepoScope(lead) != ScopeCompany || lead.Label != "ACMECORP/New-Thing" || !boolean(lead.Data, "forcepush_lead") {
		t.Errorf("company lead %+v", lead)
	}
	if m, _ := lead.Data["forcepush_shas"].(map[string]any); m[sha("2")] == nil {
		t.Errorf("lead SHAs %v", lead.Data["forcepush_shas"])
	}
	if jobState(s, "forcepush_recover", lead.ID) != "" {
		t.Error("recovery ran before the candidate was mirrored")
	}
	if dot := fpEntity(t, s, KRepo, "github", "jdoe/dotfiles"); RepoScope(dot) != ScopeEmployee {
		t.Errorf("employee lead scope %q", RepoScope(dot))
	}
	if id, _ := s.Lookup(KRepo, "github", "someone-else/repo"); id != 0 {
		t.Error("a row for an owner outside the query became a repo")
	}
	fg := fpGapsBy(t, s, "forcepush")
	if !fpHasGap(fg, "", "1 rows with an unusable repository name, 2 with a before value that is not a 40 hex commit SHA and 1 for owners outside") {
		t.Errorf("bad row gap: %+v", fg)
	}
	if !fpHasGap(fg, "", "1 rows are dated after 2025-10-09") {
		t.Errorf("post-cutoff gap: %+v", fg)
	}
	slice := fpEntity(t, s, fpSliceKind, fpSlicePlatform, fpSliceKey)
	if done := fpDone(slice); done["acmecorp"] != true || done["jdoe"] != true || slice.Data["pending"] != nil {
		t.Errorf("slice state %v", slice.Data)
	}

	// A second invocation sends nothing and resets no scanner.
	doneJobs(t, s, app.ID, "scan_gitleaks", "scan_trufflehog", "scan_kingfisher")
	if err := fpEngine(env).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, _, q, _ := f.count(); q != 1 || n != 2 {
		t.Fatalf("second invocation sent requests: %d total, %d queries", n, q)
	}
	if jobState(s, "scan_gitleaks", app.ID) != "done" {
		t.Error("scanners reset without new commits")
	}

	// A new employee account re-queues the slice. The next query covers only
	// that account.
	acct, _, _ := s.UpsertEntity(KAccount, "github", "asmith", "ASmith", map[string]any{"gh_type": "User", "exists": true}, 2)
	_ = s.AddEvidence(store.Evidence{EntityID: acct, Collector: "test", Feature: "public_member_of_org", Value: "acmecorp", Points: 5})
	f.onQuery = func(int) (int, string) { return 200, fpPage(nil, "") }
	if err := fpEngine(env).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 2 {
		t.Fatalf("queries after a new owner: %d", q)
	}
	if got := fpParamValues(t, f.bodies[1], "owners"); strings.Join(got, ",") != "asmith" {
		t.Fatalf("second query owners %v", got)
	}
	if jobState(s, "scan_gitleaks", app.ID) != "done" {
		t.Error("scanners reset by a query that added nothing")
	}
}

func fpParamValues(t *testing.T, body map[string]any, name string) []string {
	t.Helper()
	ps, _ := body["queryParameters"].([]any)
	for _, p := range ps {
		m, _ := p.(map[string]any)
		if m["name"] != name {
			continue
		}
		pv, _ := m["parameterValue"].(map[string]any)
		vs, _ := pv["arrayValues"].([]any)
		var out []string
		for _, v := range vs {
			vm, _ := v.(map[string]any)
			s, _ := vm["value"].(string)
			out = append(out, s)
		}
		return out
	}
	t.Fatalf("no parameter %s in %v", name, body)
	return nil
}

// A dry run over MUNCHER_BQ_MAX_GB_QUERY is refused before any job starts,
// with a gap that names the variable.
func TestForcePushPerQueryCap(t *testing.T) {
	f := &fpFake{dryBytes: strconv.FormatInt(700*bigquery.GiB, 10), onQuery: func(int) (int, string) { return 200, fpPage(nil, "") }}
	fpSetup(t, f, fpVars)
	env := testEnv(t)
	fpOwnersFixture(t, env.Store)
	if err := fpEngine(env).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, dry, queries, _ := f.count()
	if dry != 1 || queries != 0 {
		t.Fatalf("dry %d queries %d", dry, queries)
	}
	if g := fpGapsBy(t, env.Store, "forcepush"); !fpHasGap(g, "", "MUNCHER_BQ_MAX_GB_QUERY") {
		t.Fatalf("gaps %+v", g)
	}
	slice := fpEntity(t, env.Store, fpSliceKind, fpSlicePlatform, fpSliceKey)
	if st, _, _ := env.Store.JobState("forcepush", slice.ID); st != "skipped" {
		t.Fatalf("job state %q", st)
	}
	if n, _ := env.Store.MetaInt(bigquery.MetaKey); n != 0 {
		t.Fatalf("bytes reserved after a refusal: %d", n)
	}
}

// A job that started but could not be read is resumed by the next invocation
// from its stored jobId: no second dry run, no second jobs.query.
func TestForcePushResumeNoSecondQuery(t *testing.T) {
	var mu sync.Mutex
	failing := true
	f := &fpFake{
		onQuery: func(int) (int, string) {
			return 200, `{"jobComplete":false,"jobReference":{"projectId":"test-project","jobId":"j1","location":"US"}}`
		},
		onResults: func(int, *http.Request) (int, string) {
			mu.Lock()
			defer mu.Unlock()
			if failing {
				return 503, `{"error":{"code":503,"message":"backend","errors":[{"reason":"backendError","message":"backend"}]}}`
			}
			return 200, fpPage([][4]string{{"acmecorp", "gone", strings.Repeat("a", 40), "1600000000"}}, "")
		},
	}
	fpSetup(t, f, fpVars)
	env := testEnv(t)
	fpOwnersFixture(t, env.Store)
	if err := fpEngine(env).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	slice := fpEntity(t, env.Store, fpSliceKind, fpSlicePlatform, fpSliceKey)
	if st, _, _ := env.Store.JobState("forcepush", slice.ID); st != "error" {
		t.Fatalf("first attempt state %q", st)
	}
	if p := str(slice.Data, "pending"); !strings.Contains(p, `"job_id":"j1"`) {
		t.Fatalf("job id not stored: %q", p)
	}
	reserved, _ := env.Store.MetaInt(bigquery.MetaKey)
	if reserved <= 0 {
		t.Fatal("reservation released for a job that may have run")
	}

	mu.Lock()
	failing = false
	mu.Unlock()
	if err := fpEngine(env).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, dry, queries, _ := f.count()
	if dry != 1 || queries != 1 {
		t.Fatalf("resume started a new job: dry %d queries %d", dry, queries)
	}
	slice = fpEntity(t, env.Store, fpSliceKind, fpSlicePlatform, fpSliceKey)
	if slice.Data["pending"] != nil || fpDone(slice)["acmecorp"] != true {
		t.Fatalf("slice after resume %v", slice.Data)
	}
	if id, _ := env.Store.Lookup(KRepo, "github", "acmecorp/gone"); id == 0 {
		t.Fatal("rows of the resumed job were not filed")
	}
	if billed, _ := env.Store.MetaInt(bigquery.MetaKey); billed != 10485760 {
		t.Fatalf("meta after settle %d", billed)
	}
}

// 50,000 rows for one org arrive over five pages. Every page is read, one
// repo keeps its newest 500 heads, and the row cap stops paging early.
func TestForcePushManyRows(t *testing.T) {
	const total, per = 50000, 10000
	rows := make([][4]string, total)
	for i := range rows {
		rows[i] = [4]string{"acmecorp", "big", fmt.Sprintf("%040x", i+1), strconv.Itoa(1700000000 - i)}
	}
	pageOf := func(n int) string {
		tok := ""
		if (n+1)*per < total {
			tok = "p" + strconv.Itoa(n+1)
		}
		return fpPage(rows[n*per:(n+1)*per], tok)
	}
	newFake := func() *fpFake {
		return &fpFake{
			onQuery: func(int) (int, string) { return 200, pageOf(0) },
			onResults: func(_ int, r *http.Request) (int, string) {
				n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Query().Get("pageToken"), "p"))
				if err != nil || n < 1 || n*per >= total {
					return 400, `{"error":{"code":400,"message":"bad token","errors":[{"reason":"invalid","message":"bad token"}]}}`
				}
				return 200, pageOf(n)
			},
		}
	}
	setup := func(t *testing.T) (*engine.Env, int64) {
		env := testEnv(t)
		fpOwnersFixture(t, env.Store)
		id, _, _ := env.Store.UpsertEntity(KRepo, "github", "acmecorp/big", "AcmeCorp/big", map[string]any{"scope": ScopeCompany, "mirror": "skipped", "skip_reason": "test fixture"}, 2)
		return env, id
	}

	t.Run("all pages", func(t *testing.T) {
		f := newFake()
		fpSetup(t, f, fpVars)
		env, id := setup(t)
		if err := fpEngine(env).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, _, q, res := f.count(); q != 1 || res != total/per-1 {
			t.Fatalf("queries %d, page reads %d", q, res)
		}
		e, _ := env.Store.Entity(id)
		m, _ := e.Data["forcepush_shas"].(map[string]any)
		if len(m) != fpMaxSHAsPerRepo || !boolean(e.Data, "forcepush_capped") {
			t.Fatalf("filed %d SHAs, capped %v", len(m), e.Data["forcepush_capped"])
		}
		if m[fmt.Sprintf("%040x", 1)] == nil || m[fmt.Sprintf("%040x", fpMaxSHAsPerRepo+1)] != nil {
			t.Fatal("the cap did not keep the newest heads")
		}
		if g := fpGapsBy(t, env.Store, "forcepush"); !fpHasGap(g, "", "1 repositories had more than 500") {
			t.Fatalf("gaps %+v", g)
		}
		if g := fpGapsBy(t, env.Store, "forcepush_recover"); !fpHasGap(g, "repo:github:acmecorp/big", "not mirrored (test fixture), 500 force-pushed heads") {
			t.Fatalf("recover gaps %+v", g)
		}
	})

	t.Run("row cap", func(t *testing.T) {
		old := fpMaxRows
		fpMaxRows = 1000
		defer func() { fpMaxRows = old }()
		f := newFake()
		fpSetup(t, f, fpVars)
		env, _ := setup(t)
		if err := fpEngine(env, ForcePushPlan{}, ForcePush{}).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, _, q, res := f.count(); q != 1 || res != 0 {
			t.Fatalf("queries %d, page reads %d after the cap", q, res)
		}
		if g := fpGapsBy(t, env.Store, "forcepush"); !fpHasGap(g, "", "newest 1000 rows only") {
			t.Fatalf("gaps %+v", g)
		}
		slice := fpEntity(t, env.Store, fpSliceKind, fpSlicePlatform, fpSliceKey)
		if fpDone(slice)["acmecorp"] != true {
			t.Fatal("a capped query must still count as done")
		}
	})
}

// Artifact repos and authors mirrors are refused with a gap. Nothing is fetched.
func TestForcePushRecoverRefusals(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	shas := map[string]any{strings.Repeat("b", 40): 1600000000.0}
	cases := []struct{ key, want string }{
		{"acmecorp/partial", "partial (authors) mirror"},
		{"acmecorp/pkg", "synthetic artifact repository"},
	}
	data := []map[string]any{
		{"scope": ScopeWorkEmail, "mirror": "authors", "mirror_path": "/nonexistent", "forcepush_shas": shas},
		{"scope": ScopeCompany, "artifact": "npm", "forcepush_shas": shas},
	}
	for i, c := range cases {
		id, _, _ := s.UpsertEntity(KRepo, "github", c.key, c.key, data[i], 2)
		e, _ := s.Entity(id)
		if !(ForcePushRecover{}).Accepts(env, e) {
			t.Fatalf("%s not accepted", c.key)
		}
		out := engine.NewOut(env, "forcepush_recover", e)
		if err := (ForcePushRecover{}).Run(context.Background(), env, e, out); err != nil {
			t.Fatal(err)
		}
		if !fpHasGap(fpGapsBy(t, s, "forcepush_recover"), "repo:github:"+c.key, c.want) {
			t.Errorf("%s: no %q gap", c.key, c.want)
		}
	}
	art, _ := s.Entity(fpLookup(t, s, KRepo, "acmecorp/pkg"))
	if _, err := recoverSHAs(context.Background(), env, art, t.TempDir(), []string{strings.Repeat("b", 40)}); !errors.Is(err, ErrArtifactRepo) {
		t.Errorf("recoverSHAs on an artifact repo: %v", err)
	}
}

func fpLookup(t *testing.T, s *store.Store, kind, key string) int64 {
	t.Helper()
	id, err := s.Lookup(kind, "github", key)
	if err != nil || id == 0 {
		t.Fatalf("lookup %s: %v", key, err)
	}
	return id
}

// recoverSHAs resets the scanners once when a commit arrives, and never when
// every commit was already there.
func TestRecoverSHAsResetsScannersOnlyOnNewCommits(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src, head, dangling := fpDanglingFixture(t)
	e := fpMirroredRepo(t, env, "acmecorp/app", src)
	dir := str(e.Data, "mirror_path")
	res, err := recoverSHAs(context.Background(), env, e, dir, []string{head})
	if err != nil || res.Present != 1 || res.Recovered != 0 {
		t.Fatalf("present only: %+v %v", res, err)
	}
	if jobState(env.Store, "scan_gitleaks", e.ID) != "done" {
		t.Fatal("scanners reset with nothing new")
	}
	old := maxRecoverSHAs
	maxRecoverSHAs = 2
	defer func() { maxRecoverSHAs = old }()
	res, err = recoverSHAs(context.Background(), env, e, dir, []string{dangling[0], dangling[1], strings.Repeat("c", 40)})
	if err != nil || res.Recovered != 2 || !res.Capped || res.Gone != 0 {
		t.Fatalf("recover: %+v %v", res, err)
	}
	for _, j := range scanJobsFor(e) {
		if jobState(env.Store, j, e.ID) != "" {
			t.Errorf("%s not reset", j)
		}
	}
	if jobState(env.Store, "code_mirror", e.ID) != "done" {
		t.Error("code_mirror reset")
	}
	if strings.Join(scanJobsFor(e), " ") != "scan_gitleaks scan_trufflehog scan_kingfisher" {
		t.Errorf("scan jobs %v", scanJobsFor(e))
	}
}

// The /activity recovery asks once per activity type and goes through the
// same recoverSHAs path.
func TestRecoverActivitySplitsTypes(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src, _, dangling := fpDanglingFixture(t)
	e := fpMirroredRepo(t, env, "acmecorp/app", src)
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Ratelimit-Resource", "core")
		w.Header().Set("X-Ratelimit-Remaining", "4999")
		if r.URL.Path != "/repos/acmecorp/app/activity" {
			w.WriteHeader(404)
			return
		}
		typ := r.URL.Query().Get("activity_type")
		mu.Lock()
		asked[typ]++
		mu.Unlock()
		switch typ {
		case "force_push":
			fmt.Fprintf(w, `[{"activity_type":"force_push","before":%q},{"activity_type":"force_push","before":"%s"}]`, dangling[0], strings.Repeat("0", 40))
		case "branch_deletion":
			fmt.Fprintf(w, `[{"activity_type":"branch_deletion","before":%q},{"activity_type":"push","before":"%s"}]`, dangling[1], strings.Repeat("d", 40))
		default:
			w.WriteHeader(422)
		}
	}))
	defer srv.Close()
	h := fetch.New("")
	h.MinInterval = 0
	env.GitHub = github.New(h, []string{"test-token"})
	env.GitHub.BaseURL = srv.URL
	rec, gone, truncated, err := recoverActivity(context.Background(), env, e, str(e.Data, "mirror_path"))
	if err != nil || rec != 2 || gone != 0 || truncated {
		t.Fatalf("recoverActivity: rec %d gone %d truncated %v err %v", rec, gone, truncated, err)
	}
	if asked["force_push"] != 1 || asked["branch_deletion"] != 1 || len(asked) != 2 {
		t.Fatalf("activity requests %v", asked)
	}
	if jobState(env.Store, "scan_gitleaks", e.ID) != "" {
		t.Error("scanners not re-queued after recovery")
	}
}

// FuzzParseFPRow feeds arbitrary table values through the row check. A row it
// accepts must be safe to use as an entity key and a git argument.
func FuzzParseFPRow(f *testing.F) {
	f.Add("AcmeCorp", "App", strings.Repeat("a", 40), "1700000000")
	f.Add("acme", "../etc", strings.Repeat("A", 40), "1.7e9")
	f.Add("-x", "a/b", "--upload-pack=x", "")
	f.Add("a", ".", strings.Repeat("0", 40), "9999999999999999")
	f.Fuzz(func(t *testing.T, owner, name, sha, ts string) {
		row := bigquery.Row{"owner": owner, "name": name, "before_sha": sha, "pushed": ts}
		r, err := parseFPRow(row)
		if err != nil {
			return
		}
		if !fpLoginRe.MatchString(r.owner) || strings.ContainsAny(r.name, "/\\\x00 ") || r.name == "." || r.name == ".." {
			t.Fatalf("unsafe repo accepted: %q/%q", r.owner, r.name)
		}
		if !isRecoverableSHA(r.sha) {
			t.Fatalf("bad SHA accepted: %q", r.sha)
		}
		if r.pushed < 0 {
			t.Fatalf("negative time %d", r.pushed)
		}
		for _, v := range []any{ts, int64(len(ts)), float64(len(ts)) * 1e9, time.Unix(int64(len(ts)), 0)} {
			if n, ok := fpEpoch(v); ok && n <= 0 {
				t.Fatalf("fpEpoch(%v) = %d", v, n)
			}
		}
	})
}

func TestFPEpochShapes(t *testing.T) {
	want := int64(1700000000)
	for _, v := range []any{want, float64(want), "1700000000", want * 1000, want * 1000000, time.Unix(want, 0).UTC()} {
		if n, ok := fpEpoch(v); !ok || n != want {
			t.Errorf("fpEpoch(%T %v) = %d %v", v, v, n, ok)
		}
	}
	for _, v := range []any{nil, "x", int64(0), -5.0, true} {
		if _, ok := fpEpoch(v); ok {
			t.Errorf("fpEpoch(%v) accepted", v)
		}
	}
}

// A later query (a new owner) re-runs the forcepush job, and the engine clears
// the job's gaps when it starts. The gaps of the earlier queries must survive.
func TestForcePushGapsSurviveLaterQueries(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	fpOwnersFixture(t, s)
	rows := [][4]string{
		{"acmecorp", "app", "not-a-sha", "1700000000"},
		{"acmecorp", "app", strings.Repeat("e", 40), "1760000000"},
	}
	f := &fpFake{onQuery: func(int) (int, string) { return 200, fpPage(rows, "") }}
	fpSetup(t, f, fpVars)
	if err := fpEngine(env, ForcePushPlan{}, ForcePush{}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	acct, _, _ := s.UpsertEntity(KAccount, "github", "asmith", "asmith", map[string]any{"gh_type": "User", "exists": true}, 2)
	_ = s.AddEvidence(store.Evidence{EntityID: acct, Collector: "test", Feature: "public_member_of_org", Value: "acmecorp", Points: 5})
	f.onQuery = func(int) (int, string) { return 200, fpPage(nil, "") }
	if err := fpEngine(env, ForcePushPlan{}, ForcePush{}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, q, _ := f.count(); q != 2 {
		t.Fatalf("queries %d", q)
	}
	g := fpGapsBy(t, s, "forcepush")
	if !fpHasGap(g, "", "with a before value that is not a 40 hex commit SHA") || !fpHasGap(g, "", "1 rows are dated after 2025-10-09") {
		t.Fatalf("gaps of the first query lost: %+v", g)
	}
}

// A lead inherits its owner's depth, so --max-depth holds back the candidate
// repos of an account it would not expand.
func TestForcePushLeadDepthFollowsOwner(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	fpOwnersFixture(t, s)
	deep, _, _ := s.UpsertEntity(KAccount, "github", "deepdev", "deepdev", map[string]any{"gh_type": "User", "exists": true}, 9)
	_ = s.AddEvidence(store.Evidence{EntityID: deep, Collector: "test", Feature: "public_member_of_org", Value: "acmecorp", Points: 5})
	rows := [][4]string{
		{"deepdev", "dots", strings.Repeat("e", 40), "1700000000"},
		{"acmecorp", "lost", strings.Repeat("f", 40), "1700000000"},
	}
	f := &fpFake{onQuery: func(int) (int, string) { return 200, fpPage(rows, "") }}
	fpSetup(t, f, fpVars)
	if err := fpEngine(env, ForcePushPlan{}, ForcePush{}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e := fpEntity(t, s, KRepo, "github", "deepdev/dots"); e.Depth != 10 {
		t.Errorf("lead of a depth 9 account at depth %d", e.Depth)
	}
	if e := fpEntity(t, s, KRepo, "github", "acmecorp/lost"); e.Depth != 2 {
		t.Errorf("lead of a depth 1 org at depth %d", e.Depth)
	}
}

// A recovery interrupted between a fetch and the scanner reset leaves its
// commits in the mirror. The rerun finds them present and must still queue
// the scanners. A clean rerun must not.
func TestForcePushRecoverAfterInterruption(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	s := env.Store
	src, _, dangling := fpDanglingFixture(t)
	e := fpMirroredRepo(t, env, "acmecorp/app", src)
	dir := str(e.Data, "mirror_path")
	for _, d := range dangling {
		if err := FetchCommit(context.Background(), dir, d); err != nil {
			t.Fatal(err)
		}
	}
	shas := map[string]any{dangling[0]: 1600000000, dangling[1]: 1600000001}
	run := func(marker bool) {
		t.Helper()
		data := map[string]any{"forcepush_shas": shas, "forcepush_recovering": nil}
		if marker {
			data["forcepush_recovering"] = true
		}
		if _, _, err := s.UpsertEntity(KRepo, "github", e.Key, "", data, e.Depth); err != nil {
			t.Fatal(err)
		}
		cur, _ := s.Entity(e.ID)
		if err := (ForcePushRecover{}).Run(context.Background(), env, cur, engine.NewOut(env, "forcepush_recover", cur)); err != nil {
			t.Fatal(err)
		}
		if cur, _ = s.Entity(e.ID); cur.Data["forcepush_recovering"] != nil {
			t.Fatal("marker left after a finished recovery")
		}
	}
	run(false)
	if jobState(s, "scan_gitleaks", e.ID) != "done" {
		t.Fatal("scanners reset although every commit was already present")
	}
	run(true)
	for _, j := range scanJobsFor(e) {
		if jobState(s, j, e.ID) != "" {
			t.Errorf("%s not re-queued after an interrupted recovery", j)
		}
	}
}

// A repo whose list is already full still records that heads were dropped.
func TestForcePushFileCappedWhenFull(t *testing.T) {
	old := fpMaxSHAsPerRepo
	fpMaxSHAsPerRepo = 1
	defer func() { fpMaxSHAsPerRepo = old }()
	env := testEnv(t)
	id, _, _ := env.Store.UpsertEntity(KRepo, "github", "acmecorp/app", "", nil, 2)
	if c, err := fpFile(env, id, map[string]int64{strings.Repeat("a", 40): 1700000000}); err != nil || c {
		t.Fatalf("first file: capped %v err %v", c, err)
	}
	if c, err := fpFile(env, id, map[string]int64{strings.Repeat("b", 40): 1700000001}); err != nil || !c {
		t.Fatalf("second file: capped %v err %v", c, err)
	}
	e, _ := env.Store.Entity(id)
	if !boolean(e.Data, "forcepush_capped") {
		t.Fatalf("forcepush_capped not set: %v", e.Data)
	}
}

// A mirror skipped by an operator limit is retried by code_mirror on the next
// invocation, so recovery waits for it instead of writing a final gap.
func TestForcePushRecoverWaitsForSkippedMirror(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	id, _, _ := s.UpsertEntity(KRepo, "github", "acmecorp/app", "", map[string]any{
		"scope": ScopeCompany, "mirror": "skipped", "skip_reason": "over the mirror budget",
		"forcepush_shas": map[string]any{strings.Repeat("a", 40): 1600000000}}, 2)
	if err := s.StartJob("code_mirror", id); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishJob("code_mirror", id, "skipped", "over budget"); err != nil {
		t.Fatal(err)
	}
	e, _ := s.Entity(id)
	if (ForcePushRecover{}).Accepts(env, e) {
		t.Fatal("recovery accepted a repo whose mirror job will run again")
	}
	doneJobs(t, s, id, "code_mirror")
	if !(ForcePushRecover{}).Accepts(env, e) {
		t.Fatal("recovery refused a repo whose mirror was skipped for good")
	}
}
