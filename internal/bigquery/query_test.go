package bigquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
)

func collect(rows *[]Row) func([]Row) error {
	var mu sync.Mutex
	return func(rs []Row) error {
		mu.Lock()
		defer mu.Unlock()
		*rows = append(*rows, rs...)
		return nil
	}
}

func saver(jobs *[]Job) func(Job) error {
	var mu sync.Mutex
	return func(j Job) error {
		mu.Lock()
		defer mu.Unlock()
		*jobs = append(*jobs, j)
		return nil
	}
}

// The ghdata 2.7 sequence: incomplete, complete with a page token, page 2.
func TestRunSequence(t *testing.T) {
	f := &fakeBQ{dryBytes: "536870912", billed: "536870912"}
	f.onQuery = func(int, map[string]any) (int, string) { return 200, incompleteJ1 }
	f.onResults = func(n int, r *http.Request) (int, string) {
		if got := r.URL.Query().Get("formatOptions.useInt64Timestamp"); got != "true" {
			t.Errorf("useInt64Timestamp = %q", got)
		}
		if r.URL.Query().Get("location") != "US" {
			t.Errorf("location missing on getQueryResults")
		}
		switch {
		case r.URL.Query().Get("pageToken") == "t2":
			return 200, page2
		case n == 1:
			return 200, incompleteJ1
		}
		return 200, page1
	}
	c := newFake(t, f)
	meta := newMeta()
	b := NewBudget(meta, 10*GiB, 5*GiB)
	var rows []Row
	var saved []Job
	job, err := c.Run(context.Background(), ghQuery(), b, nil, saver(&saved), collect(&rows))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0]["email"] != "dev@example.com" || rows[1]["author_name"] != nil {
		t.Errorf("rows = %v", rows)
	}
	if a := rows[0]["actors"].([]any); len(a) != 1 || a[0] != "octocat" {
		t.Errorf("actors = %v", rows[0]["actors"])
	}
	if ts := rows[0]["first_seen"].(time.Time); !ts.Equal(time.Unix(1756684800, 0)) {
		t.Errorf("first_seen = %v", ts)
	}
	if !job.Settled || job.Billed != 536870912 || job.JobID != "j1" {
		t.Errorf("job = %+v", job)
	}
	if got := meta.get(); got != 536870912 {
		t.Errorf("meta = %d, want billed bytes", got)
	}
	dry, q, _ := f.counts()
	if dry != 1 || q != 1 || f.jobGets != 1 {
		t.Errorf("dry=%d queries=%d jobGets=%d", dry, q, f.jobGets)
	}
	// Saved: once with the requestId, once with the jobId, once settled.
	if len(saved) != 3 || saved[0].RequestID == "" || saved[0].JobID != "" || saved[1].JobID != "j1" || !saved[2].Settled {
		t.Errorf("saved = %+v", saved)
	}
	if saved[0].RequestID != saved[2].RequestID {
		t.Errorf("requestId changed")
	}
}

// The request golden: useLegacySql false, maximumBytesBilled a string, typed
// parameters, the requestId and the location.
func TestQueryRequestGolden(t *testing.T) {
	f := &fakeBQ{dryBytes: "1000000000"}
	f.onQuery = func(int, map[string]any) (int, string) {
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[{"f":[{"v":"1"}]}],"totalBytesBilled":"1000000000","jobReference":{"projectId":"test-project","jobId":"j9","location":"US"}}`
	}
	c := newFake(t, f)
	c.PageSize = 10000
	c.PollTimeout = 60 * time.Second
	var saved []Job
	var rows []Row
	job, err := c.Run(context.Background(), ghQuery(), NewBudget(newMeta(), 10*GiB, 5*GiB), nil, saver(&saved), collect(&rows))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(f.bodies[0], &m); err != nil {
		t.Fatal(err)
	}
	if v, ok := m["useLegacySql"]; !ok || v != false {
		t.Errorf("useLegacySql = %v (present %v)", v, ok)
	}
	if _, ok := m["maximumBytesBilled"].(string); !ok {
		t.Errorf("maximumBytesBilled is %T, want string", m["maximumBytesBilled"])
	}
	if m["requestId"] != job.RequestID {
		t.Errorf("requestId = %v, want %s", m["requestId"], job.RequestID)
	}
	if f.jobGets != 0 {
		t.Errorf("billed bytes were in the response, jobs.get should not run")
	}
	got := bytes.ReplaceAll(f.bodies[0], []byte(job.RequestID), []byte("REQUEST-ID"))
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, got, "", "  "); err != nil {
		t.Fatal(err)
	}
	pretty.WriteByte('\n')
	golden := filepath.Join("testdata", "query_request.golden.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, pretty.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pretty.Bytes(), want) {
		t.Errorf("request body differs from golden:\n%s", pretty.String())
	}
}

func TestDryRun(t *testing.T) {
	f := &fakeBQ{dryBytes: "536870912000"}
	c := newFake(t, f)
	est, err := c.DryRun(context.Background(), ghQuery())
	if err != nil || est.Bytes != 536870912000 || est.hash == "" {
		t.Fatalf("est = %+v, err = %v", est, err)
	}
	// A dry run must start no job.
	if _, q, _ := f.counts(); q != 0 {
		t.Errorf("dry run started %d jobs", q)
	}
	// No estimate in the answer: fail closed.
	f.dryBytes = ""
	if _, err := c.DryRun(context.Background(), ghQuery()); err == nil {
		t.Error("missing totalBytesProcessed accepted")
	}
}

func TestOverBudgetFromDryRun(t *testing.T) {
	f := &fakeBQ{dryBytes: "700000000000"} // about 652 GiB, over a 650 GiB query cap
	f.onQuery = func(int, map[string]any) (int, string) { t.Error("query ran"); return 500, "" }
	c := newFake(t, f)
	_, err := c.Run(context.Background(), ghQuery(), NewBudget(newMeta(), 900*GiB, 650*GiB), nil, func(Job) error { return nil }, func([]Row) error { return nil })
	if !errors.Is(err, ErrOverBudget) || !errors.Is(err, engine.ErrOverBudget) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "MUNCHER_BQ_MAX_GB_QUERY") {
		t.Errorf("gap does not name the variable: %v", err)
	}
}

// A stored jobId is polled. jobs.query is never called again.
func TestResumeWithJobID(t *testing.T) {
	f := &fakeBQ{dryBytes: "100", billed: "20971520"}
	f.onQuery = func(int, map[string]any) (int, string) { t.Error("resume issued jobs.query"); return 500, "" }
	f.onResults = func(n int, r *http.Request) (int, string) {
		if r.URL.Query().Get("pageToken") == "t2" {
			return 200, page2
		}
		return 200, page1
	}
	c := newFake(t, f)
	meta := newMeta()
	meta.v[MetaKey] = 30 << 20 // the reservation of the interrupted run
	q := ghQuery()
	prev := Job{RequestID: "11111111-2222-4333-8444-555555555555", JobID: "j1", Location: "US", QueryHash: q.hash(), Estimate: 100, Reserved: 30 << 20}
	var rows []Row
	job, err := c.Run(context.Background(), q, NewBudget(meta, GiB, GiB), &prev, func(Job) error { return nil }, collect(&rows))
	if err != nil {
		t.Fatal(err)
	}
	dry, queries, _ := f.counts()
	if dry != 0 || queries != 0 || len(rows) != 2 {
		t.Errorf("dry=%d queries=%d rows=%d", dry, queries, len(rows))
	}
	if !job.Settled || meta.get() != 20971520 {
		t.Errorf("job=%+v meta=%d", job, meta.get())
	}
	// A settled job is read again without touching the budget.
	if _, err := c.Run(context.Background(), q, NewBudget(meta, GiB, GiB), &job, func(Job) error { return nil }, collect(&rows)); err != nil {
		t.Fatal(err)
	}
	if meta.get() != 20971520 {
		t.Errorf("settled resume moved the budget to %d", meta.get())
	}
	// A stored job for another query is refused.
	other := Query{SQL: "SELECT 2"}
	if _, err := c.Run(context.Background(), other, NewBudget(meta, GiB, GiB), &job, func(Job) error { return nil }, collect(&rows)); !errors.Is(err, ErrJobMismatch) {
		t.Errorf("mismatch err = %v", err)
	}
}

// A crash between jobs.query and saving the jobId: the retry sends the same
// requestId, and the first reservation stays counted.
func TestResumeWithRequestIDOnly(t *testing.T) {
	f := &fakeBQ{dryBytes: "1048576", billed: "10485760"}
	f.onQuery = func(int, map[string]any) (int, string) {
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[],"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j2","location":"US"}}`
	}
	c := newFake(t, f)
	meta := newMeta()
	meta.v[MetaKey] = 10 << 20
	q := ghQuery()
	prev := Job{RequestID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", QueryHash: q.hash(), Reserved: 10 << 20}
	job, err := c.Run(context.Background(), q, NewBudget(meta, GiB, GiB), &prev, func(Job) error { return nil }, func([]Row) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(f.bodies[0], &m)
	if m["requestId"] != prev.RequestID || job.RequestID != prev.RequestID {
		t.Errorf("requestId = %v, want the stored one", m["requestId"])
	}
	if got := meta.get(); got != 20<<20 {
		t.Errorf("meta = %d, want old reservation plus billed", got)
	}
}

// jobComplete:false forever ends at MaxWait with a cancel.
func TestPollDeadline(t *testing.T) {
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(int, map[string]any) (int, string) { return 200, incompleteJ1 }
	f.onResults = func(int, *http.Request) (int, string) { return 200, incompleteJ1 }
	c := newFake(t, f)
	c.MaxWait = 100 * time.Millisecond
	meta := newMeta()
	var saved []Job
	_, err := c.Run(context.Background(), ghQuery(), NewBudget(meta, GiB, GiB), nil, saver(&saved), func([]Row) error { return nil })
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
	if f.cancels != 1 {
		t.Errorf("cancels = %d", f.cancels)
	}
	// A cancelled job may still be billed: the reservation stays.
	if meta.get() != minBilled {
		t.Errorf("meta = %d, want the reservation kept", meta.get())
	}
	if last := saved[len(saved)-1]; last.JobID != "j1" || last.Settled {
		t.Errorf("last saved = %+v", last)
	}
}

// A query BigQuery rejects returns its reservation.
func TestFailedQueryReleases(t *testing.T) {
	invalid := `{"error":{"code":400,"message":"Syntax error","errors":[{"reason":"invalidQuery","message":"Syntax error"}]}}`
	for name, tc := range map[string]struct {
		onQuery   func(int, map[string]any) (int, string)
		onResults func(int, *http.Request) (int, string)
		want      error
		kept      bool
	}{
		"rejected at start": {
			onQuery: func(int, map[string]any) (int, string) { return 400, invalid },
			want:    ErrBadQuery,
		},
		"failed while polling": {
			onQuery: func(int, map[string]any) (int, string) { return 200, incompleteJ1 },
			onResults: func(int, *http.Request) (int, string) {
				return 400, `{"error":{"code":400,"message":"Resources exceeded","errors":[{"reason":"resourcesExceeded","message":"Resources exceeded"}]}}`
			},
			want: ErrBadQuery,
		},
		"failed job in a 200": {
			onQuery: func(int, map[string]any) (int, string) {
				return 200, `{"jobComplete":true,"errors":[{"reason":"jobBackendError","message":"retry"}],"jobReference":{"projectId":"test-project","jobId":"j3"}}`
			},
			want: ErrTransient,
		},
		"5xx at start keeps it": {
			onQuery: func(int, map[string]any) (int, string) {
				return 503, `{"error":{"code":503,"message":"backend","errors":[{"reason":"backendError"}]}}`
			},
			want: ErrTransient,
			kept: true,
		},
		"expired results keep it": {
			onQuery: func(int, map[string]any) (int, string) { return 200, incompleteJ1 },
			onResults: func(int, *http.Request) (int, string) {
				return 404, `{"error":{"code":404,"message":"Not found: Job test-project:US.j1","errors":[{"reason":"notFound"}]}}`
			},
			want: ErrBadQuery,
			kept: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeBQ{dryBytes: "1", onQuery: tc.onQuery, onResults: tc.onResults}
			c := newFake(t, f)
			meta := newMeta()
			var saved []Job
			_, err := c.Run(context.Background(), ghQuery(), NewBudget(meta, GiB, GiB), nil, saver(&saved), func([]Row) error { return nil })
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			want := int64(0)
			if tc.kept {
				want = minBilled
			}
			if meta.get() != want {
				t.Errorf("meta = %d, want %d", meta.get(), want)
			}
			if !tc.kept && !saved[len(saved)-1].Settled {
				t.Errorf("released job not saved as settled")
			}
		})
	}
}

// Eight parallel slices through Run never pass the cap, and failed ones give
// their bytes back.
func TestBudgetParallelRun(t *testing.T) {
	const est = 100 << 20 // reserves 110 MiB each
	f := &fakeBQ{dryBytes: "104857600"}
	var mu sync.Mutex
	f.onQuery = func(n int, _ map[string]any) (int, string) {
		time.Sleep(20 * time.Millisecond) // keep reservations overlapping
		mu.Lock()
		defer mu.Unlock()
		if n%2 == 0 {
			return 400, `{"error":{"code":400,"message":"bad","errors":[{"reason":"invalidQuery"}]}}`
		}
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[],"totalBytesBilled":"104857600","jobReference":{"projectId":"test-project","jobId":"jp","location":"US"}}`
	}
	c := newFake(t, f)
	meta := newMeta()
	const cap = 350 << 20 // room for three reservations at once
	b := NewBudget(meta, cap, GiB)
	var wg sync.WaitGroup
	var okN, failN, overN int
	var cmu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Run(context.Background(), ghQuery(), b, nil, func(Job) error { return nil }, func([]Row) error { return nil })
			cmu.Lock()
			defer cmu.Unlock()
			switch {
			case err == nil:
				okN++
			case errors.Is(err, ErrOverBudget):
				overN++
			default:
				failN++
			}
		}()
	}
	wg.Wait()
	if meta.max > cap {
		t.Errorf("meta reached %d, over the cap %d", meta.max, cap)
	}
	if got := meta.get(); got != int64(okN)*est {
		t.Errorf("meta = %d, want %d successes x billed", got, okN)
	}
	if okN+failN+overN != 8 || okN == 0 {
		t.Errorf("ok=%d failed=%d over=%d", okN, failN, overN)
	}
}

func TestQueryNeedsReservation(t *testing.T) {
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(int, map[string]any) (int, string) { return 200, incompleteJ1 }
	c := newFake(t, f)
	ctx := context.Background()
	if _, err := c.Query(ctx, ghQuery(), nil); err == nil {
		t.Error("Query ran without a reservation")
	}
	b := NewBudget(newMeta(), GiB, GiB)
	if _, err := b.Reserve(Estimate{Bytes: 1}); err == nil {
		t.Error("Reserve accepted an estimate that no dry run made")
	}
	est, err := c.DryRun(ctx, Query{SQL: "SELECT 1"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.Reserve(est)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query(ctx, ghQuery(), r); !errors.Is(err, ErrJobMismatch) {
		t.Errorf("a cheap estimate vouched for another query: %v", err)
	}
	if _, err := c.Query(ctx, Query{SQL: "SELECT 1"}, r); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query(ctx, Query{SQL: "SELECT 1"}, r); err == nil {
		t.Error("a reservation started a second job")
	}
	if _, err := b.Resume(Job{RequestID: "x"}); err == nil {
		t.Error("Resume accepted a job with no jobId")
	}
	if _, q, _ := f.counts(); q != 1 {
		t.Errorf("jobs.query called %d times, want 1", q)
	}
}

func TestErrorReasons(t *testing.T) {
	sample, err := os.ReadFile(filepath.Join("testdata", "error_401.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := parseError(401, sample)
	if e.Reason != "required" || !errors.Is(e, ErrAuth) || !errors.Is(e, engine.ErrNotConfigured) {
		t.Errorf("401 sample: %+v", e)
	}
	for reason, want := range map[string]error{
		"bytesBilledLimitExceeded": ErrBytesLimit,
		"rateLimitExceeded":        ErrTransient,
		"jobBackendError":          ErrTransient,
		"billingNotEnabled":        ErrBilling,
		"quotaExceeded":            ErrQuota,
		"invalidQuery":             ErrBadQuery,
		"accessDenied":             ErrAuth,
	} {
		body := strings.Replace(string(sample), `"reason": "required"`, `"reason": "`+reason+`"`, 1)
		if e := parseError(400, []byte(body)); !errors.Is(e, want) || e.Reason != reason {
			t.Errorf("%s: got %v (%s)", reason, e.kind, e.Reason)
		}
	}
	if !errors.Is(parseError(400, []byte(`{"error":{"errors":[{"reason":"bytesBilledLimitExceeded"}]}}`)), engine.ErrOverBudget) {
		t.Error("bytes limit is not an engine over-budget error")
	}
	if !errors.Is(parseError(404, []byte(`{"error":{"message":"Not found: Project nope-123","errors":[{"reason":"notFound"}]}}`)), ErrBilling) {
		t.Error("missing project is not ErrBilling")
	}
	if !errors.Is(parseError(502, []byte(`<html>bad gateway</html>`)), ErrTransient) {
		t.Error("502 without envelope is not transient")
	}
}

// A 401 drops the token and tries once more with a fresh one.
func TestRefreshOn401(t *testing.T) {
	f := &fakeBQ{dryBytes: "5"}
	c := newFake(t, f)
	srv := c.BaseURL
	var calls int
	var mu sync.Mutex
	c.BaseURL = srv
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		if r.Header.Get("Authorization") == "Bearer synthetic-token-0001" {
			return jsonResp(401, `{"error":{"code":401,"errors":[{"reason":"required"}]}}`), nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	ts := c.Auth.(*staticTokens)
	ts.next = "synthetic-token-0002"
	est, err := c.DryRun(context.Background(), ghQuery())
	if err != nil || est.Bytes != 5 {
		t.Fatalf("est=%v err=%v", est, err)
	}
	if ts.inv != 1 || calls != 2 {
		t.Errorf("invalidations=%d calls=%d", ts.inv, calls)
	}
	// A token that stays rejected ends in ErrAuth that does not echo it.
	ts.next = ""
	ts.tok = "synthetic-token-0001"
	_, err = c.DryRun(context.Background(), ghQuery())
	if !errors.Is(err, ErrAuth) || strings.Contains(err.Error(), "synthetic-token") {
		t.Errorf("err = %v", err)
	}
}

func TestPagesRepeatedToken(t *testing.T) {
	f := &fakeBQ{}
	f.onResults = func(int, *http.Request) (int, string) { return 200, page1 }
	c := newFake(t, f)
	r, err := NewBudget(newMeta(), GiB, GiB).Resume(Job{JobID: "j1", Settled: true})
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.Poll(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Pages(context.Background(), r, first, func([]Row) error { return nil }); err == nil {
		t.Error("a page token loop was followed")
	}
}

func TestParams(t *testing.T) {
	q := Query{SQL: "SELECT @a", Params: []Param{
		Int64Param("a", 7), BoolParam("b", true),
		TimestampParam("c", time.Date(2025, 1, 2, 3, 4, 5, 6000, time.UTC)),
		DateParam("d", time.Date(2025, 1, 2, 23, 0, 0, 0, time.UTC)),
	}}
	if err := q.validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(q.Params)
	for _, want := range []string{`"type":"INT64"`, `"value":"7"`, `"value":"true"`, `"value":"2025-01-02 03:04:05.000006+00:00"`, `"value":"2025-01-02"`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("params lack %s: %s", want, b)
		}
	}
	for _, bad := range []Query{
		{SQL: "x", Params: []Param{StringParam("a;DROP", "v")}},
		{SQL: "x", Params: []Param{StringParam("a", "v"), StringParam("a", "w")}},
		{SQL: "x", Params: []Param{StringArrayParam("d", nil)}},
		{SQL: ""},
	} {
		if bad.validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}
