package bigquery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
)

const notFoundJob = `{"error":{"code":404,"message":"Not found: Job test-project:US.j1","errors":[{"reason":"notFound","message":"Not found: Job test-project:US.j1"}]}}`

// A stored job whose results expired is closed at its reservation and the
// query starts over through a dry run and a new reservation.
func TestResumeExpiredJob(t *testing.T) {
	f := &fakeBQ{dryBytes: "1048576"}
	f.onQuery = func(int, map[string]any) (int, string) {
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[{"f":[{"v":"7"}]}],"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j5","location":"US"}}`
	}
	f.onResults = func(n int, r *http.Request) (int, string) {
		if !strings.HasSuffix(r.URL.Path, "/j1") {
			t.Errorf("unexpected results call %s", r.URL.Path)
		}
		return 404, notFoundJob
	}
	c := newFake(t, f)
	meta := newMeta()
	meta.v[MetaKey] = 30 << 20 // the interrupted run's reservation
	q := ghQuery()
	prev := Job{RequestID: "11111111-2222-4333-8444-555555555555", JobID: "j1", Location: "US", QueryHash: q.hash(), Estimate: 100, Reserved: 30 << 20}
	var saved []Job
	var rows []Row
	job, err := c.Run(context.Background(), q, NewBudget(meta, GiB, GiB), &prev, saver(&saved), collect(&rows))
	if err != nil {
		t.Fatal(err)
	}
	dry, queries, results := f.counts()
	if dry != 1 || queries != 1 || results != 1 || len(rows) != 1 {
		t.Errorf("dry=%d queries=%d results=%d rows=%d", dry, queries, results, len(rows))
	}
	if saved[0].JobID != "" || !saved[0].Settled || saved[0].Billed != 30<<20 {
		t.Errorf("expired job not closed first: %+v", saved[0])
	}
	if job.JobID != "j5" || job.RequestID == prev.RequestID || !job.Settled {
		t.Errorf("job = %+v", job)
	}
	// The old reservation stays spent, plus the new job's bill.
	if got := meta.get(); got != 40<<20 {
		t.Errorf("meta = %d, want %d", got, 40<<20)
	}
}

// When the restart itself fails, Run reports the closed job, never the dead
// jobId, so a caller saving the result does not loop on it.
func TestResumeExpiredJobRestartFails(t *testing.T) {
	f := &fakeBQ{dryBytes: "1048576"}
	f.onQuery = func(int, map[string]any) (int, string) { t.Error("query ran over budget"); return 500, "" }
	f.onResults = func(int, *http.Request) (int, string) { return 404, notFoundJob }
	c := newFake(t, f)
	meta := newMeta()
	meta.v[MetaKey] = 30 << 20
	q := ghQuery()
	prev := Job{RequestID: "11111111-2222-4333-8444-555555555555", JobID: "j1", Location: "US", QueryHash: q.hash(), Reserved: 30 << 20}
	// The cap leaves no room for a second reservation.
	job, err := c.Run(context.Background(), q, NewBudget(meta, 35<<20, GiB), &prev, func(Job) error { return nil }, func([]Row) error { return nil })
	if !errors.Is(err, ErrOverBudget) {
		t.Fatalf("err = %v", err)
	}
	if job.JobID != "" || !job.Settled {
		t.Errorf("job = %+v", job)
	}
	if meta.get() != 30<<20 {
		t.Errorf("meta = %d", meta.get())
	}
	// The next call with the closed job starts fresh, with a new requestId.
	f.onQuery = func(int, map[string]any) (int, string) {
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[],"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j6","location":"US"}}`
	}
	job2, err := c.Run(context.Background(), q, NewBudget(meta, GiB, GiB), &job, func(Job) error { return nil }, func([]Row) error { return nil })
	if err != nil || job2.JobID != "j6" || job2.RequestID == prev.RequestID {
		t.Errorf("job2 = %+v, err = %v", job2, err)
	}
}

// A 404 for a missing billing project is a setup error, not an expired job:
// no new query is started.
func TestResumeMissingProjectNoRestart(t *testing.T) {
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(int, map[string]any) (int, string) { t.Error("query ran"); return 500, "" }
	f.onResults = func(int, *http.Request) (int, string) {
		return 404, `{"error":{"code":404,"message":"Not found: Project test-project","errors":[{"reason":"notFound"}]}}`
	}
	c := newFake(t, f)
	q := ghQuery()
	prev := Job{RequestID: "r", JobID: "j1", QueryHash: q.hash(), Reserved: minBilled}
	if _, err := c.Run(context.Background(), q, NewBudget(newMeta(), GiB, GiB), &prev, func(Job) error { return nil }, func([]Row) error { return nil }); !errors.Is(err, ErrBilling) {
		t.Errorf("err = %v", err)
	}
	if dry, _, _ := f.counts(); dry != 0 {
		t.Errorf("dry runs = %d", dry)
	}
}

// A 409 on jobs.query may mean the job exists and ran: the bytes stay.
func TestConflictAtStartKeepsReservation(t *testing.T) {
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(int, map[string]any) (int, string) {
		return 409, `{"error":{"code":409,"message":"Already Exists: Job","errors":[{"reason":"duplicate"}]}}`
	}
	c := newFake(t, f)
	meta := newMeta()
	if _, err := c.Run(context.Background(), ghQuery(), NewBudget(meta, GiB, GiB), nil, func(Job) error { return nil }, func([]Row) error { return nil }); err == nil {
		t.Fatal("409 accepted")
	}
	if meta.get() != minBilled {
		t.Errorf("meta = %d, want the reservation kept", meta.get())
	}
}

// A job that failed (jobBackendError) is released and saved without its
// jobId, so the next call starts a new job with a new requestId instead of
// polling the dead one.
func TestFailedJobRetriesWithNewJob(t *testing.T) {
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(n int, _ map[string]any) (int, string) {
		if n == 1 {
			return 200, `{"jobComplete":true,"errors":[{"reason":"jobBackendError","message":"retry"}],"jobReference":{"projectId":"test-project","jobId":"j3","location":"US"}}`
		}
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[{"f":[{"v":"1"}]}],"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j4","location":"US"}}`
	}
	f.onResults = func(int, *http.Request) (int, string) {
		t.Error("the failed job was polled")
		return 500, ""
	}
	c := newFake(t, f)
	meta := newMeta()
	var saved []Job
	job, err := c.Run(context.Background(), ghQuery(), NewBudget(meta, GiB, GiB), nil, saver(&saved), func([]Row) error { return nil })
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("err = %v", err)
	}
	if job.JobID != "" || !job.Settled || saved[len(saved)-1].JobID != "" || meta.get() != 0 {
		t.Fatalf("job = %+v, last saved = %+v, meta = %d", job, saved[len(saved)-1], meta.get())
	}
	var rows []Row
	job2, err := c.Run(context.Background(), ghQuery(), NewBudget(meta, GiB, GiB), &job, saver(&saved), collect(&rows))
	if err != nil {
		t.Fatal(err)
	}
	if job2.JobID != "j4" || job2.RequestID == job.RequestID || len(rows) != 1 {
		t.Errorf("job2 = %+v, rows = %d", job2, len(rows))
	}
	if dry, q, _ := f.counts(); dry != 2 || q != 2 {
		t.Errorf("dry=%d queries=%d", dry, q)
	}
}

// A server that hands out a new page token forever is cut off at MaxWait.
func TestPagesDeadline(t *testing.T) {
	f := &fakeBQ{}
	f.onResults = func(n int, r *http.Request) (int, string) {
		time.Sleep(5 * time.Millisecond)
		return 200, strings.Replace(page1, `"pageToken":"t2"`, fmt.Sprintf(`"pageToken":"t%d"`, n+1), 1)
	}
	c := newFake(t, f)
	c.MaxWait = 150 * time.Millisecond
	r, err := NewBudget(newMeta(), GiB, GiB).Resume(Job{JobID: "j1", Settled: true})
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.Poll(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Pages(context.Background(), r, first, func([]Row) error { return nil }); !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v", err)
	}
}

// A refusal carries the estimate and names the variable, for the gap row.
func TestBudgetErrorCarriesEstimate(t *testing.T) {
	meta := newMeta()
	meta.v[MetaKey] = 800 * GiB
	b := NewBudget(meta, 900*GiB, 650*GiB)
	_, err := b.Reserve(Estimate{Bytes: 200 * GiB, hash: "h"})
	var be *BudgetError
	if !errors.As(err, &be) || be.Var != "MUNCHER_BQ_MAX_GB" || be.Estimate != 200*GiB || be.Spent != 800*GiB {
		t.Fatalf("err = %#v", err)
	}
	if !errors.Is(err, ErrOverBudget) || !errors.Is(err, engine.ErrOverBudget) || !strings.Contains(err.Error(), "200.0 GiB") {
		t.Errorf("err = %v", err)
	}
	// MUNCHER_BQ_MAX_GB_QUERY=0 admits nothing, not even a free-tier query.
	b0, err := BudgetFromEnv(newMeta(), env(map[string]string{"MUNCHER_BQ_MAX_GB_QUERY": "0"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b0.Reserve(Estimate{Bytes: 0, hash: "h"}); !errors.As(err, &be) || be.Var != "MUNCHER_BQ_MAX_GB_QUERY" {
		t.Errorf("zero per-query cap: %v", err)
	}
}

// The force-push table's project name passes the identifier check.
func TestTableRefForcePush(t *testing.T) {
	ref, err := TableRef("external-truffle-security-gha", "force_push_commits", "pushes")
	if err != nil || ref != "`external-truffle-security-gha.force_push_commits.pushes`" {
		t.Errorf("ref = %q, err = %v", ref, err)
	}
}

// A job that timed out was cancelled. When the next call finds it stopped, it
// closes the job at its full reservation (a cancelled job may still bill) and
// drops the jobId, so the call after that starts a new job instead of polling
// the stopped one forever.
func TestStoppedJobClosedThenRestarts(t *testing.T) {
	stopped := `{"error":{"code":400,"message":"Job execution was cancelled: User requested cancellation","errors":[{"reason":"stopped","message":"Job execution was cancelled"}]}}`
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(n int, _ map[string]any) (int, string) {
		if n == 1 {
			return 200, incompleteJ1
		}
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[{"f":[{"v":"1"}]}],"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j7","location":"US"}}`
	}
	timedOut := true
	f.onResults = func(int, *http.Request) (int, string) {
		if timedOut {
			return 200, incompleteJ1
		}
		return 400, stopped
	}
	c := newFake(t, f)
	c.MaxWait = 50 * time.Millisecond
	meta := newMeta()
	b := NewBudget(meta, GiB, GiB)
	var saved []Job
	job, err := c.Run(context.Background(), ghQuery(), b, nil, saver(&saved), func([]Row) error { return nil })
	if !errors.Is(err, ErrTimeout) || job.JobID != "j1" {
		t.Fatalf("job = %+v, err = %v", job, err)
	}
	timedOut = false
	c.MaxWait = 3 * time.Second
	job, err = c.Run(context.Background(), ghQuery(), b, &job, saver(&saved), func([]Row) error { return nil })
	if !errors.Is(err, ErrStopped) {
		t.Fatalf("err = %v", err)
	}
	if last := saved[len(saved)-1]; last.JobID != "" || !last.Settled || last.Billed != minBilled {
		t.Errorf("stopped job not closed: %+v", last)
	}
	if job.JobID != "" || meta.get() != minBilled {
		t.Errorf("job = %+v, meta = %d", job, meta.get())
	}
	var rows []Row
	job, err = c.Run(context.Background(), ghQuery(), b, &job, saver(&saved), collect(&rows))
	if err != nil || job.JobID != "j7" || len(rows) != 1 {
		t.Fatalf("restart: job = %+v, rows = %d, err = %v", job, len(rows), err)
	}
	if meta.get() != minBilled+10485760 {
		t.Errorf("meta = %d", meta.get())
	}
}

// When jobs.query names a job but its answer cannot be used, the jobId is
// saved with the kept reservation. The next call polls that job instead of
// reserving the bytes a second time.
func TestUnusableStartSavesJobID(t *testing.T) {
	f := &fakeBQ{dryBytes: "1"}
	f.onQuery = func(n int, _ map[string]any) (int, string) {
		if n > 1 {
			t.Error("jobs.query sent twice")
		}
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[{"f":[{"v":"not a number"}]}],"jobReference":{"projectId":"test-project","jobId":"j8","location":"US"}}`
	}
	f.onResults = func(int, *http.Request) (int, string) {
		return 200, `{"jobComplete":true,"schema":{"fields":[{"name":"n","type":"INTEGER"}]},"rows":[{"f":[{"v":"2"}]}],"totalBytesBilled":"10485760","jobReference":{"projectId":"test-project","jobId":"j8","location":"US"}}`
	}
	c := newFake(t, f)
	meta := newMeta()
	b := NewBudget(meta, GiB, GiB)
	var saved []Job
	job, err := c.Run(context.Background(), ghQuery(), b, nil, saver(&saved), func([]Row) error { return nil })
	if err == nil {
		t.Fatal("bad row accepted")
	}
	if last := saved[len(saved)-1]; last.JobID != "j8" || last.Settled {
		t.Fatalf("last saved = %+v", last)
	}
	var rows []Row
	if _, err := c.Run(context.Background(), ghQuery(), b, &job, saver(&saved), collect(&rows)); err != nil || len(rows) != 1 {
		t.Fatalf("resume: rows = %d, err = %v", len(rows), err)
	}
	if dry, q, _ := f.counts(); dry != 1 || q != 1 || meta.get() != 10485760 {
		t.Errorf("dry=%d queries=%d meta=%d", dry, q, meta.get())
	}
}
