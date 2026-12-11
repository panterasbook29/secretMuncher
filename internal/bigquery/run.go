package bigquery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// Run executes q under the budget and hands every result page to fn. It is
// the path collectors use, and it always prices the query first.
//
// save persists the job state (on the slice entity, say). It is called after
// the reservation (the job then holds its requestId), after jobs.query (its
// jobId) and when the job is settled. prev is the state saved by an earlier
// call for the same query, or nil:
//
//   - prev has a jobId: the stored job is polled and read again. No new job.
//     If it was already settled, the budget is left alone. If BigQuery no
//     longer knows the job (results are kept about a day), the job is saved
//     as settled at its full reservation, without its jobId, and the query
//     starts over from a dry run, so the second price passes the budget too.
//   - prev has only a requestId (a crash between jobs.query and saving its
//     jobId): a new dry run and reservation, and jobs.query again with the
//     same requestId. BigQuery documents that read-only queries may ignore a
//     requestId, so the first attempt may have run. Its reservation is kept
//     as spent, so the budget never undercounts.
//
// A query BigQuery rejected or failed returns its reservation, because failed
// queries are not billed. A job that was cancelled or hit the job time limit
// is closed at its full reservation. Either way the jobId is dropped, so the
// next call starts a new job. A timeout, a transport error or a 5xx on
// jobs.query keeps the reservation: the job may have run.
func (c *Client) Run(ctx context.Context, q Query, b *Budget, prev *Job, save func(Job) error, fn func([]Row) error) (Job, error) {
	if b == nil || save == nil || fn == nil {
		return Job{}, errors.New("bigquery: Run needs a budget, a save function and a row function")
	}
	h := q.hash()
	if prev != nil && (prev.JobID != "" || prev.RequestID != "") && prev.QueryHash != h {
		return *prev, ErrJobMismatch
	}
	r, first, err := c.start(ctx, q, b, prev, save)
	if err != nil {
		return jobOf(r, prev), err
	}
	if r.live() {
		billed := c.billed(ctx, r.Job(), first)
		// Saved as settled before meta moves, so a crash in between overcounts.
		if err := save(r.preview(billed)); err != nil {
			return r.Job(), fmt.Errorf("bigquery: save job: %w", err)
		}
		if err := r.Settle(billed); err != nil {
			return r.Job(), err
		}
	}
	return r.Job(), c.Pages(ctx, r, first, fn)
}

// start returns a reservation whose job is complete, and its first page.
func (c *Client) start(ctx context.Context, q Query, b *Budget, prev *Job, save func(Job) error) (*Reservation, *Page, error) {
	if prev != nil && prev.JobID != "" {
		r, first, err := c.resume(ctx, b, *prev, save)
		if !errors.Is(err, errJobGone) {
			return r, first, err
		}
		gone := r.Job()
		nr, first, err := c.fresh(ctx, q, b, &gone, save)
		if nr == nil {
			// Report the closed job, so a caller that saves Run's result
			// does not restore the dead jobId.
			nr = r
		}
		return nr, first, err
	}
	return c.fresh(ctx, q, b, prev, save)
}

// fresh prices, reserves and starts a new job. prev may carry the requestId
// of an attempt whose jobId was never saved.
func (c *Client) fresh(ctx context.Context, q Query, b *Budget, prev *Job, save func(Job) error) (*Reservation, *Page, error) {
	est, err := c.DryRun(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	r, err := b.Reserve(est)
	if err != nil {
		return nil, nil, err
	}
	if prev != nil && prev.RequestID != "" && !prev.Settled {
		r.job.RequestID = prev.RequestID
	}
	r.job.Location = c.Location
	if err := save(r.Job()); err != nil {
		// Nothing was sent, so the bytes go back.
		return r, nil, errors.Join(fmt.Errorf("bigquery: save job: %w", err), r.Release())
	}
	first, err := c.Query(ctx, q, r)
	if err != nil {
		return r, nil, c.failed(r, save, err, true)
	}
	if err := save(r.Job()); err != nil {
		// The job runs anyway. Its reservation stays, and the saved requestId
		// lets the next call retry it.
		return r, nil, fmt.Errorf("bigquery: save job: %w", err)
	}
	if !first.Complete {
		if first, err = c.Poll(ctx, r); err != nil {
			return r, nil, c.failed(r, save, err, false)
		}
	}
	return r, first, nil
}

// errJobGone means a stored job can no longer be read.
var errJobGone = errors.New("bigquery: stored job no longer exists")

// resume polls a stored job. A job BigQuery no longer knows is closed: its
// reservation is kept as spent and its jobId dropped, then errJobGone tells
// start to begin again.
func (c *Client) resume(ctx context.Context, b *Budget, prev Job, save func(Job) error) (*Reservation, *Page, error) {
	r, err := b.Resume(prev)
	if err != nil {
		return nil, nil, err
	}
	first, err := c.Poll(ctx, r)
	if err == nil {
		return r, first, nil
	}
	if !jobGone(err) {
		return r, nil, c.failed(r, save, err, false)
	}
	if cerr := closeJob(r, save, r.Job().Reserved); cerr != nil {
		return r, nil, errors.Join(err, cerr)
	}
	return r, nil, errJobGone
}

// closeJob settles a job that will never be read again and drops its jobId,
// so the next call starts a new job (with a new requestId) instead of polling
// a dead one. The closed job is saved before meta moves. A job settled
// earlier keeps its bill.
func closeJob(r *Reservation, save func(Job) error, billed int64) error {
	if j := r.Job(); j.Settled {
		billed = j.Billed
	}
	closed := r.preview(billed)
	closed.JobID = ""
	if err := save(closed); err != nil {
		return fmt.Errorf("bigquery: save job: %w", err)
	}
	// On a settled reservation this is a no-op. Settling at the reservation
	// moves meta by zero.
	if err := r.Settle(billed); err != nil {
		return err
	}
	r.mu.Lock()
	r.job.JobID = ""
	r.mu.Unlock()
	return nil
}

// jobGone reports a 404 for the job itself. A missing project is a setup
// problem (ErrBilling) and is left to fail.
func jobGone(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.Status == http.StatusNotFound &&
		api.Reason == "notFound" && !errors.Is(err, ErrBilling)
}

// failed decides what happens to the reservation of a query that went wrong.
//
//   - BigQuery said the query did not run or failed unbilled: the bytes go back
//     and the job is saved without its jobId. A failed job has no results, and
//     keeping the id would make every later call poll the same dead job
//     (BigQuery asks for a new job, with a new requestId, after jobBackendError).
//   - The job ended without results in a way that may bill (cancelled, or the
//     6-hour job limit): it is closed at its full reservation, also without its
//     jobId, so the next call starts over within the budget.
//   - Anything else (a timeout, a transport error, a 5xx, an answer that could
//     not be decoded) keeps the reservation, because the job may have run. A
//     known jobId is saved, so the next call polls that job instead of
//     reserving the bytes a second time.
func (c *Client) failed(r *Reservation, save func(Job) error, err error, atStart bool) error {
	if !r.live() {
		return err
	}
	switch {
	case unbilled(err, atStart):
		return errors.Join(err, closeJob(r, save, 0))
	case jobEnded(err):
		return errors.Join(err, closeJob(r, save, r.Job().Reserved))
	}
	if j := r.Job(); j.JobID != "" {
		if serr := save(j); serr != nil {
			return errors.Join(err, fmt.Errorf("bigquery: save job: %w", serr))
		}
	}
	return err
}

// jobEnded reports a job that finished without results and may have billed:
// polling it again cannot help. A job failure inside a 200 answer counts too,
// unless unbilled already took it.
func jobEnded(err error) bool {
	var api *APIError
	if !errors.As(err, &api) {
		return false
	}
	return api.Status == http.StatusOK || api.Reason == "stopped" || api.Reason == "timeout"
}

// unbilledReasons are job failures BigQuery does not charge for.
var unbilledReasons = map[string]bool{
	"invalidQuery": true, "invalid": true, "bytesBilledLimitExceeded": true,
	"billingTierLimitExceeded": true, "resourcesExceeded": true,
	"jobBackendError": true, "jobInternalError": true, "billingNotEnabled": true,
	"accessDenied": true, "quotaExceeded": true,
}

// unbilled decides whether a failure may return its reservation. A 4xx answer
// to jobs.query (other than 409) means the request was refused or the job
// failed, neither of which is billed. While polling, only a reason that names a failed job
// counts: a 404 there can mean the results expired after a billed run.
func unbilled(err error, atStart bool) bool {
	var api *APIError
	if !errors.As(err, &api) {
		return false
	}
	// 409 is excluded: a conflict can mean the job already exists and ran.
	if atStart && api.Status >= 400 && api.Status < 500 && api.Status != http.StatusConflict {
		return true
	}
	return api.Status < http.StatusInternalServerError && unbilledReasons[api.Reason]
}

func jobOf(r *Reservation, prev *Job) Job {
	if r != nil {
		return r.Job()
	}
	if prev != nil {
		return *prev
	}
	return Job{}
}
