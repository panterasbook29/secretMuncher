package bigquery

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// Counter is the run directory's meta counter (store.AddMetaInt). It returns
// the new total, so a delta of 0 reads the current value.
type Counter interface {
	AddMetaInt(key string, delta int64) (int64, error)
}

// MetaKey holds the bytes billed (or still reserved) for the run directory.
const MetaKey = "bq_bytes_billed"

// GiB is the unit of MUNCHER_BQ_MAX_GB and MUNCHER_BQ_MAX_GB_QUERY.
const GiB = int64(1) << 30

// minBilled is BigQuery's minimum charge per query (10 MB).
const minBilled = 10 << 20

// Budget caps billed bytes per run directory (Total, cumulative across runs)
// and per query (PerQuery). Reservations are taken under one mutex, so
// parallel slices cannot all pass the same check.
type Budget struct {
	mu       sync.Mutex
	meta     Counter
	Total    int64
	PerQuery int64
}

// NewBudget returns a budget backed by meta.
func NewBudget(meta Counter, total, perQuery int64) *Budget {
	return &Budget{meta: meta, Total: total, PerQuery: perQuery}
}

// BudgetFromEnv reads MUNCHER_BQ_MAX_GB (default 900) and
// MUNCHER_BQ_MAX_GB_QUERY (default 650), both in GiB.
func BudgetFromEnv(meta Counter, getenv func(string) string) (*Budget, error) {
	total, err := gbVar(getenv, "MUNCHER_BQ_MAX_GB", 900)
	if err != nil {
		return nil, err
	}
	per, err := gbVar(getenv, "MUNCHER_BQ_MAX_GB_QUERY", 650)
	if err != nil {
		return nil, err
	}
	return NewBudget(meta, total, per), nil
}

func gbVar(getenv func(string) string, name string, def int64) (int64, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def * GiB, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > 1<<30 {
		return 0, fmt.Errorf("%w: %s=%q is not a whole number of GiB", ErrNotConfigured, name, truncate(v, 20))
	}
	return n * GiB, nil
}

// Estimate is a dry run's price. Only DryRun makes a valid one, and it is
// bound to the query it priced, so a cheap query cannot vouch for another.
type Estimate struct {
	Bytes int64
	hash  string
}

// Reservation is bytes held in the budget for one job. It also carries the
// job's persisted state.
type Reservation struct {
	b       *Budget
	mu      sync.Mutex
	job     Job
	done    bool
	started bool // Query was called once: a second call could start a second job
}

// Job is what a caller persists for one query so a later run can resume it.
// Save it after Reserve (it then holds the requestId) and again after the
// job starts (it then holds the jobId).
type Job struct {
	RequestID string `json:"request_id"`
	JobID     string `json:"job_id,omitempty"`
	Location  string `json:"location,omitempty"`
	QueryHash string `json:"query_hash"`
	Estimate  int64  `json:"estimate"`
	Reserved  int64  `json:"reserved"` // held in the budget and sent as maximumBytesBilled
	Billed    int64  `json:"billed,omitempty"`
	Settled   bool   `json:"settled,omitempty"`
}

// limitFor is the maximumBytesBilled of a query: the estimate plus 10%,
// rounded up to whole MiB, at least BigQuery's 10 MB minimum, and never above
// the per-query cap.
func limitFor(est, perQuery int64) int64 {
	l := est + (est+9)/10
	if l < minBilled {
		l = minBilled
	}
	const mib = 1 << 20
	l = (l + mib - 1) / mib * mib
	if perQuery > 0 && l > perQuery {
		l = perQuery
	}
	return l
}

// BudgetError is a refusal by the budget. It carries the dry-run estimate so
// the caller's gap can state what the refused query would have cost.
type BudgetError struct {
	Var      string // the variable that would have to be raised
	Estimate int64  // bytes the dry run reported
	Limit    int64  // bytes the query would have reserved
	Spent    int64  // bytes already billed or reserved in the run directory
	Cap      int64  // value of Var in bytes
}

func (e *BudgetError) Error() string {
	if e.Var == "MUNCHER_BQ_MAX_GB_QUERY" {
		return fmt.Sprintf("bigquery byte budget: query would process %s, over %s (%s)", gib(e.Estimate), e.Var, gib(e.Cap))
	}
	return fmt.Sprintf("bigquery byte budget: query would process %s (reserving %s), %s of %s (%s) already billed or reserved", gib(e.Estimate), gib(e.Limit), gib(e.Spent), e.Var, gib(e.Cap))
}

// Unwrap makes errors.Is match ErrOverBudget and engine.ErrOverBudget.
func (e *BudgetError) Unwrap() error { return ErrOverBudget }

// Reserve holds the price of a dry-run estimate. It refuses (a *BudgetError,
// which is ErrOverBudget) an estimate over the per-query cap, or one that
// would take the run past its total. The reservation counts in meta at once,
// so a crash before Settle overcounts rather than undercounts.
func (b *Budget) Reserve(est Estimate) (*Reservation, error) {
	if est.hash == "" {
		return nil, errors.New("bigquery: reservation needs an estimate from DryRun")
	}
	if est.Bytes < 0 {
		return nil, errors.New("bigquery: negative estimate")
	}
	limit := limitFor(est.Bytes, b.PerQuery)
	// A cap under BigQuery's 10 MB minimum charge (MUNCHER_BQ_MAX_GB_QUERY=0)
	// admits no query at all.
	if est.Bytes > b.PerQuery || b.PerQuery < minBilled {
		return nil, &BudgetError{Var: "MUNCHER_BQ_MAX_GB_QUERY", Estimate: est.Bytes, Limit: limit, Cap: b.PerQuery}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	spent, err := b.meta.AddMetaInt(MetaKey, 0)
	if err != nil {
		return nil, fmt.Errorf("bigquery: read byte budget: %w", err)
	}
	over := &BudgetError{Var: "MUNCHER_BQ_MAX_GB", Estimate: est.Bytes, Limit: limit, Spent: spent, Cap: b.Total}
	if spent+limit > b.Total {
		return nil, over
	}
	total, err := b.meta.AddMetaInt(MetaKey, limit)
	if err != nil {
		return nil, fmt.Errorf("bigquery: reserve bytes: %w", err)
	}
	if total > b.Total {
		// Another process sharing the run directory got there first.
		if _, err := b.meta.AddMetaInt(MetaKey, -limit); err != nil {
			return nil, fmt.Errorf("bigquery: undo reservation: %w", err)
		}
		over.Spent = total - limit
		return nil, over
	}
	return &Reservation{b: b, job: Job{
		RequestID: newRequestID(),
		QueryHash: est.hash,
		Estimate:  est.Bytes,
		Reserved:  limit,
	}}, nil
}

// Resume adopts a stored, started job whose bytes are already counted in
// meta. A job without a jobId cannot be resumed: it may never have run, and
// Query refuses a resumed reservation, so it needs a fresh Reserve.
func (b *Budget) Resume(j Job) (*Reservation, error) {
	if !jobIDRe.MatchString(j.JobID) {
		return nil, errors.New("bigquery: stored job has no jobId to resume")
	}
	if j.Location != "" && !locationRe.MatchString(j.Location) {
		return nil, errors.New("bigquery: stored job has a bad location")
	}
	return &Reservation{b: b, job: j, done: j.Settled, started: true}, nil
}

// Job returns the state to persist.
func (r *Reservation) Job() Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.job
}

func (r *Reservation) setJobID(id, location string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.job.JobID, r.job.Location = id, location
}

func (r *Reservation) live() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.done
}

// Settle replaces the reservation by the bytes actually billed. It runs at
// most once.
func (r *Reservation) Settle(billed int64) error {
	return r.finish(billed)
}

// Release returns the whole reservation, for a query BigQuery did not run or
// did not charge (a failed query is not billed).
func (r *Reservation) Release() error {
	return r.finish(0)
}

func (r *Reservation) finish(billed int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return nil
	}
	r.b.mu.Lock()
	defer r.b.mu.Unlock()
	if _, err := r.b.meta.AddMetaInt(MetaKey, billed-r.job.Reserved); err != nil {
		return fmt.Errorf("bigquery: settle byte budget: %w", err)
	}
	r.done = true
	r.job.Billed, r.job.Settled = billed, true
	return nil
}

// preview is the job as it will look once settled. Run saves it before meta
// is adjusted, so a crash in between leaves an overcount, never an undercount.
func (r *Reservation) preview(billed int64) Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.job
	j.Billed, j.Settled = billed, true
	return j
}

func gib(n int64) string {
	return fmt.Sprintf("%.1f GiB", float64(n)/float64(GiB))
}
