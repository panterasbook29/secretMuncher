package fetch

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// ErrBudgetExhausted is returned by Budget.Take once the run's request budget
// is spent. Collectors map it to engine.ErrOverBudget with a gap that names
// the variable.
var ErrBudgetExhausted = errors.New("request budget exhausted")

// MetaCounter is the slice of the store a Budget needs: an atomic counter
// that survives the process, so a rerun continues the count.
type MetaCounter interface {
	AddMetaInt(key string, delta int64) (int64, error)
}

// Budget is a per-run request counter. It is safe for concurrent use and
// never lets more than Max takes succeed, counted across every Budget that
// shares the same store and key.
type Budget struct {
	store  MetaCounter
	key    string
	max    int64
	envVar string

	// take serializes Take. Without it a large refused take that has not yet
	// rolled back makes a concurrent small take see a full counter, and that
	// take would then mark the budget spent for good.
	take sync.Mutex
	mu   sync.Mutex // guards mem when store is nil
	mem  int64
	done atomic.Bool
}

// NewBudget returns a budget of max requests counted under the meta key.
// envVar names the variable that sets max, for the error text. A nil store
// counts in memory, for tests and one-off clients. max <= 0 allows nothing.
func NewBudget(store MetaCounter, key string, max int64, envVar string) *Budget {
	return &Budget{store: store, key: key, max: max, envVar: envVar}
}

// Take reserves n requests. It fails with ErrBudgetExhausted when that would
// pass the cap, and then leaves the counter as it was.
func (b *Budget) Take(n int64) error {
	if n <= 0 {
		return nil
	}
	if n > b.max {
		// It can never fit, and adding it could overflow the in-memory count.
		return b.exhausted()
	}
	b.take.Lock()
	defer b.take.Unlock()
	if b.done.Load() {
		return b.exhausted()
	}
	total, err := b.add(n)
	if err != nil {
		return fmt.Errorf("budget %s: %w", b.key, err)
	}
	if total <= b.max {
		return nil
	}
	// Roll back so the stored count is requests made, not requests refused.
	// A success is decided by the total right after its own increment, so a
	// rollback racing with another Budget on the same key can never let the
	// sum of successes pass max.
	if _, err := b.add(-n); err != nil {
		return fmt.Errorf("budget %s: roll back: %w", b.key, err)
	}
	if total-n >= b.max {
		b.done.Store(true)
	}
	return b.exhausted()
}

// Used returns the requests counted so far, this run and earlier ones.
func (b *Budget) Used() (int64, error) {
	return b.add(0)
}

// Max returns the cap.
func (b *Budget) Max() int64 { return b.max }

func (b *Budget) add(delta int64) (int64, error) {
	if b.store != nil {
		return b.store.AddMetaInt(b.key, delta)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mem += delta
	return b.mem, nil
}

func (b *Budget) exhausted() error {
	return fmt.Errorf("%w: %s=%d reached (raise it to continue)", ErrBudgetExhausted, b.envVar, b.max)
}
