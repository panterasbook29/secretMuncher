package fetch

import (
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memMeta stands in for store.AddMetaInt: one mutex, so each call is atomic.
type memMeta struct {
	mu sync.Mutex
	m  map[string]int64
}

func (s *memMeta) AddMetaInt(key string, delta int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]int64{}
	}
	s.m[key] += delta
	return s.m[key], nil
}

func TestBudgetConcurrentNeverOverCap(t *testing.T) {
	for _, store := range []MetaCounter{&memMeta{}, nil} {
		b := NewBudget(store, "requests:gitlab", 100, "MUNCHER_GITLAB_REQUESTS")
		var ok atomic.Int64
		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for b.Take(1) == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 100 {
			t.Errorf("store %T: %d takes succeeded, want 100", store, ok.Load())
		}
		if used, _ := b.Used(); used != 100 {
			t.Errorf("store %T: counter = %d, want 100", store, used)
		}
	}
}

func TestBudgetRerunContinues(t *testing.T) {
	s := &memMeta{}
	first := NewBudget(s, "requests:bitbucket", 50, "MUNCHER_BITBUCKET_REQUESTS")
	for range 45 {
		if err := first.Take(1); err != nil {
			t.Fatal(err)
		}
	}
	// A new process builds a new Budget over the same meta key.
	again := NewBudget(s, "requests:bitbucket", 50, "MUNCHER_BITBUCKET_REQUESTS")
	if err := again.Take(10); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("take 10 of 5 left: %v", err)
	}
	for range 5 {
		if err := again.Take(1); err != nil {
			t.Fatalf("take within the remaining 5: %v", err)
		}
	}
	err := again.Take(1)
	if !errors.Is(err, ErrBudgetExhausted) || !strings.Contains(err.Error(), "MUNCHER_BITBUCKET_REQUESTS=50") {
		t.Fatalf("exhausted: %v", err)
	}
	if used, _ := again.Used(); used != 50 {
		t.Errorf("counter = %d, want 50 (refused takes rolled back)", used)
	}
	if NewBudget(s, "requests:other", 0, "X").Take(1) == nil {
		t.Error("zero budget allowed a request")
	}
}

type failMeta struct{}

func (failMeta) AddMetaInt(string, int64) (int64, error) { return 0, errors.New("db closed") }

func TestBudgetStoreError(t *testing.T) {
	err := NewBudget(failMeta{}, "k", 10, "X").Take(1)
	if err == nil || errors.Is(err, ErrBudgetExhausted) {
		t.Errorf("store error: %v", err)
	}
}

// slowMeta widens the window between a take's increment and its rollback.
type slowMeta struct{ memMeta }

func (s *slowMeta) AddMetaInt(k string, d int64) (int64, error) {
	v, err := s.memMeta.AddMetaInt(k, d)
	time.Sleep(time.Millisecond)
	return v, err
}

// A large refused take must not make a concurrent small take mark the budget
// spent while most of it is unused.
func TestBudgetRefusedTakeNotSticky(t *testing.T) {
	for range 30 {
		b := NewBudget(&slowMeta{}, "k", 10, "X")
		if err := b.Take(5); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		// 6 fits under the cap on its own but not on top of the 5 taken.
		go func() { defer wg.Done(); _ = b.Take(6) }()
		go func() { defer wg.Done(); time.Sleep(500 * time.Microsecond); _ = b.Take(1) }()
		wg.Wait()
		if err := b.Take(1); err != nil {
			used, _ := b.Used()
			t.Fatalf("take refused with %d of 10 used: %v", used, err)
		}
	}
}

// A take larger than the whole budget is refused without touching the count,
// so a huge n cannot wrap the in-memory counter into an allowed range.
func TestBudgetHugeTake(t *testing.T) {
	for _, store := range []MetaCounter{&memMeta{}, nil} {
		b := NewBudget(store, "k", 10, "X")
		if err := b.Take(5); err != nil {
			t.Fatal(err)
		}
		if err := b.Take(math.MaxInt64 - 2); !errors.Is(err, ErrBudgetExhausted) {
			t.Errorf("store %T: huge take: %v", store, err)
		}
		if used, _ := b.Used(); used != 5 {
			t.Errorf("store %T: counter = %d, want 5", store, used)
		}
		if err := b.Take(5); err != nil {
			t.Errorf("store %T: take within the cap after a huge one: %v", store, err)
		}
	}
}
