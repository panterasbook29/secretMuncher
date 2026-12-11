package store

import (
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "run.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// Sixteen goroutines adding to one counter lose no increment.
func TestAddMetaIntConcurrent(t *testing.T) {
	s := openTemp(t)
	const workers, adds = 16, 50
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < adds; i++ {
				if _, err := s.AddMetaInt("gitlab_requests", int64(w+1)); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	want := int64(adds * workers * (workers + 1) / 2)
	got, err := s.MetaInt("gitlab_requests")
	if err != nil || got != want {
		t.Fatalf("total %d (err %v), want %d", got, err, want)
	}
	// The returned value is the new total.
	if n, err := s.AddMetaInt("gitlab_requests", -want); err != nil || n != 0 {
		t.Fatalf("after subtracting: %d %v", n, err)
	}
}

// A counter survives closing and reopening, so a rerun continues the budget.
func TestAddMetaIntPersistsAndRefusesText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.AddMetaInt("bq_bytes_billed", 1<<40); err != nil || n != 1<<40 {
		t.Fatalf("first add: %d %v", n, err)
	}
	if err := s.SetMeta("label", "not a number"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n, err := s.AddMetaInt("bq_bytes_billed", 5); err != nil || n != 1<<40+5 {
		t.Fatalf("after reopen: %d %v", n, err)
	}
	if _, err := s.AddMetaInt("label", 1); err == nil {
		t.Fatal("a text value was treated as a counter")
	}
	if v, _ := s.Meta("label"); v != "not a number" {
		t.Fatalf("text value changed to %q", v)
	}
	if _, err := s.MetaInt("label"); err == nil {
		t.Fatal("MetaInt read a text value")
	}
	if n, err := s.MetaInt("absent"); err != nil || n != 0 {
		t.Fatalf("absent counter: %d %v", n, err)
	}
}

// LowerDepth only ever moves an entity toward the seeds.
func TestLowerDepth(t *testing.T) {
	s := openTemp(t)
	id, _, err := s.UpsertEntity("email", "", "a@example.com", "", nil, 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		depth   int
		changed bool
		want    int
	}{{9, false, 7}, {7, false, 7}, {2, true, 2}, {3, false, 2}} {
		changed, err := s.LowerDepth(id, c.depth)
		if err != nil {
			t.Fatal(err)
		}
		e, err := s.Entity(id)
		if err != nil {
			t.Fatal(err)
		}
		if changed != c.changed || e.Depth != c.want {
			t.Fatalf("LowerDepth(%d): changed %v depth %d, want %v %d", c.depth, changed, e.Depth, c.changed, c.want)
		}
	}
}

// An overflowing add is refused and leaves the counter as it was, instead of
// SQLite storing the sum as a float that no later add accepts.
func TestAddMetaIntOverflow(t *testing.T) {
	s := openTemp(t)
	for _, c := range []struct {
		key          string
		start, delta int64
	}{{"up", math.MaxInt64 - 1, 2}, {"down", math.MinInt64 + 1, -2}} {
		if _, err := s.AddMetaInt(c.key, c.start); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddMetaInt(c.key, c.delta); err == nil || !strings.Contains(err.Error(), "overflows") {
			t.Fatalf("%s: overflow not refused: %v", c.key, err)
		}
		if n, err := s.MetaInt(c.key); err != nil || n != c.start {
			t.Fatalf("%s: counter changed to %d (%v), want %d", c.key, n, err, c.start)
		}
		if n, err := s.AddMetaInt(c.key, -c.delta); err != nil || n != c.start-c.delta {
			t.Fatalf("%s: counter unusable after a refused add: %d %v", c.key, n, err)
		}
	}
}

// Two handles on one database, like two muncher processes, lose no increment.
func TestAddMetaIntTwoHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.db")
	var stores []*Store
	for i := 0; i < 2; i++ {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		stores = append(stores, s)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(s *Store) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if _, err := s.AddMetaInt("requests", 1); err != nil {
					errs <- err
					return
				}
			}
		}(stores[w%2])
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n, err := stores[0].MetaInt("requests"); err != nil || n != 400 {
		t.Fatalf("total %d (%v), want 400", n, err)
	}
}
