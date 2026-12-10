package collectors

import (
	"context"
	"fmt"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/github"
)

// GitHub returns at most 1000 results (10 pages of 100) for one search query.
const (
	searchPages = 10
	searchCap   = searchPages * 100
)

// slicedSearch reads every result of a GitHub search whose total may pass the
// 1000-result cap, by adding a range qualifier (file size, commit date) and
// halving the range until every slice fits, within a request budget.
type slicedSearch struct {
	Path   string                  // "/search/code" or "/search/commits"
	Query  string                  // the query without the range qualifier
	Slice  func(lo, hi int) string // the range qualifier, e.g. " size:lo..hi"
	Lo, Hi int                     // the whole range, inclusive
	Budget int                     // most requests to spend
	Page   func(github.Page) error // called for every page read
}

// sliceResult describes how much of a sliced search was read.
type sliceResult struct {
	Total      int  // total_count of the unsliced query (an estimate on GitHub)
	Requests   int  // requests spent
	OutOfFunds bool // stopped by the budget with slices left to read
	Incomplete bool // GitHub timed out on part of the index for some page
	// Truncated: some results were not read (budget, or a slice that cannot
	// be split further holds more than 1000). Implied by OutOfFunds.
	Truncated bool
}

func (s slicedSearch) Run(ctx context.Context, gh *github.Client) (sliceResult, error) {
	var res sliceResult
	// read reads up to pages pages of q from page start and returns its total.
	read := func(q string, start, pages int) (int, error) {
		total := 0
		path := fmt.Sprintf("%s?per_page=100&page=%d&q=%s", s.Path, start, github.Q(q))
		_, err := gh.Paginate(ctx, path, pages, func(p github.Page) error {
			res.Requests++
			total = p.Total
			res.Incomplete = res.Incomplete || p.Incomplete
			return s.Page(p)
		})
		return total, err
	}
	// rest reads the remaining pages of a query whose first page was read.
	rest := func(q string, total int) error {
		want := (min(total, searchCap)+99)/100 - 1
		pages := min(want, s.Budget-res.Requests)
		if total > searchCap || pages < want {
			res.Truncated = true
		}
		if pages <= 0 {
			return nil
		}
		_, err := read(q, 2, pages)
		return err
	}

	total, err := read(s.Query, 1, 1)
	if err != nil {
		return res, err
	}
	res.Total = total
	if total <= searchCap {
		return res, rest(s.Query, total)
	}
	type span struct{ lo, hi int }
	mid := s.Lo + (s.Hi-s.Lo)/2
	stack := []span{{mid + 1, s.Hi}, {s.Lo, mid}} // low end first
	for len(stack) > 0 && res.Requests < s.Budget {
		r := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		q := s.Query + s.Slice(r.lo, r.hi)
		n, err := read(q, 1, 1)
		if err != nil {
			return res, err
		}
		if n > searchCap && r.hi > r.lo {
			m := r.lo + (r.hi-r.lo)/2
			stack = append(stack, span{m + 1, r.hi}, span{r.lo, m})
			continue
		}
		if err := rest(q, n); err != nil {
			return res, err
		}
	}
	res.OutOfFunds = len(stack) > 0
	res.Truncated = res.Truncated || res.OutOfFunds
	return res, nil
}

// sizeSlice slices code search by file size in bytes.
func sizeSlice(lo, hi int) string { return fmt.Sprintf(" size:%d..%d", lo, hi) }

// epoch is day 0 for date slices.
var epoch = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)

// dateSlice slices commit search by author date, lo and hi in days since 1970.
// The first slice is open below ("*"), so commits dated before 1970 (epoch 0
// in a negative timezone) are covered.
func dateSlice(lo, hi int) string {
	from := "*"
	if lo > 0 {
		from = epoch.AddDate(0, 0, lo).Format("2006-01-02")
	}
	return " author-date:" + from + ".." + epoch.AddDate(0, 0, hi).Format("2006-01-02")
}

// daysUntil is the day number of t for dateSlice.
func daysUntil(t time.Time) int { return int(t.Sub(epoch).Hours() / 24) }
