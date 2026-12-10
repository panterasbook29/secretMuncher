package collectors

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/github"
)

func TestDateSlice(t *testing.T) {
	lo := daysUntil(time.Date(2019, 3, 1, 12, 0, 0, 0, time.UTC))
	if got := dateSlice(lo, lo+30); got != " author-date:2019-03-01..2019-03-31" {
		t.Fatalf("dateSlice = %q", got)
	}
	if got := dateSlice(0, 30); got != " author-date:*..1970-01-31" {
		t.Fatalf("first slice is not open below: %q", got)
	}
}

// 2600 commits, one a day from 2015-01-01: the search must slice by date to
// read past GitHub's 1000-result cap.
func TestCommitSearchSlices(t *testing.T) {
	const n = 2600
	start := time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)
	reDate := regexp.MustCompile(`author-date:(\*|\d{4}-\d{2}-\d{2})\.\.(\d{4}-\d{2}-\d{2})`)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		lo, hi := time.Time{}, time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)
		if m := reDate.FindStringSubmatch(q); m != nil {
			if m[1] != "*" {
				lo, _ = time.Parse("2006-01-02", m[1])
			}
			hi, _ = time.Parse("2006-01-02", m[2])
		}
		var match []int
		for i := 0; i < n; i++ {
			if d := start.AddDate(0, 0, i); !d.Before(lo) && !d.After(hi) {
				match = append(match, i)
			}
		}
		if page > 10 {
			w.WriteHeader(422)
			return
		}
		var items []string
		for _, i := range match[min((page-1)*100, len(match)):min(page*100, len(match), 1000)] {
			items = append(items, fmt.Sprintf(`{"sha":"%040d","repository":{"full_name":"o/r%d"}}`, i, i%7))
		}
		if page*100 < min(len(match), 1000) {
			v := r.URL.Query()
			v.Set("page", strconv.Itoa(page+1))
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?%s>; rel="next"`, srv.URL, r.URL.Path, v.Encode()))
		}
		fmt.Fprintf(w, `{"total_count":%d,"incomplete_results":false,"items":[%s]}`, len(match), strings.Join(items, ","))
	}))
	defer srv.Close()

	env := testEnv(t)
	gh := github.New(env.HTTP, []string{"test-token"})
	gh.BaseURL, gh.Spacing = srv.URL, map[string]time.Duration{}
	var seen map[string]bool
	run := func(budget int) sliceResult {
		seen = map[string]bool{}
		res, err := slicedSearch{
			Path: "/search/commits", Query: "author-email:jdoe@acme.com", Slice: dateSlice,
			Lo: 0, Hi: daysUntil(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)), Budget: budget,
			Page: func(p github.Page) error {
				for _, raw := range p.Items {
					seen[string(raw)] = true
				}
				return nil
			},
		}.Run(context.Background(), gh)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := run(100); len(seen) != n || res.OutOfFunds || res.Truncated || res.Total != n {
		t.Fatalf("read %d of %d commits (total %d, out of funds %v, truncated %v, %d requests)", len(seen), n, res.Total, res.OutOfFunds, res.Truncated, res.Requests)
	}
	// A budget too small to read everything marks the result truncated, so
	// the commit lists built from it are never taken as complete.
	for _, b := range []int{3, 6} {
		if res := run(b); len(seen) == n || !res.Truncated {
			t.Errorf("budget %d: read %d of %d, truncated %v", b, len(seen), n, res.Truncated)
		}
	}
}
