package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

func testClient(t *testing.T, h http.HandlerFunc, tokens ...string) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	f := fetch.New("")
	f.MinInterval = 0
	f.MaxRetries = 0
	c := New(f, tokens)
	c.BaseURL = srv.URL
	for k := range c.Spacing {
		c.Spacing[k] = 0
	}
	return c, srv
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPaginateKey(t *testing.T) {
	runs := sample(t, "actions_runs_list.json")
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", `<`+"http://"+r.Host+`/repositories/1/actions/runs?per_page=2&page=2>; rel="next", <http://x/last>; rel="last"`)
		}
		w.Write(runs)
	})
	var ids []int64
	var totals []int
	truncated, err := c.PaginateKey(context.Background(), "/repos/actions/checkout/actions/runs?per_page=2", "workflow_runs", 0, func(p Page) error {
		totals = append(totals, p.Total)
		for _, it := range p.Items {
			var run struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(it, &run); err != nil {
				return err
			}
			ids = append(ids, run.ID)
		}
		return nil
	})
	if err != nil || truncated {
		t.Fatalf("err %v truncated %v", err, truncated)
	}
	if len(ids) != 4 || ids[0] != 47815618872 {
		t.Errorf("ids = %v", ids)
	}
	if len(totals) != 2 || totals[0] != 821 {
		t.Errorf("totals = %v", totals)
	}
	truncated, err = c.PaginateKey(context.Background(), "/x", "workflow_runs", 1, func(Page) error { return nil })
	if err != nil || !truncated {
		t.Errorf("maxPages=1: err %v truncated %v", err, truncated)
	}

	// The gotcha PaginateKey exists for: Paginate reads the wrapper as zero items.
	n := 0
	if _, err := c.Paginate(context.Background(), "/x", 1, func(p Page) error { n += len(p.Items); return nil }); err != nil || n != 0 {
		t.Errorf("Paginate on a keyed list: %d items, %v", n, err)
	}
}

func TestPaginateKeySamples(t *testing.T) {
	for file, key := range map[string]string{
		"actions_jobs_list.json":      "jobs",
		"actions_artifacts_list.json": "artifacts",
	} {
		body := sample(t, file)
		c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
		got := 0
		if _, err := c.PaginateKey(context.Background(), "/x", key, 0, func(p Page) error { got += len(p.Items); return nil }); err != nil || got == 0 {
			t.Errorf("%s: %d items, %v", file, got, err)
		}
	}
}

func TestPaginateKeyBadShape(t *testing.T) {
	for name, body := range map[string]string{
		"missing key": `{"total_count":3,"jobs":[]}`,
		"not array":   `{"total_count":3,"workflow_runs":{"id":1}}`,
		"null":        `{"workflow_runs":null}`,
		"string":      `{"workflow_runs":"[]"}`,
		"top array":   `[{"id":1}]`,
		"empty body":  ``,
		"bad json":    `{"workflow_runs":[`,
	} {
		c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) })
		called := false
		_, err := c.PaginateKey(context.Background(), "/x", "workflow_runs", 0, func(Page) error { called = true; return nil })
		if !errors.Is(err, ErrPageShape) {
			t.Errorf("%s: err = %v, want ErrPageShape", name, err)
		}
		if called {
			t.Errorf("%s: fn called on a bad page", name)
		}
	}
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"workflow_runs":[]}`)) })
	if _, err := c.PaginateKey(context.Background(), "/x", "workflow_runs", 0, func(p Page) error {
		if p.Total != -1 {
			t.Errorf("Total without total_count = %d", p.Total)
		}
		return nil
	}); err != nil {
		t.Errorf("empty array: %v", err)
	}
}

func TestRedirect(t *testing.T) {
	var target atomic.Int64
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { target.Add(1) }))
	defer blob.Close()
	gone, forbidden := sample(t, "actions_logs_410.json"), sample(t, "actions_logs_403_unauth.json")
	var auth atomic.Value
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("X-Ratelimit-Resource", "core")
		w.Header().Set("X-Ratelimit-Remaining", "4999")
		switch r.URL.Path {
		case "/logs":
			w.Header().Set("Location", blob.URL+"/blob?sig=SECRETSIG&se=2030")
			w.WriteHeader(http.StatusFound)
		case "/relative":
			http.Redirect(w, r, "/elsewhere?signature=SECRET", http.StatusFound)
		case "/gone":
			w.WriteHeader(http.StatusGone)
			w.Write(gone)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
			w.Write(forbidden)
		case "/unauth":
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"message":"Requires authentication"}`))
		case "/nolocation":
			w.WriteHeader(http.StatusFound)
		case "/creds":
			w.Header().Set("Location", "https://u:SECRETPW@blob.test/x")
			w.WriteHeader(http.StatusFound)
		case "/ok":
			w.Write([]byte("{}"))
		default:
			http.NotFound(w, r)
		}
	}, "tok-synthetic")

	ctx := context.Background()
	loc, r, err := c.Redirect(ctx, "/logs")
	if err != nil || loc != blob.URL+"/blob?sig=SECRETSIG&se=2030" || r.Status != http.StatusFound {
		t.Fatalf("302: %q %v", loc, err)
	}
	if target.Load() != 0 {
		t.Errorf("Redirect followed the signed link")
	}
	if auth.Load() != "Bearer tok-synthetic" {
		t.Errorf("API call not authenticated")
	}
	if loc, _, err := c.Redirect(ctx, "/relative"); err != nil || !strings.HasSuffix(loc, "/elsewhere?signature=SECRET") || !strings.HasPrefix(loc, "http://127.0.0.1") {
		t.Errorf("relative Location: %q %v", loc, err)
	}

	for path, want := range map[string]error{
		"/gone":      ErrGone,
		"/forbidden": ErrForbidden,
		"/unauth":    ErrForbidden,
		"/missing":   ErrNotFound,
	} {
		start := time.Now()
		loc, _, err := c.Redirect(ctx, path)
		if !errors.Is(err, want) || loc != "" {
			t.Errorf("%s: %q %v, want %v", path, loc, err, want)
		}
		if time.Since(start) > time.Second {
			t.Errorf("%s was retried", path)
		}
	}
	for _, path := range []string{"/nolocation", "/creds", "/ok"} {
		loc, _, err := c.Redirect(ctx, path)
		if err == nil || loc != "" {
			t.Errorf("%s: %q %v", path, loc, err)
			continue
		}
		if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: error holds the location: %v", path, err)
		}
	}
}

// An authenticated GitHub request never follows a redirect to another host,
// so the token cannot reach it, and the refusal is not retried.
func TestGetRefusesCrossHostRedirect(t *testing.T) {
	var other atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other.Add(1) }))
	defer elsewhere.Close()
	// 127.0.0.1 and localhost are different hosts to the redirect rule.
	dest := strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1)
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest+"/x?sig=SECRET", http.StatusFound)
	}, "tok-synthetic")
	start := time.Now()
	_, err := c.Get(context.Background(), "/repos/a/b/tarball")
	if !errors.Is(err, fetch.ErrRedirectRefused) {
		t.Fatalf("err = %v", err)
	}
	if other.Load() != 0 {
		t.Errorf("second host was contacted")
	}
	if time.Since(start) > time.Second {
		t.Errorf("refusal was retried (%s)", time.Since(start))
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error holds the query: %v", err)
	}
}
