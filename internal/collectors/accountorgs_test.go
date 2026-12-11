package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// fakeGitHubRoutes serves fixed JSON bodies by path and 404 for the rest.
func fakeGitHubRoutes(t *testing.T, env *engine.Env, routes map[string]any) *atomic.Int64 {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Ratelimit-Resource", "core")
		w.Header().Set("X-Ratelimit-Remaining", "4999")
		v, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	h := fetch.New(env.Run.Raw())
	h.MinInterval = 0
	gh := github.New(h, []string{"test-token"})
	gh.BaseURL = srv.URL
	env.HTTP, env.GitHub = h, gh
	return &hits
}

// confirmedAccount makes a GitHub user account tied to a person by same_as.
func confirmedAccount(t *testing.T, s *store.Store, login string) store.Entity {
	t.Helper()
	pid, _, _ := s.UpsertEntity(KPerson, "", "p "+login, "P "+login, nil, 2)
	aid, _, _ := s.UpsertEntity(KAccount, "github", login, login, map[string]any{"exists": true, "gh_type": "User"}, 3)
	if err := s.AddEdge(pid, aid, "same_as"); err != nil {
		t.Fatal(err)
	}
	e, _ := s.Entity(aid)
	return e
}

func TestGHAccountOrgs(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	many := make([]any, accountOrgsPage)
	for i := range many {
		many[i] = map[string]any{"login": fmt.Sprintf("org%d", i)}
	}
	hits := fakeGitHubRoutes(t, env, map[string]any{
		"/users/jdoe/orgs": []any{map[string]any{"login": "Acme-SOC"}, map[string]any{"login": "bad login!"}},
		"/users/many/orgs": many,
	})
	jdoe := confirmedAccount(t, s, "jdoe")
	unconfirmed, _, _ := s.UpsertEntity(KAccount, "github", "maybe", "maybe", map[string]any{"exists": true, "gh_type": "User"}, 3)
	un, _ := s.Entity(unconfirmed)
	c := GHAccountOrgs{}
	if !c.Accepts(env, jdoe) || c.Accepts(env, un) {
		t.Fatal("Accepts: only confirmed employee accounts")
	}
	if err := c.Run(context.Background(), env, jdoe, engine.NewOut(env, c.Name(), jdoe)); err != nil {
		t.Fatal(err)
	}
	org, ok := entityOf(t, s, KOrg, "github", "acme-soc")
	if !ok || str(org.Data, "gh_type") != "Organization" || org.Points != 0 {
		t.Fatalf("org %+v", org)
	}
	if ev, ok := hasFeature(t, s, org.ID, featEmployeeMember); !ok || ev.Value != "jdoe" {
		t.Errorf("evidence %+v", ev)
	}
	if ids, _ := s.Neighbors(jdoe.ID, "member_of"); len(ids) != 1 || ids[0] != org.ID {
		t.Errorf("member_of %v", ids)
	}
	if orgs, _ := s.Entities(KOrg); len(orgs) != 1 {
		t.Errorf("a malformed login became an org: %d orgs", len(orgs))
	}

	// A full page says more may exist; a deleted account is a gap, not an error.
	manyE := confirmedAccount(t, s, "many")
	if err := c.Run(context.Background(), env, manyE, engine.NewOut(env, c.Name(), manyE)); err != nil {
		t.Fatal(err)
	}
	gone := confirmedAccount(t, s, "gone")
	if err := c.Run(context.Background(), env, gone, engine.NewOut(env, c.Name(), gone)); err != nil {
		t.Fatal(err)
	}
	if !hasGap(t, s, "read the first 100 public orgs only") || !hasGap(t, s, "no longer exists") {
		t.Error("gaps missing")
	}

	// The budget is shared across the run and refuses past its cap.
	t.Setenv(accountOrgsBudgetVar, "3")
	before := hits.Load()
	other := confirmedAccount(t, s, "other")
	err := c.Run(context.Background(), env, other, engine.NewOut(env, c.Name(), other))
	if !errors.Is(err, fetch.ErrBudgetExhausted) || !strings.Contains(err.Error(), accountOrgsBudgetVar) {
		t.Errorf("over budget: %v", err)
	}
	if hits.Load() != before {
		t.Error("a request was sent over budget")
	}
}

func TestOrgPromotionEmployeeMembers(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	org := func(login string, members []string, pts float64) int64 {
		id, _, _ := s.UpsertEntity(KOrg, "github", login, login, map[string]any{"gh_type": "Organization"}, 3)
		for _, m := range members {
			_ = s.AddEvidence(store.Evidence{EntityID: id, Collector: "gh_account_orgs", Feature: featEmployeeMember, Value: m})
		}
		if pts != 0 {
			_ = s.AddEvidence(store.Evidence{EntityID: id, Collector: "gh_owner_profile", Feature: "verified_other_domain", Value: "x", Points: pts})
		}
		return id
	}
	repo := func(key string) {
		id, _, _ := s.UpsertEntity(KRepo, "github", key, key, map[string]any{"fork": false}, 4)
		_ = s.AddEvidence(store.Evidence{EntityID: id, Collector: "git_identities", Feature: "employee_commit_with_company_email", Value: "jane@acme.com", Points: 2})
	}
	_, _, _ = s.UpsertEntity(KEmail, "", "jane@acme.com", "jane@acme.com", nil, 2)
	for _, l := range []string{"m1", "m2", "m3"} {
		confirmedAccount(t, s, l)
	}
	solo := org("acme-soc", []string{"m1"}, 0)              // one member: a lead, not company
	crew := org("acme-crew", []string{"m1", "m2", "m3"}, 0) // three confirmed members: probable
	oss := org("bigoss", []string{"m1", "m2", "m3"}, -3)    // verified for another domain: never
	repo("acme-soc/tool")
	repo("acme-crew/tool")
	repo("bigoss/project")
	if _, err := OrgPromotion(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int64]float64{solo: PtsOrgWorkCommitsMember, crew: PtsOrgWorkCommitsMember + PtsOrgEmployeeMembers, oss: -3 + PtsOrgEmployeeMembers} {
		if e, _ := s.Entity(id); e.Points != want {
			t.Errorf("%s: %v points, want %v", e.Key, e.Points, want)
		}
	}
	if e, _ := s.Entity(crew); e.Points < engine.Probable {
		t.Error("three confirmed members plus company commits should be probable")
	}
	if e, _ := s.Entity(solo); e.Points >= engine.Probable {
		t.Error("one member promoted an org")
	}
	if n, _ := OrgPromotion(context.Background(), env); n != 0 {
		t.Errorf("second pass changed %d", n)
	}
}

// Evidence from any collector with an author feature counts for shared-repo
// links, not only commit search.
func TestSharedRepoLinksAllCollectors(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	pid, _, _ := s.UpsertEntity(KPerson, "", "jane doe", "Jane Doe", nil, 1)
	eid, _, _ := s.UpsertEntity(KEmail, "", "jane@acme.com", "jane@acme.com", nil, 1)
	_ = s.AddEdge(pid, eid, "has_email")
	aid, _, _ := s.UpsertEntity(KAccount, "github", "jdoe-dev", "jdoe-dev", map[string]any{"exists": true, "gh_type": "User"}, 2)
	_ = s.AddMatch(store.Match{PersonID: pid, AccountID: aid, Collector: "test", Feature: "name_exact", Value: "Jane Doe", Points: MNameRare})
	rid, _, _ := s.UpsertEntity(KRepo, "github", "jdoe-dev/tool", "jdoe-dev/tool", map[string]any{"fork": false}, 2)
	_ = s.AddEvidence(store.Evidence{EntityID: rid, Collector: "git_identities", Feature: "employee_commit_with_company_email", Value: "Jane@acme.com", Points: 2})
	if _, err := SharedRepoLinks(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if got, fs := pairScore(t, s, pid, aid); got != MSharedRepos+MNameRare {
		t.Errorf("score %v %v", got, fs)
	}
}

// The fork compare keeps the fork's own commit SHAs.
func TestForkCompareAheadSHAs(t *testing.T) {
	env := testEnv(t)
	a, b := strings.Repeat("a", 40), strings.Repeat("B", 40)
	fakeGitHubRoutes(t, env, map[string]any{
		"/repos/jdoe/lib": map[string]any{"fork": true, "default_branch": "main", "size": 10,
			"parent": map[string]any{"full_name": "up/lib", "default_branch": "main"}},
		"/repos/up/lib/compare/main...jdoe:main": map[string]any{"ahead_by": 300,
			"commits": []any{map[string]any{"sha": a}, map[string]any{"sha": b}, map[string]any{"sha": "not-a-sha"}}},
	})
	e := store.Entity{Kind: KRepo, Platform: "github", Key: "jdoe/lib", Data: map[string]any{}}
	data := map[string]any{}
	stop, err := githubMeta(context.Background(), env, e, engine.NewOut(env, "code_mirror", e), data)
	if err != nil || stop {
		t.Fatalf("stop %v err %v", stop, err)
	}
	shas, _ := data["ahead_shas"].([]any)
	if data["ahead_by"] != 300 || len(shas) != 2 || shas[0] != a || shas[1] != strings.ToLower(b) {
		t.Errorf("ahead_by %v ahead_shas %v", data["ahead_by"], shas)
	}
}

// fakeAddrSearch stands in for commit search: each company address leads to
// fixed third-party repos whose mirrors are already on disk.
type fakeAddrSearch struct {
	repos map[string][]string
	paths map[string]string
}

func (fakeAddrSearch) Name() string { return "fake_commit_search" }

func (fakeAddrSearch) Accepts(env *engine.Env, e store.Entity) bool { return companyAddress(env, e) }

func (f fakeAddrSearch) Run(_ context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	for _, key := range f.repos[e.Key] {
		id, err := out.Entity(KRepo, "github", key, key, map[string]any{"scope": ScopeWorkEmail, "fork": false, "mirror": "full", "mirror_path": f.paths[key]})
		if err != nil {
			return err
		}
		if err := allowAuthor(env, out, id, e.Key, nil, "employee_commit_with_company_email"); err != nil {
			return err
		}
	}
	return nil
}

// countRuns counts the jobs a collector runs.
type countRuns struct {
	engine.Collector
	n *atomic.Int64
}

func (c countRuns) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	c.n.Add(1)
	return c.Collector.Run(ctx, env, e, out)
}

// roundLog counts the engine's "round" log lines.
type roundLog struct {
	mu sync.Mutex
	n  int
}

func (h *roundLog) Enabled(context.Context, slog.Level) bool { return true }

func (h *roundLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "round" {
		h.mu.Lock()
		h.n++
		h.mu.Unlock()
	}
	return nil
}

func (h *roundLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *roundLog) WithGroup(string) slog.Handler      { return h }

// TestBottomUpFixedPoint runs the loop on a chain of repos: a company repo
// names bob (trailer), bob's third-party repo names carol, carol's names
// dan, dan's names only known people. With --max-depth 3 every hop still
// expands, because the addresses are anchored at depth 2, and the engine
// reaches its fixed point; a second invocation runs nothing.
func TestBottomUpFixedPoint(t *testing.T) {
	env := testEnv(t)
	rl := &roundLog{}
	env.Log = slog.New(rl)
	s := env.Store
	if _, _, err := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", map[string]any{"seed": true}, 0); err != nil {
		t.Fatal(err)
	}
	app, _ := fixtureRepo(t, []fixCommit{{an: "Jane Doe", ae: "jane.doe@acme.com", msg: "x\n\nCo-authored-by: Bob Stone <bob.stone@acme.com>\n"}})
	mirrorRepo(t, env, app, "github", "acme/app", 1, map[string]any{"scope": ScopeCompany, "fork": false})
	paths := map[string]string{}
	for key, cs := range map[string][]fixCommit{
		"ext/one":   {{an: "Bob Stone", ae: "bob.stone@acme.com"}, {an: "Carol White", ae: "carol.white@acme.com"}, {an: "Some One", ae: "s@else.example"}},
		"ext/two":   {{an: "Carol White", ae: "carol.white@acme.com"}, {an: "Dan Gray", ae: "dan.gray@acme.com"}},
		"ext/three": {{an: "Dan Gray", ae: "dan.gray@acme.com"}, {an: "Jane Doe", ae: "jane.doe@acme.com"}},
	} {
		src, _ := fixtureRepo(t, cs)
		e := mirrorRepo(t, env, src, "github", key, 9, nil)
		paths[key] = str(e.Data, "mirror_path")
		// Only the fake search may create these repos: drop the placeholder.
		if _, _, err := s.UpsertEntity(KRepo, "github", key, key, map[string]any{"mirror": nil, "mirror_path": nil}, 9); err != nil {
			t.Fatal(err)
		}
	}
	search := fakeAddrSearch{paths: paths, repos: map[string][]string{
		"bob.stone@acme.com":   {"ext/one"},
		"carol.white@acme.com": {"ext/two"},
		"dan.gray@acme.com":    {"ext/three"},
		"jane.doe@acme.com":    {"ext/three"},
	}}
	var runs atomic.Int64
	en := &engine.Engine{
		Env:        env,
		Collectors: []engine.Collector{countRuns{GitIdentities{}, &runs}, countRuns{search, &runs}},
		Finalizers: Finalizers(),
		Opts:       engine.Options{MaxRounds: 30, MaxDepth: 3, Concurrency: 4, MaxAttempts: 2},
	}
	// The placeholders sit at depth 9; the fake search re-emits them one
	// level below the address (3), and UpsertEntity keeps the minimum.
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("fixed point after %d rounds, %d jobs", rl.n, runs.Load())
	if rl.n == 0 || rl.n > 10 {
		t.Errorf("%d rounds", rl.n)
	}
	gaps, _ := s.Gaps()
	for _, g := range gaps {
		if g.Collector == "engine" {
			t.Errorf("engine gap: %+v", g)
		}
	}
	for _, a := range []string{"jane.doe@acme.com", "bob.stone@acme.com", "carol.white@acme.com", "dan.gray@acme.com"} {
		personOwning(t, env, a)
		if e, _ := entityOf(t, s, KEmail, "", a); e.Depth != engine.AnchorDepth {
			t.Errorf("%s at depth %d", a, e.Depth)
		}
	}
	if _, ok := entityOf(t, s, KEmail, "", "s@else.example"); ok {
		t.Error("off-domain address stored")
	}
	for _, key := range []string{"acme/app", "ext/one", "ext/two", "ext/three"} {
		e, _ := entityOf(t, s, KRepo, "github", key)
		if st := jobState(s, "git_identities", e.ID); st != "done" {
			t.Errorf("git_identities on %s: %q", key, st)
		}
	}
	before := runs.Load()
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runs.Load() != before {
		t.Errorf("second invocation ran %d jobs", runs.Load()-before)
	}
}
