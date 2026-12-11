package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/forge/forgetest"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// forgeTestEnv is a run for company at domain, with pacing and retries off.
func forgeTestEnv(t *testing.T, company, domain string, sources map[string]bool) *engine.Env {
	t.Helper()
	d, err := run.Create(filepath.Join(t.TempDir(), "r"), run.Config{Company: company, Domains: []string{domain}, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(d.DB())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &engine.Env{Run: d, Store: s, HTTP: forgetest.Fetch(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// forgeServer replays saved forge answers. Every forge base points at it, and
// the saved absolute URLs are rewritten to it, so the hosts in the samples
// are "the forge" for URL checks. Tokens are cleared, including a keys file
// in the real home directory.
func forgeServer(t *testing.T) *forgetest.Server {
	t.Helper()
	srv := forgetest.New(t)
	for _, h := range []string{"https://api.bitbucket.org", "https://gitlab.com", "https://codeberg.org", "https://bitbucket.org", "https://huggingface.co"} {
		srv.Rewrite(h)
	}
	old := ForgeBases
	ForgeBases.GitLab, ForgeBases.HuggingFace, ForgeBases.Codeberg, ForgeBases.Bitbucket, ForgeBases.BitbucketAPI = srv.URL, srv.URL, srv.URL, srv.URL, srv.URL
	t.Cleanup(func() { ForgeBases = old })
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GITLAB_TOKEN", "")
	t.Setenv("HF_TOKEN", "")
	return srv
}

func sample(t *testing.T, body string) forgetest.Route {
	return forgetest.Replay(t, "forges/"+body, "")
}

func jsonRoute(v any) forgetest.Route {
	b, _ := json.Marshal(v)
	return forgetest.Route{Status: 200, Header: forgetest.JSON(), Body: b}
}

func errRoute(status int, body string) forgetest.Route {
	return forgetest.Route{Status: status, Header: forgetest.JSON(), Body: []byte(body)}
}

// seed creates an entity at depth 1 under a synthetic parent.
func seed(t *testing.T, env *engine.Env, kind, platform, key, label string, data map[string]any) store.Entity {
	t.Helper()
	id, _, err := env.Store.UpsertEntity(kind, platform, key, label, data, 1)
	if err != nil {
		t.Fatal(err)
	}
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func runOn(t *testing.T, env *engine.Env, c engine.Collector, e store.Entity) error {
	t.Helper()
	if !c.Accepts(env, e) {
		t.Fatalf("%s does not accept %s:%s:%s", c.Name(), e.Kind, e.Platform, e.Key)
	}
	return c.Run(context.Background(), env, e, engine.NewOut(env, c.Name(), e))
}

func entity(t *testing.T, env *engine.Env, kind, platform, key string) store.Entity {
	t.Helper()
	id, err := env.Store.Lookup(kind, platform, key)
	if err != nil || id == 0 {
		t.Fatalf("no %s:%s:%s (%v)", kind, platform, key, err)
	}
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func gapsContaining(t *testing.T, env *engine.Env, sub string) []store.Gap {
	t.Helper()
	gs, err := env.Store.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Gap
	for _, g := range gs {
		if strings.Contains(g.Reason, sub) {
			out = append(out, g)
		}
	}
	return out
}

func variant(t *testing.T, env *engine.Env, v string, weak bool) store.Entity {
	return seed(t, env, KVariant, "", v, v, map[string]any{"slug": !strings.Contains(v, " "), "weak": weak, "source": "name"})
}

// ---- GitLab -----------------------------------------------------------------

// The search for "inkscape" returns three top-level groups named Inkscape.
// Only the one whose owner restricted email to the seed domain is the
// company's. The same-named strangers stay candidates.
func TestGitLabGroupsAttribution(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Inkscape", "inkscape.org", nil)
	srv.Handle("/api/v4/groups?search=inkscape&top_level_only=true", sample(t, "gl_groups_top2.json"))
	srv.Handle("/api/v4/groups/470642", jsonRoute(map[string]any{"id": 470642, "name": "Inkscape", "path": "inkscape",
		"full_path": "inkscape", "web_url": srv.URL + "/groups/inkscape", "allowed_email_domains_list": "inkscape.org"}))
	srv.Handle("/api/v4/groups/13643024", jsonRoute(map[string]any{"id": 13643024, "name": "Inkscape", "path": "inkscape3",
		"full_path": "inkscape3", "allowed_email_domains_list": []string{"example.net"}}))
	srv.Handle("/api/v4/groups/15458285", jsonRoute(map[string]any{"id": 15458285, "name": "Inkscape", "path": "inkscape5",
		"full_path": "inkscape5", "allowed_email_domains_list": nil}))

	if err := runOn(t, env, GitLabGroups{}, variant(t, env, "inkscape", false)); err != nil {
		t.Fatal(err)
	}
	real := entity(t, env, KOrg, "gitlab", "inkscape")
	if real.Points < engine.Confirmed || str(real.Data, forgeProfileKey) != "done" || intOf(real.Data, "gl_id") != 470642 {
		t.Errorf("company group: %g %v", real.Points, real.Data)
	}
	if str(real.Data, "web_url") != srv.URL+"/groups/inkscape" {
		t.Errorf("web_url %q", str(real.Data, "web_url"))
	}
	for _, k := range []string{"inkscape3", "inkscape5"} {
		if e := entity(t, env, KOrg, "gitlab", k); e.Points >= engine.Probable {
			t.Errorf("same-named stranger %s reached %g", k, e.Points)
		}
	}
	if len(gapsContaining(t, env, "GitLab anonymous")) == 0 {
		t.Error("no coverage line for anonymous GitLab")
	}
	// A weak variant is not searched anonymously, with a gap.
	before := len(srv.Hits())
	if err := runOn(t, env, GitLabGroups{}, variant(t, env, "ink", true)); err != nil {
		t.Fatal(err)
	}
	if len(srv.Hits()) != before || len(gapsContaining(t, env, "weak name variant")) == 0 {
		t.Error("weak variant searched anonymously, or no gap")
	}
}

// A homepage link to gitlab.com/<x> that is a user namespace, not a group.
func TestGitLabProfileUserNamespace(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	srv.Handle("/api/v4/groups/acme-dev", errRoute(404, `{"message":"404 Group Not Found"}`))
	srv.Handle("/api/v4/users?username=acme-dev", jsonRoute([]any{map[string]any{"id": 7, "username": "acme-dev", "name": "Acme Dev", "web_url": srv.URL + "/acme-dev"}}))
	srv.Handle("/api/v4/groups/nobody", errRoute(404, `{"message":"404 Group Not Found"}`))
	srv.Handle("/api/v4/users?username=nobody", jsonRoute([]any{}))
	o := seed(t, env, KOrg, "gitlab", "acme-dev", "acme-dev", nil)
	if err := runOn(t, env, GitLabGroups{}, o); err != nil {
		t.Fatal(err)
	}
	if e := entity(t, env, KOrg, "gitlab", "acme-dev"); str(e.Data, "gl_kind") != "user" || intOf(e.Data, "gl_id") != 7 {
		t.Errorf("user namespace: %v", e.Data)
	}
	// GitLab answers an old path with the renamed group: the detail lands on
	// the entity that was asked about, not on a new one.
	srv.Handle("/api/v4/groups/acme-old", jsonRoute(map[string]any{"id": 9, "name": "Acme", "path": "acme-new", "full_path": "acme-new"}))
	old := seed(t, env, KOrg, "gitlab", "acme-old", "acme-old", nil)
	if err := runOn(t, env, GitLabGroups{}, old); err != nil {
		t.Fatal(err)
	}
	if e := entity(t, env, KOrg, "gitlab", "acme-old"); intOf(e.Data, "gl_id") != 9 || str(e.Data, forgeProfileKey) != "done" {
		t.Errorf("renamed group detail not on the asked entity: %v", e.Data)
	}
	if id, _ := env.Store.Lookup(KOrg, "gitlab", "acme-new"); id != 0 {
		t.Error("renamed group detail created another entity")
	}
	n := seed(t, env, KOrg, "gitlab", "nobody", "nobody", nil)
	if err := runOn(t, env, GitLabGroups{}, n); err != nil {
		t.Fatal(err)
	}
	if e := entity(t, env, KOrg, "gitlab", "nobody"); e.Data["exists"] != false || e.Points >= 0 {
		t.Errorf("missing owner: %g %v", e.Points, e.Data)
	}
}

func companyGroup(t *testing.T, env *engine.Env, key string, glID int64) store.Entity {
	t.Helper()
	o := seed(t, env, KOrg, "gitlab", key, key, map[string]any{"gl_id": glID, "gl_kind": "group", "exists": true})
	if err := env.Store.AddEvidence(store.Evidence{EntityID: o.ID, Collector: "test", Feature: "linked_from_company_site", Value: "x", Points: PtsLinkedFromSite}); err != nil {
		t.Fatal(err)
	}
	o, _ = env.Store.Entity(o.ID)
	return o
}

// The saved inkscape listing, followed through x-next-page. Every repo gets
// an explicit company scope, the checked clone and web URLs, and no
// fork_known (list answers omit the parent).
func TestGitLabGroupProjectsFromSample(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Inkscape", "inkscape.org", nil)
	page1 := forgetest.Replay(t, "forges/gl_group_projects.json", "forges/gl_group_projects.h")
	srv.Handle("/api/v4/groups/470642/projects", page1)
	srv.Handle("/api/v4/groups/470642/projects?page=2", forgetest.Route{Status: 200, Header: forgetest.JSON("X-Next-Page", ""), Body: []byte("[]")})
	org := companyGroup(t, env, "inkscape", 470642)
	if err := runOn(t, env, GitLabGroupProjects{}, org); err != nil {
		t.Fatal(err)
	}
	r := entity(t, env, KRepo, "gitlab", "inkscape/lib2geom")
	if RepoScope(r) != ScopeCompany || str(r.Data, "clone_url") != srv.URL+"/inkscape/lib2geom.git" ||
		str(r.Data, "web_url") != srv.URL+"/inkscape/lib2geom" || str(r.Data, "default_branch") != "master" ||
		r.Data["has_wiki"] != false || has(r.Data, forkKnownKey) || intOf(r.Data, "gl_id") != 839044 {
		t.Errorf("repo data: %v", r.Data)
	}
	if hit := srv.Hits()[0]; hit.Query.Get("with_shared") != "false" || hit.Query.Get("include_subgroups") != "true" {
		t.Errorf("listing query %v", hit.Query)
	}
	if o := entity(t, env, KOrg, "gitlab", "inkscape"); o.Data["listing_complete"] != true {
		t.Errorf("org listing state %v", o.Data)
	}
	if len(gapsContaining(t, env, "GitLab snippets: no listing API")) == 0 {
		t.Error("no snippets coverage line")
	}
}

// An API answer whose clone URL points at another host or carries a
// credential is not stored, and a GitLab path four subgroups deep with upper
// case keeps one lower-case key and mirror path, and its own web link.
func TestGitLabHostileURLsAndDeepPaths(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	host := strings.TrimPrefix(srv.URL, "http://")
	deep := "Acme/Platform/Backend/Services/API-Gateway"
	srv.Handle("/api/v4/groups/42/projects", jsonRoute([]any{
		map[string]any{"id": 1, "path_with_namespace": "acme/evil", "http_url_to_repo": "https://evil.example/acme/evil.git",
			"web_url": "https://evil.example/acme/evil", "visibility": "public"},
		map[string]any{"id": 2, "path_with_namespace": "acme/creds", "http_url_to_repo": "http://user:tok@" + host + "/acme/creds.git",
			"web_url": srv.URL + "/acme/creds", "visibility": "public"},
		map[string]any{"id": 3, "path_with_namespace": "acme/other", "http_url_to_repo": srv.URL + "/someone/else.git", "visibility": "public"},
		map[string]any{"id": 4, "path_with_namespace": deep, "http_url_to_repo": srv.URL + "/" + deep + ".git",
			"web_url": srv.URL + "/" + deep, "visibility": "public"},
		map[string]any{"id": 5, "path_with_namespace": "acme/internal-tool", "visibility": "internal"},
	}))
	org := companyGroup(t, env, "acme", 42)
	if err := runOn(t, env, GitLabGroupProjects{}, org); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"acme/evil", "acme/creds", "acme/other"} {
		r := entity(t, env, KRepo, "gitlab", k)
		if has(r.Data, "clone_url") {
			t.Errorf("%s: refused clone URL stored: %v", k, r.Data["clone_url"])
		}
		if u := cloneURL(r); u != "https://gitlab.com/"+k+".git" {
			t.Errorf("%s: fallback clone URL %q", k, u)
		}
	}
	if gs := gapsContaining(t, env, "off its own host or carrying credentials"); len(gs) != 3 {
		t.Errorf("%d gaps for refused URLs", len(gs))
	}
	for _, g := range gapsContaining(t, env, "") {
		if strings.Contains(g.Reason, "user:tok@") || strings.Contains(g.Reason, "evil.example") {
			t.Errorf("gap quotes the refused URL: %q", g.Reason)
		}
	}
	r := entity(t, env, KRepo, "gitlab", strings.ToLower(deep))
	if r.Label != deep || str(r.Data, "web_url") != srv.URL+"/"+deep || str(r.Data, "clone_url") != srv.URL+"/"+deep+".git" {
		t.Errorf("deep repo: label %q data %v", r.Label, r.Data)
	}
	p := mustMirrorPath(t, env, "gitlab", r.Key)
	if want := filepath.Join(env.Run.Path, "git", "gitlab", "acme", "platform", "backend", "services", "api-gateway.git"); p != want {
		t.Errorf("mirror path %s, want %s", p, want)
	}
	internal := entity(t, env, KRepo, "gitlab", "acme/internal-tool")
	if !boolean(internal.Data, "private") {
		t.Errorf("internal project not marked private: %v", internal.Data)
	}
	// Listed only through a token: skipped, with a gap.
	internal.Data[forkKnownKey] = true
	if data, stop, err := runMeta(t, env, internal); err != nil || !stop || data["mirror"] != "skipped" ||
		len(gapsContaining(t, env, "not mirrored: private repository")) == 0 {
		t.Errorf("private project: stop=%v err=%v %v", stop, err, data)
	}
}

// The budget runs out on page 2: the job is skipped with a gap that names the
// variable, the repos of page 1 are kept, the listing is not marked complete,
// and raising the budget lets the next run finish it.
func TestGitLabBudgetMidPagination(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Inkscape", "inkscape.org", nil)
	srv.Handle("/api/v4/groups/470642/projects", forgetest.Replay(t, "forges/gl_group_projects.json", "forges/gl_group_projects.h"))
	srv.Handle("/api/v4/groups/470642/projects?page=2", forgetest.Route{Status: 200, Header: forgetest.JSON("X-Next-Page", ""), Body: []byte("[]")})
	org := companyGroup(t, env, "inkscape", 470642)
	t.Setenv("MUNCHER_GITLAB_REQUESTS", "1")
	en := &engine.Engine{Env: env, Collectors: []engine.Collector{GitLabGroupProjects{}},
		Opts: engine.Options{MaxRounds: 3, MaxDepth: 8, Concurrency: 1, MaxAttempts: 2}}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := jobState(env.Store, "gitlab_group_projects", org.ID); st != "skipped" {
		t.Errorf("job state %q, want skipped", st)
	}
	if len(gapsContaining(t, env, "MUNCHER_GITLAB_REQUESTS")) == 0 {
		t.Error("no gap naming MUNCHER_GITLAB_REQUESTS")
	}
	if o := entity(t, env, KOrg, "gitlab", "inkscape"); o.Data["listing_complete"] != false {
		t.Errorf("partial listing marked complete: %v", o.Data)
	}
	entity(t, env, KRepo, "gitlab", "inkscape/lib2geom") // page 1 is kept
	if n, _ := env.Store.MetaInt("forge_requests_gitlab"); n != 1 {
		t.Errorf("budget counter %d, want 1", n)
	}
	t.Setenv("MUNCHER_GITLAB_REQUESTS", "10")
	en = &engine.Engine{Env: env, Collectors: []engine.Collector{GitLabGroupProjects{}},
		Opts: engine.Options{MaxRounds: 3, MaxDepth: 8, Concurrency: 1, MaxAttempts: 2}}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := jobState(env.Store, "gitlab_group_projects", org.ID); st != "done" {
		t.Errorf("resumed job state %q", st)
	}
	if o := entity(t, env, KOrg, "gitlab", "inkscape"); o.Data["listing_complete"] != true {
		t.Errorf("resumed listing not complete: %v", o.Data)
	}
}

// Every forge: a spent budget skips the job with ErrOverBudget's handling and
// a gap that names the forge's variable.
func TestForgeBudgetsNameTheirVariable(t *testing.T) {
	cases := []struct {
		platform, envVar string
		c                engine.Collector
		kind             string
	}{
		{"gitlab", "MUNCHER_GITLAB_REQUESTS", GitLabGroupProjects{}, KOrg},
		{"codeberg", "MUNCHER_CODEBERG_REQUESTS", CodebergRepos{}, KOrg},
		{"bitbucket", "MUNCHER_BITBUCKET_REQUESTS", BitbucketRepos{}, KOrg},
		{"huggingface", "MUNCHER_HF_REQUESTS", HFOrgRepos{}, KOrg},
	}
	for _, c := range cases {
		t.Run(c.platform, func(t *testing.T) {
			srv := forgeServer(t)
			env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
			t.Setenv(c.envVar, "3")
			if _, err := env.Store.AddMetaInt("forge_requests_"+c.platform, 3); err != nil {
				t.Fatal(err)
			}
			o := seed(t, env, c.kind, c.platform, "acme", "acme", map[string]any{"exists": true})
			_ = env.Store.AddEvidence(store.Evidence{EntityID: o.ID, Collector: "test", Feature: "linked_from_company_site", Value: "x", Points: PtsLinkedFromSite})
			en := &engine.Engine{Env: env, Collectors: []engine.Collector{c.c},
				Opts: engine.Options{MaxRounds: 2, MaxDepth: 8, Concurrency: 1, MaxAttempts: 2}}
			if err := en.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if st := jobState(env.Store, c.c.Name(), o.ID); st != "skipped" {
				t.Errorf("job state %q", st)
			}
			if len(gapsContaining(t, env, c.envVar)) == 0 {
				t.Errorf("no gap naming %s", c.envVar)
			}
			if err := c.c.Run(context.Background(), env, o, engine.NewOut(env, c.c.Name(), o)); !errors.Is(err, engine.ErrOverBudget) || !strings.Contains(err.Error(), c.envVar) {
				t.Errorf("direct run: %v", err)
			}
			if len(srv.Hits()) != 0 {
				t.Errorf("%d requests over budget", len(srv.Hits()))
			}
		})
	}
}

// ---- mirror hooks -------------------------------------------------------------

func runMeta(t *testing.T, env *engine.Env, e store.Entity) (map[string]any, bool, error) {
	t.Helper()
	data := map[string]any{}
	h := platformHooks[e.Platform]
	if h.meta == nil {
		t.Fatalf("no meta hook for %s", e.Platform)
	}
	stop, err := h.meta(context.Background(), env, e, engine.NewOut(env, "code_mirror", e), data)
	return data, stop, err
}

func TestGitLabMetaHook(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	srv.Handle("/api/v4/projects/1", jsonRoute(map[string]any{"id": 1, "path_with_namespace": "acme/tool", "default_branch": "main",
		"http_url_to_repo": srv.URL + "/acme/tool.git", "empty_repo": false, "repository_access_level": "enabled",
		"wiki_access_level": "enabled", "forked_from_project": nil, "visibility": "public"}))
	srv.Handle("/api/v4/projects/2", forgetest.Replay(t, "forges/gl_project_fork.json", ""))
	srv.Handle("/api/v4/projects/3", errRoute(404, `{"message":"404 Project Not Found"}`))
	srv.Handle("/api/v4/projects/4", jsonRoute(map[string]any{"id": 4, "path_with_namespace": "acme/locked", "repository_access_level": "private",
		"forked_from_project": nil, "visibility": "public"}))
	srv.Handle("/api/v4/projects/5", jsonRoute(map[string]any{"id": 5, "path_with_namespace": "acme/sub/fork", "visibility": "public",
		"forked_from_project": map[string]any{"id": 9, "path_with_namespace": "acme/upstream"}}))
	mk := func(key string, id int64) store.Entity {
		return seed(t, env, KRepo, "gitlab", key, key, map[string]any{"scope": ScopeCompany, "gl_id": id, "clone_url": srv.URL + "/" + key + ".git"})
	}
	data, stop, err := runMeta(t, env, mk("acme/tool", 1))
	if err != nil || stop || data[forkKnownKey] != true || data["has_wiki"] != true || data["fork"] != false {
		t.Errorf("plain project: stop=%v err=%v %v", stop, err, data)
	}
	data, stop, _ = runMeta(t, env, mk("example-user/ecoscan", 2))
	if !stop || data["mirror"] != "skipped" || !strings.Contains(str(data, "skip_reason"), "fork of inkscape/lib2geom") {
		t.Errorf("fork of another namespace: %v", data)
	}
	data, stop, _ = runMeta(t, env, mk("acme/gone", 3))
	if !stop || data["exists"] != false || len(gapsContaining(t, env, "project not found or not public")) == 0 {
		t.Errorf("missing project: %v", data)
	}
	data, stop, _ = runMeta(t, env, mk("acme/locked", 4))
	if !stop || !strings.Contains(str(data, "skip_reason"), "access level is private") {
		t.Errorf("locked repository: %v", data)
	}
	// A fork inside the company's own top-level group is company code.
	if data, stop, err := runMeta(t, env, mk("acme/sub/fork", 5)); err != nil || stop {
		t.Errorf("internal fork skipped: %v %v", err, data)
	}
	// Another collector's display label is no forge path: the key is asked.
	srv.Handle("/api/v4/projects/acme%2Ftool2", jsonRoute(map[string]any{"id": 6, "path_with_namespace": "acme/tool2", "visibility": "public"}))
	odd := seed(t, env, KRepo, "gitlab", "acme/tool2", "Acme Tool 2", map[string]any{"scope": ScopeCompany, "clone_url": srv.URL + "/acme/tool2.git"})
	if data, stop, err := runMeta(t, env, odd); err != nil || stop || data["exists"] == false {
		t.Errorf("display label sent as the project path: stop=%v err=%v %v", stop, err, data)
	}
	// A repo cloned from elsewhere (a local fixture) is not asked about.
	before := len(srv.Hits())
	local := seed(t, env, KRepo, "gitlab", "acme/local", "acme/local", map[string]any{"scope": ScopeCompany, "clone_url": "file:///nonexistent"})
	if _, stop, err := runMeta(t, env, local); err != nil || stop || len(srv.Hits()) != before {
		t.Errorf("local fixture repo asked the API: stop=%v err=%v", stop, err)
	}
}

// A company GitLab repo with a merge-request-only commit is mirrored through
// the trait refspec (file:// fixture, fork status already known).
func TestGitLabMirrorWithMergeRequests(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src := fixtureWithRefs(t, "refs/merge-requests/7/head")
	id, _, _ := env.Store.UpsertEntity(KRepo, "gitlab", "acme/tool", "acme/tool", map[string]any{
		"scope": ScopeCompany, "clone_url": "file://" + src, forkKnownKey: true, "fork": false}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	if str(e.Data, "mirror") != "full" {
		t.Fatalf("mirror %v", e.Data)
	}
	if gitCmd(context.Background(), str(e.Data, "mirror_path"), "rev-parse", "--verify", "--quiet", "refs/merge-requests/7/head").Run() != nil {
		t.Error("merge request head not fetched")
	}
}

// A listed Codeberg repo needs no API call in the hook, so has_wiki and the
// default branch come from the stored listing. Its wiki is still mirrored.
func TestCodebergListedRepoKeepsWiki(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src := fixtureWithRefs(t)
	wiki := src + ".wiki.git"
	if err := os.MkdirAll(wiki, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, wiki, nil, "init", "-q", "-b", "main")
	writeCommit(t, wiki, "Home.md", "wiki\n", "wiki")
	id, _, _ := env.Store.UpsertEntity(KRepo, "codeberg", "acme/tool", "acme/tool", map[string]any{
		"scope": ScopeCompany, "clone_url": "file://" + src, forkKnownKey: true, "fork": false, "has_wiki": true, "default_branch": "main"}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	if e, _ = env.Store.Entity(id); str(e.Data, "mirror") != "full" {
		t.Fatalf("mirror %v", e.Data)
	}
	if w, _ := env.Store.Lookup(KRepo, "codeberg", "acme/tool"+WikiSuffix); w == 0 {
		t.Error("wiki of a listed Codeberg repo not recorded")
	}
}

func TestCodebergAndBitbucketMetaHooks(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	srv.Handle("/api/v1/repos/example-user/forgejo", jsonRoute(func() any {
		var v []map[string]any
		_ = json.Unmarshal(forgetest.Read(t, "forges/cb_forks.json"), &v)
		return v[0]
	}()))
	srv.Handle("/api/v1/repos/acme/gone", errRoute(404, `{"message":"not found"}`))
	srv.Handle("/2.0/repositories/acme/hg", jsonRoute(map[string]any{"full_name": "acme/hg", "scm": "hg", "mainbranch": map[string]any{"name": "default"}}))
	srv.Handle("/2.0/repositories/acme/empty", jsonRoute(map[string]any{"full_name": "acme/empty", "scm": "git", "mainbranch": nil}))
	cases := []struct {
		platform, key, want string
	}{
		{"codeberg", "example-user/forgejo", "fork of forgejo/forgejo"},
		{"codeberg", "acme/gone", "repository not found or not public"},
		{"bitbucket", "acme/hg", "not a git repository"},
		{"bitbucket", "acme/empty", "empty repository"},
	}
	for _, c := range cases {
		e := seed(t, env, KRepo, c.platform, c.key, c.key, map[string]any{"scope": ScopeEmployee, "clone_url": srv.URL + "/" + c.key + ".git"})
		data, stop, err := runMeta(t, env, e)
		if err != nil || !stop || !strings.Contains(str(data, "skip_reason"), c.want) {
			t.Errorf("%s %s: stop=%v err=%v %v", c.platform, c.key, stop, err, data)
		}
	}
	// Listed repos carry fork and size: no request, and the size cap applies.
	t.Setenv("MUNCHER_MAX_REPO_MB", "1")
	before := len(srv.Hits())
	big := seed(t, env, KRepo, "codeberg", "acme/big", "acme/big", map[string]any{"scope": ScopeCompany, forkKnownKey: true, "size_kb": 4096.0,
		"clone_url": srv.URL + "/acme/big.git"})
	data, stop, _ := runMeta(t, env, big)
	if !stop || !strings.Contains(str(data, "skip_reason"), "MUNCHER_MAX_REPO_MB") || len(srv.Hits()) != before {
		t.Errorf("oversized listed repo: %v", data)
	}
}

// Hugging Face: a gated repo, a missing one (401), an empty one, and one
// with only LFS pointers, which is mirrored as any other.
func TestHFMetaHook(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	srv.Handle("/api/models/acme/gated", jsonRoute(map[string]any{"id": "acme/gated", "gated": "manual", "siblings": []any{map[string]any{"rfilename": "README.md"}}}))
	srv.Handle("/api/models/acme/missing", forgetest.Route{Status: 401, Header: forgetest.JSON(), Body: forgetest.Read(t, "forges/hf_401_missing_repo.json")})
	srv.Handle("/api/datasets/acme/empty", jsonRoute(map[string]any{"id": "acme/empty", "gated": false, "siblings": []any{}}))
	srv.Handle("/api/spaces/acme/weights", jsonRoute(map[string]any{"id": "acme/weights", "gated": false, "sha": "0123",
		"siblings": []any{map[string]any{"rfilename": "model.safetensors"}, map[string]any{"rfilename": ".gitattributes"}}}))
	mk := func(key, id string) store.Entity {
		return seed(t, env, KRepo, "huggingface", strings.ToLower(key), key, map[string]any{"scope": ScopeCompany, "hf_id": id, "clone_url": srv.URL + "/" + id})
	}
	data, stop, _ := runMeta(t, env, mk("models/acme/gated", "acme/gated"))
	if !stop || !strings.Contains(str(data, "skip_reason"), "gated") || len(gapsContaining(t, env, "gated repository")) == 0 {
		t.Errorf("gated: %v", data)
	}
	data, stop, _ = runMeta(t, env, mk("models/acme/missing", "acme/missing"))
	if !stop || data["exists"] != false {
		t.Errorf("missing: %v", data)
	}
	data, stop, _ = runMeta(t, env, mk("datasets/acme/empty", "acme/empty"))
	if !stop || str(data, "skip_reason") != "empty repository" {
		t.Errorf("empty: %v", data)
	}
	data, stop, err := runMeta(t, env, mk("spaces/acme/weights", "acme/weights"))
	if err != nil || stop || !strings.Contains(str(data, "lfs"), "never fetched") {
		t.Errorf("LFS-only repo: stop=%v err=%v %v", stop, err, data)
	}
}

// A bare mirror of a repo whose files are LFS pointers holds the pointers
// only: nothing runs the LFS filter.
func TestHFMirrorKeepsLFSPointers(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	writeCommit(t, src, ".gitattributes", "*.safetensors filter=lfs diff=lfs merge=lfs -text\n", "attrs")
	pointer := string(forgetest.Read(t, "forges/hf_lfs_pointer.txt"))
	writeCommit(t, src, "model.safetensors", pointer, "weights")
	id, _, _ := env.Store.UpsertEntity(KRepo, "huggingface", "models/acme/tiny", "models/acme/tiny", map[string]any{
		"scope": ScopeCompany, "clone_url": "file://" + src}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	b, err := gitCmd(context.Background(), str(e.Data, "mirror_path"), "show", "HEAD:model.safetensors").Output()
	if err != nil || string(b) != pointer {
		t.Errorf("mirror holds %q (%v), want the pointer", b, err)
	}
}

// ---- Codeberg, Bitbucket, Hugging Face discovery --------------------------------

func TestCodebergOrgsAndRepos(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Forgejo", "forgejo.org", nil)
	srv.Handle("/api/v1/orgs/forgejo", sample(t, "cb_org.json"))
	srv.Handle("/api/v1/orgs/forgejo-labs", jsonRoute(map[string]any{"name": "forgejo-labs", "full_name": "Forgejo", "website": "https://example.net"}))
	srv.Handle("/api/v1/orgs/nothere", errRoute(404, `{"message":"user redirect does not exist"}`))
	srv.Handle("/api/v1/users/forgejo/repos", forgetest.Replay(t, "forges/cb_org_repos.json", "forges/cb_org_repos.h"))
	srv.Handle("/api/v1/users/forgejo/repos?page=2", jsonRoute([]any{}))
	srv.Handle("/api/v1/orgs/forgejo/public_members", sample(t, "cb_org_members.json"))
	for _, v := range []string{"forgejo", "forgejo-labs", "nothere"} {
		if err := runOn(t, env, CodebergOrgs{}, variant(t, env, v, false)); err != nil {
			t.Fatal(v, err)
		}
	}
	org := entity(t, env, KOrg, "codeberg", "forgejo")
	if org.Points < engine.Probable {
		t.Fatalf("org with a website on the seed domain: %g", org.Points)
	}
	if e := entity(t, env, KOrg, "codeberg", "forgejo-labs"); e.Points >= engine.Probable {
		t.Errorf("same-named stranger reached %g", e.Points)
	}
	if id, _ := env.Store.Lookup(KOrg, "codeberg", "nothere"); id != 0 {
		t.Error("a 404 probe created an org")
	}
	if err := runOn(t, env, CodebergRepos{}, org); err != nil {
		t.Fatal(err)
	}
	r := entity(t, env, KRepo, "codeberg", "forgejo/gitea-open-letter")
	if RepoScope(r) != ScopeCompany || r.Data["size_kb"] != 607.0 || r.Data[forkKnownKey] != true || r.Data["archived"] != true ||
		str(r.Data, "clone_url") != srv.URL+"/forgejo/gitea-open-letter.git" {
		t.Errorf("codeberg repo: %v", r.Data)
	}
	m := entity(t, env, KAccount, "codeberg", "example-user")
	if m.Points != PtsOrgMember {
		t.Errorf("public member points %g", m.Points)
	}
}

func TestBitbucketWorkspacesAndRepos(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Atlassian", "atlassian.com", nil)
	srv.Handle("/2.0/workspaces/atlassian", sample(t, "bb_workspace.json"))
	srv.Handle("/2.0/workspaces/nothere", errRoute(404, `{"type":"error","error":{"message":"No workspace with identifier 'nothere'."}}`))
	srv.Handle("/2.0/repositories/atlassian", forgetest.Replay(t, "forges/bb_repos.json", "forges/bb_repos.h"))
	srv.Handle("/2.0/repositories/atlassian?page=2", jsonRoute(map[string]any{"values": []any{}}))
	if err := runOn(t, env, BitbucketWorkspaces{}, variant(t, env, "atlassian", false)); err != nil {
		t.Fatal(err)
	}
	// Even the real workspace is only a candidate from a probe: Bitbucket
	// shows no domain.
	if e := entity(t, env, KOrg, "bitbucket", "atlassian"); e.Points >= engine.Probable {
		t.Errorf("probed workspace reached %g", e.Points)
	}
	if err := runOn(t, env, BitbucketWorkspaces{}, variant(t, env, "nothere", false)); err != nil {
		t.Fatal(err)
	}
	if len(gapsContaining(t, env, "no workspace search")) == 0 {
		t.Error("no gap for an absent slug")
	}
	// A link from the company site confirms it, and its repos are listed.
	org := entity(t, env, KOrg, "bitbucket", "atlassian")
	_ = env.Store.AddEvidence(store.Evidence{EntityID: org.ID, Collector: "homepage", Feature: "linked_from_company_site", Value: "x", Points: PtsLinkedFromSite})
	org, _ = env.Store.Entity(org.ID)
	if err := runOn(t, env, BitbucketRepos{}, org); err != nil {
		t.Fatal(err)
	}
	r := entity(t, env, KRepo, "bitbucket", "atlassian/atlassian-event")
	if RepoScope(r) != ScopeCompany || str(r.Data, "clone_url") != srv.URL+"/atlassian/atlassian-event.git" ||
		r.Data["size_kb"] != 2858927.0/1024 || r.Data[forkKnownKey] != true {
		t.Errorf("bitbucket repo: %v", r.Data)
	}
}

func TestHFOrgsAndRepos(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Hugging Face", "huggingface.co", nil)
	gh := seed(t, env, KOrg, "github", "huggingface", "huggingface", nil)
	_ = env.Store.AddEvidence(store.Evidence{EntityID: gh.ID, Collector: "test", Feature: "verified_domain", Value: "huggingface.co", Points: PtsVerifiedDomain})
	srv.Handle("/api/quicksearch?q=hugging face&type=org", sample(t, "hf_quicksearch_org.json"))
	srv.Handle("/api/organizations/huggingface/overview", sample(t, "hf_org_overview.json"))
	srv.Handle("/api/organizations/huggingface/socials", sample(t, "hf_org_socials.json"))
	srv.Handle("/api/organizations/HuggingFaceTB/overview", jsonRoute(map[string]any{"name": "HuggingFaceTB", "fullname": "Hugging Face Smol Models Research"}))
	srv.Handle("/api/organizations/HuggingFaceTB/socials", jsonRoute(map[string]any{"org": "HuggingFaceTB", "socialHandles": map[string]any{"github": "someone-else"}}))
	if err := runOn(t, env, HFOrgs{}, variant(t, env, "hugging face", false)); err != nil {
		t.Fatal(err)
	}
	org := entity(t, env, KOrg, "huggingface", "huggingface")
	if org.Points < engine.Probable || str(org.Data, "github") != "huggingface" {
		t.Fatalf("org linking the company GitHub org: %g %v", org.Points, org.Data)
	}
	if e := entity(t, env, KOrg, "huggingface", "huggingfacetb"); e.Points >= engine.Probable {
		t.Errorf("look-alike org reached %g", e.Points)
	}
	if e := entity(t, env, KOrg, "huggingface", "huggingface-course"); str(e.Data, forgeProfileKey) != "row" {
		t.Errorf("unrelated hit was profiled: %v", e.Data)
	}
	srv.Handle("/api/models?author=huggingface", sample(t, "hf_models_expand.json"))
	srv.Handle("/api/datasets?author=huggingface", sample(t, "hf_datasets_author.json"))
	srv.Handle("/api/spaces?author=huggingface", sample(t, "hf_spaces_author.json"))
	srv.Handle("/api/organizations/huggingface/members", sample(t, "hf_org_members.json"))
	if err := runOn(t, env, HFOrgRepos{}, org); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"models/huggingface/codeberta-language-id", "datasets/huggingface/documentation-images", "spaces/huggingface/hub-stats"} {
		r := entity(t, env, KRepo, "huggingface", k)
		if RepoScope(r) != ScopeCompany || str(r.Data, "clone_url") == "" {
			t.Errorf("%s: %v", k, r.Data)
		}
	}
	r := entity(t, env, KRepo, "huggingface", "models/huggingface/codeberta-language-id")
	if str(r.Data, "clone_url") != "https://huggingface.co/huggingface/CodeBERTa-language-id" || r.Label != "models/huggingface/CodeBERTa-language-id" {
		t.Errorf("model clone URL %q label %q", str(r.Data, "clone_url"), r.Label)
	}
	if s := entity(t, env, KRepo, "huggingface", "spaces/huggingface/hub-stats"); str(s.Data, "clone_url") != "https://huggingface.co/spaces/huggingface/hub-stats" {
		t.Errorf("space clone URL %q", str(s.Data, "clone_url"))
	}
	if m := entity(t, env, KAccount, "huggingface", "example-user-1"); m.Points != PtsOrgMember {
		t.Errorf("member points %g", m.Points)
	}
}

// A Hugging Face user the company site links to (confirmed, never profiled):
// its repos are listed, and the missing member list is no coverage gap.
func TestHFLinkedUserNamespace(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	srv.Handle("/api/datasets?author=jdoe-lab", jsonRoute([]any{}))
	srv.Handle("/api/spaces?author=jdoe-lab", jsonRoute([]any{}))
	srv.Handle("/api/models?author=jdoe-lab", jsonRoute([]any{map[string]any{"id": "jdoe-lab/Tiny"}}))
	srv.Handle("/api/organizations/jdoe-lab/members", errRoute(404, `{"error":"Sorry, we can't find the page you are looking for."}`))
	o := seed(t, env, KOrg, "huggingface", "jdoe-lab", "jdoe-lab", nil)
	_ = env.Store.AddEvidence(store.Evidence{EntityID: o.ID, Collector: "homepage", Feature: "linked_from_company_site", Value: "x", Points: PtsLinkedFromSite})
	o, _ = env.Store.Entity(o.ID)
	if err := runOn(t, env, HFOrgRepos{}, o); err != nil {
		t.Fatal(err)
	}
	entity(t, env, KRepo, "huggingface", "models/jdoe-lab/tiny")
	if gs := gapsContaining(t, env, "members"); len(gs) != 0 {
		t.Errorf("member gap for a user namespace: %v", gs)
	}
}

// ---- disabled sources -------------------------------------------------------

func TestDisabledForgeIsNotContacted(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", map[string]bool{"gitlab": false, "huggingface": false, "codeberg": false, "bitbucket": false})
	variant(t, env, "acme", false)
	var cs []engine.Collector
	for _, c := range All() {
		switch engine.SourceOf(c) {
		case SrcGitLab, SrcCodeberg, SrcBitbucket, SrcHuggingFace:
			cs = append(cs, c)
		}
	}
	if len(cs) != 10 {
		t.Fatalf("%d forge collectors registered", len(cs))
	}
	en := &engine.Engine{Env: env, Collectors: cs, Opts: engine.Options{MaxRounds: 2, MaxDepth: 8, Concurrency: 1, MaxAttempts: 2}}
	if err := en.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(srv.Hits()) != 0 {
		t.Errorf("%d requests to disabled forges", len(srv.Hits()))
	}
	if len(gapsContaining(t, env, "disabled by operator")) == 0 {
		t.Error("no coverage gap for disabled sources")
	}
	// The mirror hook refuses too, as a skip that a later run picks up.
	e := seed(t, env, KRepo, "gitlab", "acme/tool", "acme/tool", map[string]any{"scope": ScopeCompany, "clone_url": srv.URL + "/acme/tool.git"})
	if _, _, err := runMeta(t, env, e); !errors.Is(err, engine.ErrNotConfigured) {
		t.Errorf("meta hook on a disabled forge: %v", err)
	}
	// And the username lookups skip every disabled forge.
	acct := seed(t, env, KAccount, "github", "jdoe", "jdoe", nil)
	p := seed(t, env, KPerson, "", "jane doe", "Jane Doe", nil)
	_ = env.Store.AddEdge(p.ID, acct.ID, "same_as")
	if err := runOn(t, env, OtherForges{}, acct); err != nil {
		t.Fatal(err)
	}
	if len(srv.Hits()) != 0 {
		t.Errorf("%d username lookups on disabled forges", len(srv.Hits()))
	}
}

// ---- identity -------------------------------------------------------------------

// The GitLab profile's github field and the Hugging Face socials both point
// back at the confirmed GitHub login. The GitLab token goes out as a Bearer
// header only. A Codeberg name that is an org is no person's account.
func TestOtherForgesLinkBacks(t *testing.T) {
	srv := forgeServer(t)
	env := forgeTestEnv(t, "Acme Corp", "acme.com", nil)
	t.Setenv("GITLAB_TOKEN", "glpat-test")
	srv.Handle("/api/v4/users?username=jdoe-dev", jsonRoute([]any{map[string]any{"id": 11, "username": "jdoe-dev", "name": "Jane Doe", "web_url": srv.URL + "/jdoe-dev"}}))
	srv.Handle("/api/v4/users/11", jsonRoute(map[string]any{"id": 11, "username": "jdoe-dev", "name": "Jane Doe", "github": "jdoe-dev", "linkedin": "jane-doe-1"}))
	srv.Handle("/api/users/jdoe-dev/overview", jsonRoute(map[string]any{"user": "jdoe-dev", "fullname": "Jane Doe", "type": "user"}))
	srv.Handle("/api/users/jdoe-dev/socials", jsonRoute(map[string]any{"user": "jdoe-dev", "socialHandles": map[string]any{"github": "jdoe-dev", "twitter": "jdoe"}}))
	srv.Handle("/api/v1/users/jdoe-dev", jsonRoute(map[string]any{"login": "jdoe-dev", "full_name": "Jane Doe", "email": "jdoe-dev@noreply.codeberg.org", "html_url": srv.URL + "/jdoe-dev"}))
	srv.Handle("/api/v1/orgs/jdoe-dev", errRoute(404, `{"message":"not found"}`))
	acct := seed(t, env, KAccount, "github", "jdoe-dev", "jdoe-dev", nil)
	p := seed(t, env, KPerson, "", "jane doe", "Jane Doe", map[string]any{"first": "jane", "last": "doe"})
	_ = env.Store.AddEdge(p.ID, acct.ID, "same_as")
	if err := runOn(t, env, OtherForges{}, acct); err != nil {
		t.Fatal(err)
	}
	for _, plat := range []string{"gitlab", "huggingface"} {
		a := entity(t, env, KAccount, plat, "jdoe-dev")
		ms, _ := env.Store.Matches(p.ID, a.ID)
		found := false
		for _, m := range ms {
			found = found || (m.Feature == "links_to_confirmed_account" && m.Points == MLinkBack)
		}
		if !found || str(a.Data, "github") != "jdoe-dev" {
			t.Errorf("%s: no link-back match: %+v %v", plat, ms, a.Data)
		}
	}
	if cb := entity(t, env, KAccount, "codeberg", "jdoe-dev"); str(cb.Data, "url") != srv.URL+"/jdoe-dev" {
		t.Errorf("codeberg account %v", cb.Data)
	}
	if fp, err := codebergUser(context.Background(), env, "jdoe-dev", func(string) {}); err != nil || fp == nil || fp.email != "" {
		t.Errorf("codeberg noreply placeholder kept as an email: %+v %v", fp, err)
	}
	for _, h := range srv.Hits() {
		if strings.HasPrefix(h.Path, "/api/v4/") {
			if h.Header.Get("Private-Token") != "" || h.Header.Get("Authorization") != "Bearer glpat-test" {
				t.Errorf("GitLab auth headers on %s: %v", h.Path, h.Header)
			}
		} else if h.Header.Get("Authorization") != "" {
			t.Errorf("token sent to %s", h.Path)
		}
	}
	// A Codeberg name that is an org is not a person's account.
	srv.Handle("/api/v1/users/acmecorp", jsonRoute(map[string]any{"login": "acmecorp"}))
	srv.Handle("/api/v1/orgs/acmecorp", jsonRoute(map[string]any{"name": "acmecorp"}))
	fp, err := codebergUser(context.Background(), env, "acmecorp", func(string) {})
	if err != nil || fp != nil {
		t.Errorf("codeberg org taken for a user: %+v %v", fp, err)
	}
}

// ---- links --------------------------------------------------------------------

func TestClassifyForgeLinks(t *testing.T) {
	cases := map[string]Link{
		"https://gitlab.com/groups/acme-group":          {"org", "gitlab", "acme-group"},
		"https://gitlab.com/groups/Acme-Group/sub/team": {"org", "gitlab", "acme-group"},
		"https://gitlab.com/acme/project":               {"org", "gitlab", "acme"},
		"https://codeberg.org/Acme":                     {"org", "codeberg", "acme"},
		"https://codeberg.org/acme/repo":                {"org", "codeberg", "acme"},
		"https://bitbucket.org/acme-ws/":                {"org", "bitbucket", "acme-ws"},
		"https://huggingface.co/Acme-AI":                {"org", "huggingface", "acme-ai"},
		"https://www.npmjs.com/~jdoe":                   {"account", "npm", "jdoe"},
		"https://www.npmjs.com/org/acme":                {"org", "npm", "acme"},
		"https://pypi.org/user/JDoe/":                   {"account", "pypi", "jdoe"},
		"https://pypi.org/org/acme/":                    {"org", "pypi", "acme"},
	}
	for in, want := range cases {
		if got, ok := ClassifyLink(in); !ok || got != want {
			t.Errorf("ClassifyLink(%q) = %+v,%v want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"https://gitlab.com/groups", "https://gitlab.com/explore/projects", "https://gitlab.com/users/sign_in",
		"https://gitlab.com/-/ide", "https://gitlab.com/dashboard", "https://gitlab.com/help",
		"https://huggingface.co/papers/1234", "https://huggingface.co/organizations/x", "https://huggingface.co/docs",
		"https://codeberg.org/explore/repos", "https://codeberg.org/user/login",
		"https://bitbucket.org/account/signin", "https://bitbucket.org/product", "https://www.npmjs.com/~", "https://pypi.org/user/", "https://pypi.org/project/acme/", "https://pypi.org/org/",
		"https://gitlab.com/%2e%2e", "https://codeberg.org/./x", "https://huggingface.co/..", "https://gitlab.com/groups/..",
	} {
		if l, ok := ClassifyLink(in); ok {
			t.Errorf("ClassifyLink(%q) should be ignored, got %+v", in, l)
		}
	}
	profiles := map[string][2]string{
		"https://codeberg.org/jdoe":   {"codeberg", "jdoe"},
		"https://bitbucket.org/jdoe/": {"bitbucket", "jdoe"},
		"https://gitlab.com/jdoe":     {"gitlab", "jdoe"},
	}
	for in, want := range profiles {
		if p, h, ok := ProfileLink(in); !ok || p != want[0] || h != want[1] {
			t.Errorf("ProfileLink(%q) = %s %s %v", in, p, h, ok)
		}
	}
	for _, in := range []string{"https://gitlab.com/explore", "https://codeberg.org/explore", "https://bitbucket.org/dashboard"} {
		if p, h, ok := ProfileLink(in); ok {
			t.Errorf("ProfileLink(%q) = %s %s", in, p, h)
		}
	}
}

// The homepage turns an npm ~user link into an account, not an org.
func TestHomepageNpmUserIsAccount(t *testing.T) {
	env := testEnv(t)
	d := seed(t, env, KDomain, "", "acme.com", "acme.com", map[string]any{"seed": true})
	out := engine.NewOut(env, "homepage", d)
	if err := extractLinks(env, out, "https://acme.com/", `<a href="https://www.npmjs.com/~jdoe">npm</a> <a href="https://gitlab.com/groups/acme">gl</a>`); err != nil {
		t.Fatal(err)
	}
	if id, _ := env.Store.Lookup(KAccount, "npm", "jdoe"); id == 0 {
		t.Error("npm ~user is not an account")
	}
	if id, _ := env.Store.Lookup(KOrg, "npm", "jdoe"); id != 0 {
		t.Error("npm ~user recorded as an org")
	}
	if o := entity(t, env, KOrg, "gitlab", "acme"); o.Points != PtsLinkedFromSite {
		t.Errorf("gitlab group link points %g", o.Points)
	}
}

func TestForgeURL(t *testing.T) {
	base := "https://gitlab.com"
	ok := []string{"https://gitlab.com/Acme/Tool.git", "https://GITLAB.com/acme/tool.git", "https://gitlab.com/acme/tool.git/"}
	for _, u := range ok {
		if _, good := forgeURL(u, base, "/acme/tool.git"); !good {
			t.Errorf("refused %q", u)
		}
	}
	bad := []string{"", "http://gitlab.com/acme/tool.git", "https://evil.example/acme/tool.git", "https://u:p@gitlab.com/acme/tool.git",
		"https://gitlab.com/acme/tool.git?x=1", "https://gitlab.com/acme/other.git", "https://gitlab.com:8443/acme/tool.git",
		"https://gitlab.com.evil.example/acme/tool.git", "https://gitlab.com/acme/tool.git#frag", "ssh://git@gitlab.com/acme/tool.git"}
	for _, u := range bad {
		if got, good := forgeURL(u, base, "/acme/tool.git"); good {
			t.Errorf("accepted %q as %q", u, got)
		}
	}
}

func FuzzForgeURL(f *testing.F) {
	for _, s := range []string{"https://gitlab.com/acme/tool.git", "https://u:p@gitlab.com/acme/tool.git", "https://evil/acme/tool.git", "%zz", "https://gitlab.com/acme/tool.git?a#b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, ok := forgeURL(raw, "https://gitlab.com", "/acme/tool.git")
		if !ok {
			return
		}
		if clean, had := StripUserinfo(u); had || clean != u {
			t.Fatalf("accepted URL with userinfo: %q", u)
		}
		if h := hostOfURL(u); h != "gitlab.com" || !strings.HasPrefix(u, "https://") {
			t.Fatalf("accepted %q on host %q", u, h)
		}
	})
}

func FuzzClassifyForgeLink(f *testing.F) {
	for _, s := range []string{"https://gitlab.com/groups/a/b", "https://www.npmjs.com/~x", "https://codeberg.org/a", "https://bitbucket.org/a/",
		"https://huggingface.co/a", "https://gitlab.com/groups", "https://gitlab.com/%2e%2e",
		"//gitlAB.Com/ #", "https://www.npmjs.com/org/%20", "https://www.npmjs.com/~%09", "https://pypi.org/user/%20/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		forgePlatforms := map[string]bool{"gitlab": true, "codeberg": true, "bitbucket": true, "huggingface": true, "npm": true, "pypi": true}
		if l, ok := ClassifyLink(raw); ok && forgePlatforms[l.Platform] {
			if l.Handle == "" || strings.Contains(l.Handle, "/") {
				t.Fatalf("ClassifyLink(%q) handle %q", raw, l.Handle)
			}
			if l.Kind != "org" && l.Kind != "social" && l.Kind != "account" {
				t.Fatalf("kind %q", l.Kind)
			}
		}
		if _, h, ok := ProfileLink(raw); ok && h == "" {
			t.Fatalf("ProfileLink(%q) empty handle", raw)
		}
	})
}
