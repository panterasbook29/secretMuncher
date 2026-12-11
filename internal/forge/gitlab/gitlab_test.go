package gitlab

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/forge/forgetest"
)

var ctx = context.Background()

func setup(t *testing.T, token string) (*forgetest.Server, *Client) {
	t.Helper()
	srv := forgetest.New(t).Rewrite("https://gitlab.com")
	c, err := New(forgetest.Fetch(), srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

func sample(t *testing.T, body, header string) forgetest.Route {
	return forgetest.Replay(t, body, header)
}

func lastPage(body string) forgetest.Route {
	return forgetest.Route{Header: forgetest.JSON("X-Next-Page", "", "X-Page", "2"), Body: []byte(body)}
}

func TestSearchGroupsOffsetPaging(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups?search=inkscape&page=2", lastPage(`[{"id":1,"full_path":"inkscape-extra","web_url":"https://gitlab.com/groups/inkscape-extra"}]`))
	srv.Handle("/api/v4/groups?search=inkscape", sample(t, "gl_groups_top2.json", "gl_groups_top2.h"))
	groups, l, err := c.SearchGroups(ctx, "inkscape", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 4 || l.Pages != 2 || l.Truncated {
		t.Fatalf("groups=%d listing=%+v", len(groups), l)
	}
	g := groups[0]
	if g.ID != 470642 || g.FullPath != "inkscape" || g.ParentID != nil || g.WebURL != srv.URL+"/groups/inkscape" || g.Visibility != "public" || g.CreatedAt == "" || !strings.Contains(g.Description, "Draw freely") {
		t.Errorf("group = %+v", g)
	}
	hits := srv.Hits()
	for _, h := range hits {
		if h.Query.Get("per_page") != "100" || h.Query.Get("top_level_only") != "true" || h.Query.Get("search") != "inkscape" {
			t.Errorf("query %v", h.Query)
		}
		if h.Header.Get("Authorization") != "" {
			t.Error("anonymous client sent Authorization")
		}
	}
	if hits[1].Query.Get("page") != "2" {
		t.Errorf("second page query %v", hits[1].Query)
	}
}

// x-next-page is preferred over Link, so offset paging works even when the
// Link header names another host (a misconfigured external_url).
func TestOffsetPagingIgnoresForeignLink(t *testing.T) {
	srv := forgetest.New(t) // no rewrite: Link points at the real gitlab.com
	c, _ := New(forgetest.Fetch(), srv.URL, "")
	srv.Handle("/api/v4/groups/inkscape/projects?page=2", lastPage(`[{"id":9,"path_with_namespace":"inkscape/sub/x"}]`))
	srv.Handle("/api/v4/groups/inkscape/projects", sample(t, "gl_group_projects.json", "gl_group_projects.h"))
	ps, l, err := c.GroupProjects(ctx, "inkscape")
	if err != nil || len(ps) != 3 || l.Truncated {
		t.Fatalf("projects=%d listing=%+v err=%v", len(ps), l, err)
	}
	for _, h := range srv.Hits() {
		q := h.Query
		if q.Get("include_subgroups") != "true" || q.Get("with_shared") != "false" || q.Get("order_by") != "id" || q.Get("sort") != "asc" {
			t.Errorf("query %v", q)
		}
	}
}

// Keyset paging has only Link rel="next". A Link to the real gitlab.com from a
// test server is another origin and must not be followed.
func TestKeysetPaging(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups?search=k", forgetest.Route{Header: forgetest.JSON("Link", `<https://gitlab.com/api/v4/groups?search=k&cursor=abc>; rel="next"`), Body: []byte(`[{"id":1,"full_path":"k1"}]`)})
	srv.Handle("/api/v4/groups?search=k&cursor=abc", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`[{"id":2,"full_path":"k2"}]`)})
	gs, l, err := c.SearchGroups(ctx, "k", false)
	if err != nil || len(gs) != 2 || l.Pages != 2 {
		t.Fatalf("groups=%v listing=%+v err=%v", gs, l, err)
	}

	foreign := forgetest.New(t)
	fc, _ := New(forgetest.Fetch(), foreign.URL, "synthetic-token")
	foreign.Handle("/api/v4/groups?search=k", forgetest.Route{Header: forgetest.JSON("Link", `<https://gitlab.com/api/v4/groups?search=k&cursor=abc>; rel="next"`), Body: []byte(`[{"id":1,"full_path":"k1"}]`)})
	gs, l, err = fc.SearchGroups(ctx, "k", false)
	if err != nil || len(gs) != 1 || !l.Truncated || !strings.Contains(l.Reason, "refused") {
		t.Fatalf("foreign next: groups=%v listing=%+v err=%v", gs, l, err)
	}
}

// An empty x-next-page ends offset paging even when Link still names a next
// page, and a next page that does not move forward is not followed.
func TestXNextPageRules(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups?search=last", forgetest.Route{Header: forgetest.JSON("X-Next-Page", "", "Link", `<https://gitlab.com/api/v4/groups?search=last&page=2>; rel="next"`), Body: []byte(`[{"id":1,"full_path":"a"}]`)})
	srv.Handle("/api/v4/groups?search=back&page=2", forgetest.Route{Header: forgetest.JSON("X-Next-Page", "1"), Body: []byte(`[{"id":2,"full_path":"b"}]`)})
	srv.Handle("/api/v4/groups?search=back", forgetest.Route{Header: forgetest.JSON("X-Next-Page", "2"), Body: []byte(`[{"id":1,"full_path":"a"}]`)})
	srv.Handle("/api/v4/groups?search=junk", forgetest.Route{Header: forgetest.JSON("X-Next-Page", "two"), Body: []byte(`[{"id":1,"full_path":"a"}]`)})
	// A next page that does not move forward may hide later pages: the
	// listing says so. A clean last page does not.
	for term, want := range map[string]struct {
		pages     int
		truncated bool
	}{"last": {1, false}, "back": {2, true}, "junk": {1, true}} {
		gs, l, err := c.SearchGroups(ctx, term, true)
		if err != nil || len(gs) != want.pages || l.Pages != want.pages || l.Truncated != want.truncated {
			t.Errorf("%s: groups=%v listing=%+v err=%v", term, gs, l, err)
		}
	}
}

func TestEmptyPageStops(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups?search=none", forgetest.Route{Header: forgetest.JSON("X-Next-Page", "2"), Body: []byte(`[]`)})
	gs, l, err := c.SearchGroups(ctx, "none", true)
	if err != nil || len(gs) != 0 || l.Pages != 1 || l.Truncated {
		t.Fatalf("groups=%v listing=%+v err=%v", gs, l, err)
	}
	if _, _, err := c.SearchGroups(ctx, " ", true); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("empty term: %v", err)
	}
}

func TestSubgroupSearchSample(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups?search=gitlab-org&page=2", lastPage(`[]`))
	srv.Handle("/api/v4/groups?search=gitlab-org", sample(t, "gl_groups_search.json", "gl_groups_search.h"))
	gs, _, err := c.SearchGroups(ctx, "gitlab-org", false)
	if err != nil || len(gs) != 2 {
		t.Fatalf("groups=%v err=%v", gs, err)
	}
	if gs[0].FullPath != "gitlab-org/secure/tests/smtan-subgroup/sast/2959" || gs[0].ParentID == nil || *gs[0].ParentID != 97101796 {
		t.Errorf("subgroup = %+v", gs[0])
	}
	if r, ok := c.Rate(); !ok || r.Remaining != 499 {
		t.Errorf("rate = %+v %v", r, ok)
	}
}

func TestGroupsServerError(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/api/v4/groups", sample(t, "gl_groups_500.json", "gl_groups_500.h"))
	c, _ := New(forgetest.Plain{}, srv.URL, "")
	_, _, err := c.SearchGroups(ctx, "gitlab", true)
	var fe *forge.Error
	if !errors.As(err, &fe) || fe.Status != 500 || fe.Kind != nil || fe.Message != "500 Internal Server Error" {
		t.Fatalf("err = %v", err)
	}
}

func TestGroup(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups/gitlab-org", sample(t, "gl_group.json", "gl_group.h"))
	srv.Handle("/api/v4/groups/Grp.Name%2FSub%20Group", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`{"id":5,"full_path":"Grp.Name/Sub Group","allowed_email_domains_list":"Example.com, example.org"}`)})
	srv.Handle("/api/v4/groups/arr", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`{"id":6,"full_path":"arr","allowed_email_domains_list":["example.com"]}`)})
	srv.Handle("/api/v4/groups/missing", forgetest.Route{Status: 404, Header: forgetest.JSON(), Body: []byte(`{"message":"404 Group Not Found"}`)})
	g, err := c.Group(ctx, "gitlab-org")
	if err != nil {
		t.Fatal(err)
	}
	if g.ID != 9970 || g.Name != "GitLab.org" || g.FullName != "GitLab.org" || g.WebURL != srv.URL+"/groups/gitlab-org" || g.WikiAccess != "private" || g.AllowedEmailDomains != nil || g.MarkedForDeletionOn != nil || g.Description == "" {
		t.Errorf("group = %+v", g)
	}
	if srv.Hits()[0].Query.Get("with_projects") != "false" {
		t.Error("with_projects=false not sent")
	}
	g, err = c.Group(ctx, "Grp.Name/Sub Group")
	if err != nil || strings.Join(g.AllowedEmailDomains, "|") != "example.com|example.org" {
		t.Errorf("escaped group: %+v %v", g, err)
	}
	g, err = c.Group(ctx, "arr")
	if err != nil || len(g.AllowedEmailDomains) != 1 {
		t.Errorf("array domains: %+v %v", g, err)
	}
	if _, err := c.Group(ctx, "missing"); !errors.Is(err, forge.ErrNotFound) || !strings.Contains(err.Error(), "404 Group Not Found") {
		t.Errorf("missing: %v", err)
	}
	if _, err := c.Group(ctx, "a/../b"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("dot segment: %v", err)
	}
}

func TestGroupProjectsSample(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/groups/470642/projects?page=2", lastPage(`[]`))
	srv.Handle("/api/v4/groups/470642/projects", sample(t, "gl_group_projects.json", "gl_group_projects.h"))
	ps, l, err := c.GroupProjects(ctx, "470642")
	if err != nil || len(ps) != 2 || l.Pages != 2 {
		t.Fatalf("projects=%d listing=%+v err=%v", len(ps), l, err)
	}
	p := ps[1]
	if p.ID != 2313989 || p.PathWithNamespace != "inkscape/inkscape-web" || p.Namespace.Kind != "group" || p.Namespace.FullPath != "inkscape" ||
		p.HTTPURLToRepo != srv.URL+"/inkscape/inkscape-web.git" || p.DefaultBranch != "master" || p.WebURL == "" ||
		p.EmptyRepo == nil || *p.EmptyRepo || p.Archived == nil || *p.Archived || p.RepositoryAccess != "enabled" ||
		p.WikiEnabled == nil || !*p.WikiEnabled || p.WikiAccess != "enabled" || p.CreatedAt == "" || p.LastActivityAt == "" || p.Visibility != "public" {
		t.Errorf("project = %+v", p)
	}
	// List responses never carry the fork parent: unknown, not "no fork".
	if p.ForkKnown || p.ForkedFrom != nil {
		t.Errorf("fork state from a list: known=%v parent=%v", p.ForkKnown, p.ForkedFrom)
	}
}

func TestProjectFork(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/projects/89967031", sample(t, "gl_project_fork.json", "gl_project.h"))
	srv.Handle("/api/v4/projects/grp%2Fsub%2FNot.Fork", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`{"id":3,"path_with_namespace":"grp/sub/Not.Fork","forked_from_project":null}`)})
	srv.Handle("/api/v4/projects/grp%2Fplain", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`{"id":4,"path_with_namespace":"grp/plain"}`)})
	p, err := c.Project(ctx, "89967031")
	if err != nil {
		t.Fatal(err)
	}
	if !p.ForkKnown || p.ForkedFrom == nil || p.ForkedFrom.PathWithNamespace != "inkscape/lib2geom" || p.ForkedFrom.ID != 839044 ||
		p.ForkedFrom.HTTPURLToRepo != srv.URL+"/inkscape/lib2geom.git" || p.ForkedFrom.DefaultBranch != "master" {
		t.Errorf("fork = %+v %+v", p, p.ForkedFrom)
	}
	if p.EmptyRepo != nil || p.Archived != nil || p.Namespace.Kind != "user" {
		t.Errorf("null booleans: %+v", p)
	}
	p, err = c.Project(ctx, "grp/sub/Not.Fork")
	if err != nil || !p.ForkKnown || p.ForkedFrom != nil {
		t.Errorf("null parent: %+v %v", p, err)
	}
	// The detail call on a non-fork omits the key (forges/SPEC.md 1.6).
	p, err = c.Project(ctx, "grp/plain")
	if err != nil || p.ForkKnown || p.ForkedFrom != nil {
		t.Errorf("absent parent: %+v %v", p, err)
	}
}

// The forks sample's headers carry x-next-page 2 and a Link whose query
// differs from ours. The walk follows x-next-page on our own URL.
func TestForksSampleHeaders(t *testing.T) {
	srv, c := setup(t, "")
	first := sample(t, "gl_project_fork.json", "gl_forks.h")
	first.Body = []byte(`[{"id":89967031,"path_with_namespace":"example-user-1/lib2geom","namespace":{"kind":"user"}}]`)
	srv.Handle("/api/v4/projects/839044/forks?page=2", lastPage(`[{"id":5,"path_with_namespace":"grp/sub/lib2geom"}]`))
	srv.Handle("/api/v4/projects/839044/forks", first)
	fs, l, err := c.Forks(ctx, "839044")
	if err != nil || len(fs) != 2 || l.Pages != 2 || l.Truncated {
		t.Fatalf("forks=%+v listing=%+v err=%v", fs, l, err)
	}
	if fs[0].PathWithNamespace != "example-user-1/lib2geom" || fs[0].ForkKnown || fs[1].PathWithNamespace != "grp/sub/lib2geom" {
		t.Errorf("forks = %+v", fs)
	}
	if q := srv.Hits()[1].Query; q.Get("per_page") != "100" || q.Get("page") != "2" || q.Get("order_by") != "id" {
		t.Errorf("second page query %v", q)
	}
	if r, ok := c.Rate(); !ok || r.Remaining == 0 {
		t.Errorf("rate from sample headers: %+v %v", r, ok)
	}
	if _, _, err := c.Forks(ctx, "a/../b"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("dot segment: %v", err)
	}
}

func TestUsers(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/users?username=sytses", sample(t, "gl_users_username.json", ""))
	srv.Handle("/api/v4/users?username=nobody", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`[]`)})
	srv.Handle("/api/v4/users?username=other", sample(t, "gl_users_username.json", ""))
	srv.Handle("/api/v4/users/1", forgetest.Route{Status: 403, Header: forgetest.JSON(), Body: forgetest.Read(t, "gl_user_anon.json")})
	srv.Handle("/api/v4/users", forgetest.Route{Status: 403, Header: forgetest.JSON(), Body: forgetest.Read(t, "gl_403_user_search.json")})
	u, err := c.UserByUsername(ctx, "SYTSES")
	if err != nil {
		u, err = c.UserByUsername(ctx, "sytses")
	}
	if err != nil || u.ID != 1 || u.Username != "sytses" || u.Name != "Sid Sijbrandij" || u.State != "active" || u.WebURL != srv.URL+"/sytses" || u.PublicEmail != "" {
		t.Fatalf("user = %+v %v", u, err)
	}
	if _, err := c.UserByUsername(ctx, "nobody"); !errors.Is(err, forge.ErrNotFound) {
		t.Errorf("empty list: %v", err)
	}
	if _, err := c.UserByUsername(ctx, "other"); !errors.Is(err, forge.ErrNotFound) {
		t.Errorf("row for another name: %v", err)
	}
	if _, err := c.User(ctx, 1); !errors.Is(err, forge.ErrAuth) || !strings.Contains(err.Error(), "Not authorized") {
		t.Errorf("anonymous /users/1: %v", err)
	}
	if _, _, err := c.userList(ctx, "", "/projects"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("empty user: %v", err)
	}
}

func TestUserDetailWithToken(t *testing.T) {
	srv, c := setup(t, "synthetic-token")
	srv.Handle("/api/v4/users/7", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`{"id":7,"username":"example-user","name":"Example User","organization":"Example Corp","github":"example-gh","linkedin":"example-li","website_url":"https://example.com"}`)})
	u, err := c.User(ctx, 7)
	if err != nil || u.GitHub != "example-gh" || u.Organization != "Example Corp" || u.Username != "example-user" || u.WebsiteURL == "" {
		t.Fatalf("detail = %+v %v", u, err)
	}
	if !c.Authenticated() {
		t.Error("Authenticated() false with a token")
	}
	for _, h := range srv.Hits() {
		if h.Header.Get("Authorization") != "Bearer synthetic-token" || h.Header.Get("Private-Token") != "" {
			t.Errorf("auth headers %v", h.Header)
		}
	}
}

func TestUserProjectsAndEvents(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/users/sytses/projects", sample(t, "gl_user_projects.json", ""))
	srv.Handle("/api/v4/users/sytses/contributed_projects", sample(t, "gl_group_projects.json", ""))
	srv.Handle("/api/v4/users/1/events", sample(t, "gl_user_events.json", ""))
	ps, l, err := c.UserProjects(ctx, "sytses")
	if err != nil || len(ps) != 2 || l.Pages != 1 {
		t.Fatalf("projects=%v listing=%+v err=%v", ps, l, err)
	}
	if ps[0].PathWithNamespace != "sytses/gitlab" || ps[0].Namespace.Kind != "user" || ps[0].EmptyRepo != nil || ps[0].RepositoryAccess != "" || ps[0].HTTPURLToRepo == "" {
		t.Errorf("user project = %+v", ps[0])
	}
	if q := srv.Hits()[0].Query; q.Get("order_by") != "id" || q.Get("per_page") != "100" {
		t.Errorf("query %v", q)
	}
	cps, _, err := c.ContributedProjects(ctx, "sytses")
	if err != nil || len(cps) != 2 || cps[0].Namespace.Kind != "group" {
		t.Errorf("contributed = %v %v", cps, err)
	}
	evs, _, err := c.UserEvents(ctx, "1")
	if err != nil || len(evs) != 2 || evs[0].ActionName != "joined" || evs[0].ProjectID != 68684327 || evs[0].AuthorUsername != "sytses" || evs[0].CreatedAt == "" || evs[0].PushData != nil {
		t.Errorf("events = %+v %v", evs, err)
	}
}

func TestSnippets(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/v4/snippets/public", forgetest.Route{Status: 401, Header: forgetest.JSON(), Body: []byte(`{"message":"401 Unauthorized"}`)})
	srv.Handle("/api/v4/projects/grp%2Fproj/snippets", forgetest.Route{Header: forgetest.JSON(), Body: []byte(`[{"id":11,"title":"t","file_name":"a.sh","http_url_to_repo":"https://gitlab.com/grp/proj/snippets/11.git","author":{"username":"example-user"}}]`)})
	srv.Handle("/api/v4/users/x/snippets", forgetest.Route{Status: 404, Header: forgetest.JSON(), Body: []byte(`{"error":"404 Not Found"}`)})
	if _, _, err := c.PublicSnippets(ctx); !errors.Is(err, forge.ErrAuth) {
		t.Errorf("public snippets anonymously: %v", err)
	}
	ss, _, err := c.ProjectSnippets(ctx, "grp/proj")
	if err != nil || len(ss) != 1 || ss[0].Author.Username != "example-user" || ss[0].HTTPURLToRepo != srv.URL+"/grp/proj/snippets/11.git" {
		t.Errorf("snippets = %+v %v", ss, err)
	}
	r, err := c.Get(ctx, c.api("/users/x/snippets", nil))
	if !errors.Is(err, forge.ErrNotFound) || r == nil || forge.ServerMessage(r.Body) != "404 Not Found" {
		t.Errorf("unknown route: %v", err)
	}
}

func TestDomainListShapes(t *testing.T) {
	for in, want := range map[string]string{
		`null`:                   "",
		`""`:                     "",
		`"a.com"`:                "a.com",
		`"A.com,b.org"`:          "a.com|b.org",
		`["a.com"," B.org ",""]`: "a.com|b.org",
		`"a.com; b.org  c.net"`:  "a.com|b.org|c.net",
	} {
		var d DomainList
		if err := d.UnmarshalJSON([]byte(in)); err != nil || strings.Join(d, "|") != want {
			t.Errorf("%s -> %v %v", in, d, err)
		}
	}
	var d DomainList
	if err := d.UnmarshalJSON([]byte(`{"x":1}`)); err == nil {
		t.Error("object accepted")
	}
}

// FuzzProjectPage fuzzes the project page decoder with a body and an
// x-next-page value. The next URL is either built on the page URL or comes
// from the Link header, which Collect checks.
func FuzzProjectPage(f *testing.F) {
	for _, s := range []string{"gl_group_projects.json", "gl_user_projects.json", "gl_project_fork.json"} {
		b, err := readSample(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, "2")
	}
	f.Add([]byte(`[{"forked_from_project":null}]`), "")
	f.Add([]byte(`[{"forked_from_project":{"id":"x"}}]`), "x")
	base, _ := url.Parse("https://gitlab.example/api/v4/groups/1/projects?page=1&per_page=100")
	f.Fuzz(func(t *testing.T, body []byte, next string) {
		p := &forge.Page{URL: base, Header: http.Header{"X-Next-Page": {next}}, Body: body}
		items, nx, err := pageOf[Project](p)
		if err != nil {
			return
		}
		if nx != "" {
			u, err := url.Parse(nx)
			if err != nil || u.Host != base.Host {
				t.Fatalf("next %q left the page host", nx)
			}
		}
		for _, it := range items {
			if it.ForkedFrom != nil && !it.ForkKnown {
				t.Fatal("parent without ForkKnown")
			}
		}
	})
}

// FuzzGroupPage fuzzes the group page decoder, including the domain list.
func FuzzGroupPage(f *testing.F) {
	for _, s := range []string{"gl_groups_search.json", "gl_groups_top2.json"} {
		b, err := readSample(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`[{"full_path":"a","allowed_email_domains_list":"x.com,y.com"}]`))
	f.Add([]byte(`[{"full_path":"a","allowed_email_domains_list":["x.com"]}]`))
	base, _ := url.Parse("https://gitlab.example/api/v4/groups?page=1")
	f.Fuzz(func(t *testing.T, body []byte) {
		items, _, err := pageOf[Group](&forge.Page{URL: base, Header: http.Header{}, Body: body})
		if err != nil {
			return
		}
		for _, g := range items {
			for _, d := range g.AllowedEmailDomains {
				if d == "" || d != strings.ToLower(d) {
					t.Fatalf("bad domain %q", d)
				}
			}
		}
	})
}
