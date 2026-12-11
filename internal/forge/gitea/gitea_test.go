package gitea

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/forge/forgetest"
)

var ctx = context.Background()

func setup(t *testing.T) (*forgetest.Server, *Client) {
	t.Helper()
	srv := forgetest.New(t).Rewrite("https://codeberg.org")
	c, err := New(forgetest.Fetch(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

func jsonRoute(body string) forgetest.Route {
	return forgetest.Route{Header: forgetest.JSON(), Body: []byte(body)}
}

func TestOrgSample(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/api/v1/orgs/forgejo", forgetest.Replay(t, "cb_org.json", "cb_org.h"))
	srv.Handle("/api/v1/orgs/does-not-exist-zz9q", forgetest.Route{Status: 404, Header: forgetest.JSON(), Body: forgetest.Read(t, "cb_404.json")})
	o, err := c.Org(ctx, "forgejo")
	if err != nil {
		t.Fatal(err)
	}
	if o.ID != 70422 || o.Login() != "forgejo" || o.FullName != "Forgejo" || o.Website != "https://forgejo.org" || o.Email != "" || o.Visibility != "public" || o.Created == "" || o.Description == "" {
		t.Errorf("org = %+v", o)
	}
	if r, ok := c.Rate(); !ok || r.Remaining != 1995 {
		t.Errorf("rate = %+v %v", r, ok)
	}
	_, err = c.Org(ctx, "does-not-exist-zz9q")
	if !errors.Is(err, forge.ErrNotFound) || !strings.Contains(err.Error(), "user redirect does not exist") {
		t.Errorf("missing org: %v", err)
	}
	for _, h := range srv.Hits() {
		if h.Header.Get("Authorization") != "" {
			t.Error("gitea client sent Authorization")
		}
	}
}

// Gogs sends only "username" for an org.
func TestOrgGogsShape(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/api/v1/orgs/acme", jsonRoute(`{"id":1,"username":"acme","full_name":"Acme","website":"https://example.com"}`))
	srv.Handle("/api/v1/orgs/blank", jsonRoute(`{"id":1}`))
	o, err := c.Org(ctx, "acme")
	if err != nil || o.Login() != "acme" {
		t.Fatalf("org = %+v %v", o, err)
	}
	if _, err := c.Org(ctx, "blank"); !errors.Is(err, forge.ErrBadResponse) {
		t.Errorf("nameless org: %v", err)
	}
}

func TestUsers(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/api/v1/users/example-user", forgetest.Replay(t, "cb_user.json", ""))
	srv.Handle("/api/v1/users/forgejo", forgetest.Replay(t, "cb_user_org.json", ""))
	u, err := c.User(ctx, "example-user")
	if err != nil || u.ID != 23304 || u.Name() != "example-user" || u.FullName != "Example Name" || u.Email != "example-user@noreply.codeberg.org" || u.HTMLURL != srv.URL+"/example-user" || u.Website != "example" || u.Created == "" {
		t.Fatalf("user = %+v %v", u, err)
	}
	// /users answers for an org too, with no type field.
	u, err = c.User(ctx, "forgejo")
	if err != nil || u.Name() != "forgejo" || u.Website != "https://forgejo.org" {
		t.Fatalf("org via users = %+v %v", u, err)
	}
	if _, err := c.User(ctx, ".."); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("dot name: %v", err)
	}
}

// The sample's Link and x-total-count say 20 repos in pages of 2. The client
// asks for 50 a page, so the next URL is built on its own request URL.
func TestOrgReposSamplePaging(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/api/v1/orgs/forgejo/repos?page=1", forgetest.Replay(t, "cb_org_repos.json", "cb_org_repos.h"))
	srv.Handle("/api/v1/orgs/forgejo/repos?page=2", forgetest.Route{Header: forgetest.JSON("X-Total-Count", "3"), Body: forgetest.Read(t, "cb_forks.json")})
	repos, l, err := c.OrgRepos(ctx, "forgejo")
	if err != nil || len(repos) != 3 || l.Pages != 2 || l.Truncated {
		t.Fatalf("repos=%d listing=%+v err=%v", len(repos), l, err)
	}
	r := repos[1]
	if r.ID != 73144 || r.FullName != "forgejo/forgejo" || r.Owner.Login != "forgejo" || r.Owner.Website != "https://forgejo.org" || r.SizeKiB != 350453 ||
		r.DefaultBranch != "forgejo" || r.CloneURL != srv.URL+"/forgejo/forgejo.git" || r.HTMLURL != srv.URL+"/forgejo/forgejo" ||
		r.WikiCloneURL != srv.URL+"/forgejo/forgejo.wiki.git" || r.HasWiki || r.Empty || r.Archived || r.Fork || r.Parent != nil ||
		r.Mirror || r.OriginalURL != "https://github.com/go-gitea/gitea" || r.CreatedAt == "" || r.UpdatedAt == "" || r.HasWikiContents != nil {
		t.Errorf("repo = %+v", r)
	}
	if !repos[0].Archived {
		t.Error("archived flag lost")
	}
	f := repos[2]
	if !f.Fork || f.Parent == nil || f.Parent.FullName != "forgejo/forgejo" || f.Parent.CloneURL != srv.URL+"/forgejo/forgejo.git" || f.SizeKiB != 331648 || !f.HasWiki {
		t.Errorf("fork = %+v parent %+v", f, f.Parent)
	}
	for i, h := range srv.Hits() {
		if h.Query.Get("limit") != "50" || h.Query.Get("page") != strconv.Itoa(i+1) {
			t.Errorf("hit %d query %v", i, h.Query)
		}
	}
}

func TestStopRule(t *testing.T) {
	srv, c := setup(t)
	full := func(n int, from int) string {
		var b strings.Builder
		b.WriteString("[")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"id":` + strconv.Itoa(from+i) + `,"full_name":"o/r` + strconv.Itoa(from+i) + `"}`)
		}
		b.WriteString("]")
		return b.String()
	}
	// total reached on the first page: no second request
	srv.Handle("/api/v1/users/total/repos", forgetest.Route{Header: forgetest.JSON("X-Total-Count", "2"), Body: []byte(full(2, 0))})
	// no total, short page, no Link: last page
	srv.Handle("/api/v1/users/short/repos", jsonRoute(full(3, 0)))
	// no total, full pages, then an empty page
	srv.Handle("/api/v1/users/fullp/repos?page=1", jsonRoute(full(PageLimit, 0)))
	srv.Handle("/api/v1/users/fullp/repos?page=2", jsonRoute(`[]`))
	// a server that ignores page and repeats itself
	srv.Handle("/api/v1/users/same/repos", forgetest.Route{Header: forgetest.JSON("X-Total-Count", "500"), Body: []byte(full(PageLimit, 0))})
	// a server capping limit below what we asked: total decides
	srv.Handle("/api/v1/users/capped/repos?page=1", forgetest.Route{Header: forgetest.JSON("X-Total-Count", "35"), Body: []byte(full(30, 0))})
	srv.Handle("/api/v1/users/capped/repos?page=2", forgetest.Route{Header: forgetest.JSON("X-Total-Count", "35"), Body: []byte(full(5, 30))})
	cases := []struct {
		user      string
		items     int
		pages     int
		truncated bool
	}{
		{"total", 2, 1, false},
		{"short", 3, 1, false},
		{"fullp", PageLimit, 2, false},
		{"same", PageLimit, 2, true},
		{"capped", 35, 2, false},
	}
	for _, tc := range cases {
		repos, l, err := c.UserRepos(ctx, tc.user)
		if err != nil || len(repos) != tc.items || l.Pages != tc.pages || l.Truncated != tc.truncated {
			t.Errorf("%s: repos=%d listing=%+v err=%v", tc.user, len(repos), l, err)
		}
	}
}

func TestRepoKeySkipped(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/api/v1/orgs/o/repos", jsonRoute(`[{"full_name":"o/a"},{"full_name":"o/b/c"},{"full_name":""},{"full_name":"/x"}]`))
	repos, l, err := c.OrgRepos(ctx, "o")
	if err != nil || len(repos) != 1 || l.Skipped != 3 {
		t.Fatalf("repos=%v listing=%+v err=%v", repos, l, err)
	}
}

func TestMembersFeedSearchSettings(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/api/v1/orgs/forgejo/public_members", forgetest.Replay(t, "cb_org_members.json", ""))
	srv.Handle("/api/v1/users/example-user/activities/feeds", forgetest.Replay(t, "cb_user_feed.json", ""))
	srv.Handle("/api/v1/users/search", forgetest.Replay(t, "cb_users_search.json", ""))
	srv.Handle("/api/v1/users/search?q=bad", jsonRoute(`{"ok":false,"data":[]}`))
	srv.Handle("/api/v1/settings/api", forgetest.Replay(t, "cb_settings_api.json", ""))
	ms, _, err := c.OrgPublicMembers(ctx, "forgejo")
	if err != nil || len(ms) != 2 || ms[0].Name() != "example-user" || ms[1].Email != "example-user-2@noreply.codeberg.org" {
		t.Errorf("members = %+v %v", ms, err)
	}
	feed, _, err := c.UserFeed(ctx, "example-user", true)
	if err != nil || len(feed) != 3 || feed[0].OpType != "close_issue" || feed[0].ActUser.Login != "example-user-3" ||
		feed[0].Repo.FullName != "forgejo-contrib/forgejo-cli" || feed[0].Created == "" || !strings.Contains(feed[1].Content, "802") {
		t.Errorf("feed = %+v %v", feed, err)
	}
	if q := srv.Hits()[1].Query; q.Get("only-performed-by") != "true" {
		t.Errorf("feed query %v", q)
	}
	us, _, err := c.SearchUsers(ctx, "forgejo")
	if err != nil || len(us) != 2 || us[0].Name() != "example-user-4" {
		t.Errorf("search = %+v %v", us, err)
	}
	if _, _, err := c.SearchUsers(ctx, "bad"); !errors.Is(err, forge.ErrBadResponse) {
		t.Errorf("ok=false: %v", err)
	}
	if _, _, err := c.SearchUsers(ctx, ""); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("empty term: %v", err)
	}
	s, err := c.Settings(ctx)
	if err != nil || s.MaxResponseItems != 50 || s.DefaultPagingNum != 30 {
		t.Errorf("settings = %+v %v", s, err)
	}
}

func TestErrors(t *testing.T) {
	srv := forgetest.New(t)
	signIn := `<!DOCTYPE html><html><head><title>Sign In - Gitea</title></head><body><form action="/user/login" method="post"><input name="password" type="password"></form></body></html>`
	srv.Handle("/api/v1/users/search", forgetest.Route{Status: 429, Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, Body: forgetest.Read(t, "cb_429_body.txt")})
	srv.Handle("/api/v1/users/x/orgs", forgetest.Route{Status: 401, Header: forgetest.JSON(), Body: []byte(`{"message":"token is required","url":"https://codeberg.org/api/swagger"}`)})
	srv.Handle("/api/v1/orgs/locked", forgetest.Route{Status: 403, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(signIn)})
	srv.Handle("/api/v1/orgs/html200", forgetest.Route{Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(signIn)})
	srv.Handle("/api/v1/orgs/empty", forgetest.Route{Header: forgetest.JSON()})
	c, err := New(forgetest.Plain{}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.SearchUsers(ctx, "x")
	if !errors.Is(err, forge.ErrRateLimited) || forge.RetryAfterOf(err) != 0 || !strings.Contains(err.Error(), "Search and filtering") {
		t.Errorf("load shed: %v", err)
	}
	if _, err := c.Get(ctx, c.api("/users/x/orgs", nil)); !errors.Is(err, forge.ErrAuth) {
		t.Errorf("token required: %v", err)
	}
	if _, err := c.Org(ctx, "locked"); !errors.Is(err, forge.ErrAuth) {
		t.Errorf("403 sign-in: %v", err)
	}
	if _, err := c.Org(ctx, "html200"); !errors.Is(err, forge.ErrAuth) || !errors.Is(err, forge.ErrBadResponse) {
		t.Errorf("200 sign-in page: %v", err)
	}
	if _, err := c.Org(ctx, "empty"); !errors.Is(err, forge.ErrBadResponse) {
		t.Errorf("empty body: %v", err)
	}
}

// A self-hosted instance under a path prefix keeps the prefix, and a name
// with a space or upper case is escaped as one segment.
func TestSelfHostedPrefixAndEscaping(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/git/api/v1/orgs/My%20Org/repos", jsonRoute(`[{"full_name":"My Org/Repo.Name"}]`))
	c, err := New(forgetest.Fetch(), srv.URL+"/git/")
	if err != nil {
		t.Fatal(err)
	}
	repos, _, err := c.OrgRepos(ctx, "My Org")
	if err != nil || len(repos) != 1 || repos[0].FullName != "My Org/Repo.Name" {
		t.Fatalf("repos=%v err=%v", repos, err)
	}
	// "/" is not part of an owner name, so it is refused rather than escaped
	if _, _, err := c.OrgRepos(ctx, "a/b"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("slash in name: %v", err)
	}
	if n := len(srv.Hits()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

func readSample(f *testing.F, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// FuzzRepoPage fuzzes the array page decoder and the stop rule. The next URL
// must stay on the page host and move the page forward.
func FuzzRepoPage(f *testing.F) {
	f.Add(readSample(f, "cb_org_repos.json"), "20")
	f.Add(readSample(f, "cb_forks.json"), "")
	f.Add([]byte(`[{"full_name":"a/b","parent":null,"has_wiki_contents":true}]`), "x")
	base, _ := url.Parse("https://gitea.example/api/v1/orgs/o/repos?limit=50&page=3")
	f.Fuzz(func(t *testing.T, body []byte, total string) {
		p := &forge.Page{URL: base, Header: http.Header{"X-Total-Count": {total}}, Body: body, Seen: 100}
		items, next, err := arrayPage[Repo](p)
		if err != nil {
			return
		}
		if next == "" {
			return
		}
		u, err := url.Parse(next)
		if err != nil || u.Host != base.Host || u.Query().Get("page") != "4" || len(items) == 0 {
			t.Fatalf("next %q from %d items", next, len(items))
		}
	})
}

// FuzzSearchPage fuzzes the {"ok":..,"data":[..]} envelope decoder.
func FuzzSearchPage(f *testing.F) {
	f.Add(readSample(f, "cb_users_search.json"))
	f.Add([]byte(`{"ok":false,"data":null}`))
	base, _ := url.Parse("https://gitea.example/api/v1/users/search?limit=50&page=1&q=x")
	f.Fuzz(func(t *testing.T, body []byte) {
		items, next, err := envelopePage[User](&forge.Page{URL: base, Header: http.Header{}, Body: body})
		if err != nil {
			return
		}
		if next != "" {
			u, err := url.Parse(next)
			if err != nil || u.Host != base.Host || len(items) == 0 {
				t.Fatalf("next %q", next)
			}
		}
	})
}
