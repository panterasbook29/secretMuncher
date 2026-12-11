package bitbucket

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/forge/forgetest"
)

var ctx = context.Background()

func setup(t *testing.T) (*forgetest.Server, *Client) {
	t.Helper()
	srv := forgetest.New(t).Rewrite("https://api.bitbucket.org")
	c, err := New(forgetest.Fetch(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

func jsonRoute(body string) forgetest.Route {
	return forgetest.Route{Header: forgetest.JSON(), Body: []byte(body)}
}

func TestWorkspaceSample(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/2.0/workspaces/atlassian", forgetest.Replay(t, "bb_workspace.json", "bb_ws.h"))
	srv.Handle("/2.0/workspaces/does-not-exist-zz9q", forgetest.Route{Status: 404, Header: forgetest.JSON(), Body: forgetest.Read(t, "bb_404.json")})
	w, err := c.Workspace(ctx, "atlassian")
	if err != nil {
		t.Fatal(err)
	}
	// is_private is about the workspace listing, not the repos.
	if w.Slug != "atlassian" || w.Name != "Atlassian" || w.UUID != "{02b941e3-cfaa-40f9-9a58-cec53e20bdc3}" || !w.IsPrivate || w.Type != "workspace" ||
		w.Links.HTML.Href != "https://bitbucket.org/atlassian/" || w.CreatedOn == "" {
		t.Errorf("workspace = %+v", w)
	}
	_, err = c.Workspace(ctx, "does-not-exist-zz9q")
	if !errors.Is(err, forge.ErrNotFound) || !strings.Contains(err.Error(), "No workspace with identifier") {
		t.Errorf("missing workspace: %v", err)
	}
	for _, h := range srv.Hits() {
		if h.Header.Get("Authorization") != "" {
			t.Error("bitbucket client sent Authorization")
		}
	}
}

// The sample's next is absolute on api.bitbucket.org (rewritten to the test
// server), so the walk follows it as given and never computes page numbers.
func TestWorkspaceReposPaging(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/2.0/repositories/atlassian?page=2&pagelen=2", forgetest.Replay(t, "bb_repo_fork.json", ""))
	srv.Handle("/2.0/repositories/atlassian", forgetest.Replay(t, "bb_repos.json", "bb_repos.h"))
	// page 2 is a bare repo object, not an envelope: undecodable
	repos, l, err := c.WorkspaceRepos(ctx, "atlassian")
	if !errors.Is(err, forge.ErrBadResponse) || len(repos) != 1 || !l.Truncated {
		t.Fatalf("bad page 2: repos=%d listing=%+v err=%v", len(repos), l, err)
	}
	srv, c = setup(t)
	srv.Handle("/2.0/repositories/atlassian?page=2&pagelen=2", jsonRoute(`{"values":[{"full_name":"atlassian/x","slug":"x"}],"pagelen":2,"page":2}`))
	srv.Handle("/2.0/repositories/atlassian", forgetest.Replay(t, "bb_repos.json", "bb_repos.h"))
	repos, l, err = c.WorkspaceRepos(ctx, "atlassian")
	if err != nil || len(repos) != 2 || l.Pages != 2 || l.Truncated {
		t.Fatalf("repos=%d listing=%+v err=%v", len(repos), l, err)
	}
	r := repos[0]
	if r.FullName != "atlassian/atlassian-event" || r.Slug != "atlassian-event" || r.SizeBytes != 2858927 || r.DefaultBranch() != "master" ||
		r.ParentName() != "" || r.CloneHTTPS() != "https://bitbucket.org/atlassian/atlassian-event.git" || r.Links.HTML.Href != "https://bitbucket.org/atlassian/atlassian-event" ||
		r.IsPrivate || r.SCM != "git" || r.HasWiki || r.Owner.Type != "team" || r.Owner.Username != "atlassian" || r.UUID == "" || r.CreatedOn == "" || r.UpdatedOn == "" {
		t.Errorf("repo = %+v", r)
	}
	first := srv.Hits()[0].Query
	if first.Get("pagelen") != "100" || !strings.HasPrefix(first.Get("fields"), "next,") || !strings.Contains(first.Get("fields"), "values.parent.full_name") {
		t.Errorf("first query %v", first)
	}
}

func TestNextChecks(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/2.0/repositories/foreign", jsonRoute(`{"values":[{"full_name":"foreign/a"}],"next":"https://evil.example/2.0/repositories/foreign?page=2"}`))
	srv.Handle("/2.0/repositories/loop", jsonRoute(`{"values":[{"full_name":"loop/a"}],"next":"https://api.bitbucket.org/2.0/repositories/loop?page=2"}`))
	srv.Handle("/2.0/repositories/loop?page=2", jsonRoute(`{"values":[{"full_name":"loop/b"}],"next":"https://api.bitbucket.org/2.0/repositories/loop?page=2"}`))
	srv.Handle("/2.0/repositories/emptynext", jsonRoute(`{"values":[],"next":"https://api.bitbucket.org/2.0/repositories/emptynext?page=2"}`))
	srv.Handle("/2.0/repositories/novalues", jsonRoute(`{"type":"error","error":{"message":"odd"}}`))
	srv.Handle("/2.0/repositories/rel", jsonRoute(`{"values":[{"full_name":"rel/a"}],"next":"rel?page=2"}`))
	srv.Handle("/2.0/repositories/rel?page=2", jsonRoute(`{"values":[{"full_name":"rel/b"},{"full_name":"bad"}]}`))
	cases := []struct {
		ws        string
		items     int
		truncated bool
		err       error
	}{
		{"foreign", 1, true, nil},
		{"loop", 2, true, nil},
		{"emptynext", 0, false, nil},
		{"novalues", 0, false, forge.ErrBadResponse},
		{"rel", 2, false, nil},
	}
	for _, tc := range cases {
		repos, l, err := c.WorkspaceRepos(ctx, tc.ws)
		if !errors.Is(err, tc.err) || (tc.err == nil && err != nil) || len(repos) != tc.items || l.Truncated != tc.truncated {
			t.Errorf("%s: repos=%v listing=%+v err=%v", tc.ws, repos, l, err)
		}
	}
	for _, h := range srv.Hits() {
		if strings.Contains(h.Path, "evil") {
			t.Fatal("followed a foreign next")
		}
	}
}

func TestRepoForksCommitsUser(t *testing.T) {
	srv, c := setup(t)
	srv.Handle("/2.0/repositories/atlassian/atlassian-pocketknife-dynamic-modules", forgetest.Replay(t, "bb_repo_fork.json", ""))
	srv.Handle("/2.0/repositories/atlassian/atlassian-pocketknife-dynamic-modules/forks", forgetest.Replay(t, "bb_forks.json", ""))
	srv.Handle("/2.0/repositories/atlassian/atlassian-pocketknife-dynamic-modules/commits/master", forgetest.Replay(t, "bb_commits.json", ""))
	srv.Handle("/2.0/repositories/atlassian/atlassian-pocketknife-dynamic-modules/commits/master?page=2", jsonRoute(`{"values":[],"pagelen":1}`))
	srv.Handle("/2.0/users/%7B9196eaf9-6f9d-404f-a451-5bc9bb347ca9%7D", forgetest.Replay(t, "bb_user.json", ""))
	r, err := c.Repo(ctx, "atlassian", "atlassian-pocketknife-dynamic-modules")
	if err != nil || r.ParentName() != "atlassian/atlassian-pocketknife" || r.SizeBytes != 1968360 || r.CloneHTTPS() != "https://bitbucket.org/atlassian/atlassian-pocketknife-dynamic-modules.git" || r.DefaultBranch() != "master" {
		t.Fatalf("fork = %+v %v", r, err)
	}
	forks, l, err := c.Forks(ctx, "atlassian", "atlassian-pocketknife-dynamic-modules")
	if err != nil || len(forks) != 0 || l.Pages != 1 {
		t.Errorf("forks = %v %+v %v", forks, l, err)
	}
	cs, l, err := c.Commits(ctx, "atlassian", "atlassian-pocketknife-dynamic-modules", "master")
	if err != nil || len(cs) != 1 || l.Pages != 2 {
		t.Fatalf("commits = %+v %+v %v", cs, l, err)
	}
	cm := cs[0]
	if cm.Hash != "8f9194b2647b74df9704262b27013ce7b0441a5e" || cm.Author.Raw != "dc-core-bot <dc-core-bot@atlassian.com>" || cm.Author.User == nil ||
		cm.Author.User.UUID != "{9196eaf9-6f9d-404f-a451-5bc9bb347ca9}" || cm.Author.User.AccountID == "" || cm.Date == "" {
		t.Errorf("commit = %+v", cm)
	}
	u, err := c.User(ctx, "{9196eaf9-6f9d-404f-a451-5bc9bb347ca9}")
	if err != nil || u.Nickname != "dc-core-bot" || u.DisplayName != "dc-core-bot" || u.AccountID != "712020:a66af603-c9ef-4213-99de-9b3ed8375aae" || u.Type != "user" || u.CreatedOn == "" {
		t.Errorf("user = %+v %v", u, err)
	}
	if _, err := c.Repo(ctx, "a", "b/c"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("slash in slug: %v", err)
	}
}

func TestErrors(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/2.0/workspaces/atlassian/members", forgetest.Route{Status: 401})
	srv.Handle("/2.0/workspaces/limited", forgetest.Route{Status: 429, Header: forgetest.JSON(), Body: []byte(`{"type":"error","error":{"message":"Rate limit for this resource has been exceeded"}}`)})
	srv.Handle("/2.0/workspaces/odd", forgetest.Route{Status: 420, Header: forgetest.JSON(), Body: []byte(`{}`)})
	srv.Handle("/2.0/repositories", forgetest.Route{Status: 404, Header: forgetest.JSON(), Body: []byte(`{"type":"error","error":{"message":"Resource not found","detail":"There is no API hosted at this URL."}}`)})
	c, err := New(forgetest.Plain{}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, c.api("/workspaces/atlassian/members", nil)); !errors.Is(err, forge.ErrAuth) {
		t.Errorf("401 empty body: %v", err)
	}
	if _, err := c.Workspace(ctx, "limited"); !errors.Is(err, forge.ErrRateLimited) {
		t.Errorf("429: %v", err)
	}
	// The anonymous over-limit status is UNVERIFIED: an unknown status keeps no
	// kind but keeps the status, so the caller still records a gap.
	_, err = c.Workspace(ctx, "odd")
	var fe *forge.Error
	if !errors.As(err, &fe) || fe.Kind != nil || fe.Status != 420 {
		t.Errorf("420: %v", err)
	}
	_, err = c.Get(ctx, c.api("/repositories", nil))
	if !errors.Is(err, forge.ErrNotFound) || !strings.Contains(err.Error(), "Resource not found") {
		t.Errorf("no global listing: %v", err)
	}
}

func readSample(f *testing.F, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// FuzzEnvelopePage fuzzes the envelope decoder. Whatever next it returns is
// checked by Collect, so here it only has to come from the body and the
// decoded repos must not panic the accessors.
func FuzzEnvelopePage(f *testing.F) {
	f.Add(readSample(f, "bb_repos.json"))
	f.Add(readSample(f, "bb_forks.json"))
	f.Add(readSample(f, "bb_404.json"))
	f.Add([]byte(`{"values":[{"full_name":"a/b","mainbranch":null,"parent":{"full_name":"c/d"},"links":{"clone":[{"name":"https","href":"x"}]}}],"next":"https://h/x"}`))
	base, _ := url.Parse("https://api.bitbucket.example/2.0/repositories/w?pagelen=100")
	f.Fuzz(func(t *testing.T, body []byte) {
		items, next, err := envelopePage[Repo](&forge.Page{URL: base, Header: http.Header{}, Body: body})
		if err != nil {
			return
		}
		// encoding/json matches keys without regard to case, so "neXt" counts.
		if next != "" && (len(items) == 0 || !strings.Contains(strings.ToLower(string(body)), "next")) {
			t.Fatalf("next %q with %d items", next, len(items))
		}
		for i := range items {
			_ = items[i].CloneHTTPS()
			_ = items[i].DefaultBranch()
			_ = items[i].ParentName()
			_ = repoKey(items[i])
		}
	})
}

// FuzzCommitPage fuzzes the commit envelope.
func FuzzCommitPage(f *testing.F) {
	f.Add(readSample(f, "bb_commits.json"))
	base, _ := url.Parse("https://api.bitbucket.example/2.0/repositories/w/r/commits/main")
	f.Fuzz(func(t *testing.T, body []byte) {
		items, _, err := envelopePage[Commit](&forge.Page{URL: base, Header: http.Header{}, Body: body})
		if err != nil {
			return
		}
		for _, c := range items {
			if c.Author.User != nil {
				_ = c.Author.User.UUID
			}
		}
	})
}
