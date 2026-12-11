package collectors

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func testEnv(t *testing.T) *engine.Env {
	t.Helper()
	d, err := run.Create(filepath.Join(t.TempDir(), "r"), run.Config{Company: "Acme Corp", Domains: []string{"acme.com"}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(d.DB())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &engine.Env{Run: d, Store: s, HTTP: fetch.New(""), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestParseLinkedInResult(t *testing.T) {
	cases := []struct {
		r              SERPResult
		name, headline string
		match, ok      bool
	}{
		{SERPResult{Title: "Jane Doe - Senior DevOps Engineer - Acme Corp | LinkedIn"}, "jane doe", "Senior DevOps Engineer", true, true},
		{SERPResult{Title: "John Smith – Acme | LinkedIn"}, "john smith", "", true, true},
		{SERPResult{Title: "Kim Park - Engineer - Other Inc | LinkedIn", Snippet: "Experience: Acme Corp · Education"}, "kim park", "Engineer", true, true},
		{SERPResult{Title: "Lee Chen - Engineer - Globex | LinkedIn"}, "lee chen", "Engineer", false, true},
		{SERPResult{Title: "Acme Corp | LinkedIn"}, "", "", false, false},
	}
	for _, c := range cases {
		n, h, m, ok := ParseLinkedInResult(c.r, "Acme Corp")
		if ok != c.ok || (ok && (n.Key() != c.name || h != c.headline || m != c.match)) {
			t.Errorf("%q => %+v %q %v %v", c.r.Title, n, h, m, ok)
		}
	}
	if linkedinSlug("https://de.linkedin.com/in/jane-doe-12ab34/?trk=x") != "jane-doe-12ab34" {
		t.Error("slug")
	}
}

func git(t *testing.T, dir string, env []string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), append([]string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func commitAs(t *testing.T, dir, name, email, file string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, nil, "add", file)
	git(t, dir, []string{"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email, "GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email}, "commit", "-qm", file)
}

func TestGitAuthorsAndEmailFormat(t *testing.T) {
	env := testEnv(t)
	root := t.TempDir()
	src := filepath.Join(root, "acme", "api.git")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	commitAs(t, src, "Jane Doe", "jane.doe@acme.com", "a")
	commitAs(t, src, "John Smith", "John.Smith@acme.com", "b")
	commitAs(t, src, "bob", "12345+BobDev@users.noreply.github.com", "c")
	commitAs(t, src, "dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com", "d")
	commitAs(t, src, "Ext Person", "ext@gmail.com", "e")

	allowFileProtocol, CloneBase = true, "file://"+root+"/"
	defer func() { allowFileProtocol, CloneBase = false, "https://github.com/" }()

	s := env.Store
	rid, _, _ := s.UpsertEntity(KRepo, "github", "acme/api", "acme/api", map[string]any{"fork": false}, 1)
	_ = s.AddEvidence(store.Evidence{EntityID: rid, Collector: "t", Feature: "owned_by", Points: 8})
	repo, _ := s.Entity(rid)
	if err := (GitAuthors{}).Run(context.Background(), env, repo, engine.NewOut(env, "git_authors", repo)); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.Entities(KPerson)
	if len(ps) != 2 {
		t.Fatalf("want 2 company people, got %+v", ps)
	}
	for _, p := range ps {
		if p.Points != PtsCommitCompanyEmail {
			t.Errorf("%s points %g", p.Key, p.Points)
		}
	}
	accts, _ := s.Entities(KAccount)
	if len(accts) != 1 || accts[0].Key != "bobdev" {
		t.Errorf("noreply account: %+v", accts)
	}
	if _, err := os.Stat(mustMirrorPath(t, env, "github", "acme/api")); err != nil {
		t.Errorf("mirror not kept: %v", err)
	}

	// A person known only from LinkedIn search gets a generated address.
	co, _, _ := s.UpsertEntity(KCompany, "", "acme", "Acme Corp", nil, 0)
	coE, _ := s.Entity(co)
	out := engine.NewOut(env, "linkedin_serp", coE)
	pid, _ := upsertPerson(out, mustName(t, "Kim Park"), "Platform Engineer", "")
	_ = out.Evidence(pid, "linkedin_serp_names_company", "x", PtsSERPCompany, "")
	n, err := EmailFormat(context.Background(), env)
	if err != nil || n != 1 {
		t.Fatalf("EmailFormat created %d, err %v", n, err)
	}
	if f, _ := s.Meta("email_format"); !strings.HasPrefix(f, "{first}.{last}") {
		t.Errorf("format = %q", f)
	}
	if _, err := s.Entities(KEmail); err != nil {
		t.Fatal(err)
	}
	ids, _ := s.Neighbors(pid, "has_email")
	if len(ids) != 1 {
		t.Fatalf("kim park emails: %v", ids)
	}
	if em, _ := s.Entity(ids[0]); em.Key != "kim.park@acme.com" || !boolean(em.Data, "generated") {
		t.Errorf("generated = %+v", em)
	}
	if n, _ := EmailFormat(context.Background(), env); n != 0 {
		t.Error("finalizer should be idempotent")
	}
}

func mustName(t *testing.T, s string) (n people.Name) {
	t.Helper()
	n, ok := people.ParseName(s)
	if !ok {
		t.Fatal(s)
	}
	return n
}

func TestEmitHoardd(t *testing.T) {
	env := testEnv(t)
	co, _, _ := env.Store.UpsertEntity(KDomain, "", "acme.com", "acme.com", map[string]any{"seed": true}, 0)
	parent, _ := env.Store.Entity(co)
	out := engine.NewOut(env, "hoardd", parent)
	recs := []map[string]any{
		{"full_name": "Jane Doe", "email": []any{"jane.doe@acme.com", "jd@gmail.com"}, "job_title": "SRE",
			"linkedin_username": "jane-doe-1a2b", "linkedin_company_name": "Acme Corp", "github_username": "janed", "phone_number": "555"},
		{"full_name": "Ex Employee", "email": "ex@acme.com", "linkedin_company_name": "Globex"},
		{"full_name": "Noise Person", "email": "n@foo-acme.com"},
	}
	for _, r := range recs {
		if _, err := emitHoardd(env, out, "acme.com", r, "test"); err != nil {
			t.Fatal(err)
		}
	}
	ps, _ := env.Store.Entities(KPerson)
	got := map[string]float64{}
	for _, p := range ps {
		got[p.Key] = p.Points
		if _, ok := p.Data["phone_number"]; ok {
			t.Error("phone number must not be stored")
		}
	}
	if len(got) != 2 || got["jane doe"] != PtsRecordCompanyEmail+PtsRecordCompanyName || got["ex employee"] != PtsRecordCompanyEmail+PtsRecordOtherCompany {
		t.Errorf("people = %v", got)
	}
	accts, _ := env.Store.Entities(KAccount)
	var gh bool
	for _, a := range accts {
		if a.Platform == "github" && a.Key == "janed" && a.Points == PtsLinkedAccount {
			gh = true
		}
	}
	if !gh {
		t.Errorf("github account from record missing: %+v", accts)
	}
}
