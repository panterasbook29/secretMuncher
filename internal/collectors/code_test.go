package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// fakeToken matches gitleaks' github-pat rule. It is not a real credential.
const fakeToken = "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"

// fakeAWSID and fakeAWSSecret are shaped like AWS keys. They are not real.
const (
	fakeAWSID     = "AKIA" + "QYLPMN5HHHFPZAM2"
	fakeAWSSecret = "1tUm636uS1yOEcfP5pvf" + "qJ/ml36mF7AkyHsEU0IU"
)

func writeCommit(t *testing.T, dir, file, content, msg string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, nil, "add", file)
	id := []string{"GIT_AUTHOR_NAME=Jane Doe", "GIT_AUTHOR_EMAIL=jane.doe@acme.com", "GIT_COMMITTER_NAME=Jane Doe", "GIT_COMMITTER_EMAIL=jane.doe@acme.com"}
	git(t, dir, id, "commit", "-qm", msg)
}

func TestMirrorAndScan(t *testing.T) {
	env := testEnv(t)
	src := filepath.Join(t.TempDir(), "gist")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	writeCommit(t, src, "config.env", "APP=demo\nGITHUB_TOKEN="+fakeToken+"\nDEBUG=1\n", "add config")
	writeCommit(t, src, "config.env", "APP=demo\nGITHUB_TOKEN=${GITHUB_TOKEN}\nDEBUG=1\n", "remove token")
	// A commit only reachable from a pull request ref, like a closed PR on GitHub.
	git(t, src, nil, "checkout", "-qb", "feature")
	writeCommit(t, src, "aws.ini", "aws_access_key_id = "+fakeAWSID+"\naws_secret_access_key = "+fakeAWSSecret+"\n", "pr commit")
	git(t, src, nil, "update-ref", "refs/pull/7/head", "HEAD")
	git(t, src, nil, "checkout", "-q", "main")
	git(t, src, nil, "branch", "-qD", "feature")

	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	ctx := context.Background()

	// A blobless mirror (from git_authors) is upgraded in place.
	dst := MirrorPath(env, "gist", "abc123")
	if err := Mirror(ctx, dst, "file://"+src); err != nil {
		t.Fatal(err)
	}
	if !isPartial(ctx, dst) {
		t.Fatal("expected a partial clone first")
	}

	s := env.Store
	rid, _, _ := s.UpsertEntity(KRepo, "gist", "abc123", "jdoe/abc123", map[string]any{"scope": ScopeGist, "clone_url": "file://" + src}, 2)
	repo, _ := s.Entity(rid)
	if !(CodeMirror{}).Accepts(env, repo) {
		t.Fatal("gist should be in scope")
	}
	if err := (CodeMirror{}).Run(ctx, env, repo, engine.NewOut(env, "code_mirror", repo)); err != nil {
		t.Fatal(err)
	}
	// Gists have no PRs; fetch PR heads here the way company repos get them.
	if err := MirrorFull(ctx, dst, "file://"+src, true, "main"); err != nil {
		t.Fatal(err)
	}
	if isPartial(ctx, dst) || hasPromisorPack(dst) {
		t.Error("mirror is still partial")
	}
	if b, _ := gitCmd(ctx, dst, "rev-list", "--all", "--objects", "--missing=print").Output(); strings.Contains(string(b), "\n?") || strings.HasPrefix(string(b), "?") {
		t.Error("mirror has missing objects")
	}
	if b, err := gitCmd(ctx, dst, "show", "HEAD~1:config.env").Output(); err != nil || !strings.Contains(string(b), fakeToken) {
		t.Fatalf("old blob not local: %v", err)
	}
	repo, _ = s.Entity(rid)
	if str(repo.Data, "mirror") != "full" {
		t.Fatalf("mirror state = %v", repo.Data["mirror"])
	}

	if _, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS"); err != nil {
		t.Skip("gitleaks not installed: ", err)
	}
	sc := Scanner{Tool: "gitleaks"}
	if !sc.Accepts(env, repo) {
		t.Fatal("scanner should accept a full mirror")
	}
	if err := sc.Run(ctx, env, repo, engine.NewOut(env, sc.Name(), repo)); err != nil {
		t.Fatal(err)
	}
	fs, _ := s.Findings(rid)
	var hit *store.Finding
	for i := range fs {
		if fs[i].Secret == fakeToken {
			hit = &fs[i]
		}
	}
	if hit == nil {
		t.Fatalf("token not found: %+v", fs)
	}
	if hit.OnBranch != 1 || hit.InHead != 0 || hit.Email != "jane.doe@acme.com" {
		t.Errorf("location = on_branch %d in_head %d email %q", hit.OnBranch, hit.InHead, hit.Email)
	}
	b, err := os.ReadFile(hit.Context)
	if err != nil || !strings.Contains(string(b), ">     2  GITHUB_TOKEN="+fakeToken) {
		t.Errorf("context file %q: %v\n%s", hit.Context, err, b)
	}
	// Author-limited scan (work_email_commits scope).
	gl, _ := scan.Find("gitleaks", "MUNCHER_GITLEAKS")
	if none, err := scan.Gitleaks(ctx, gl, dst, t.TempDir(), []string{"nobody@acme.com"}); err != nil || len(none) != 0 {
		t.Errorf("author filter: %d findings, err %v", len(none), err)
	}
	if mine, err := scan.Gitleaks(ctx, gl, dst, t.TempDir(), []string{"jane.doe@acme.com"}); err != nil || len(mine) == 0 {
		t.Errorf("author filter dropped the author's own findings: err %v", err)
	}
	if hit.Context == "" {
		t.Fatal("no context")
	}
	var pr *store.Finding
	for i := range fs {
		if fs[i].Secret == fakeAWSID || fs[i].Secret == fakeAWSSecret {
			pr = &fs[i]
		}
	}
	if pr == nil || pr.OnBranch != 0 {
		t.Errorf("PR-only secret: %+v", pr)
	}
	if _, err := scan.Find("trufflehog", "MUNCHER_TRUFFLEHOG"); err == nil {
		th := Scanner{Tool: "trufflehog"}
		if err := th.Run(ctx, env, repo, engine.NewOut(env, th.Name(), repo)); err != nil {
			t.Fatal(err)
		}
		all, _ := s.Findings(rid)
		got := map[string]bool{}
		for _, f := range all {
			if f.Scanner == "trufflehog" {
				got[f.Rule] = true
				if f.Rule == "AWS" && f.OnBranch != 0 {
					t.Errorf("trufflehog AWS finding should be PR-only: %+v", f)
				}
			}
		}
		if !got["AWS"] {
			t.Errorf("trufflehog missed the PR-only AWS key: %v", got)
		}
		if b, _ := gitCmd(ctx, dst, "for-each-ref", aliasPrefix).Output(); len(b) > 0 {
			t.Errorf("alias refs left behind: %s", b)
		}
		fs = all
	}
	// Rescanning adds nothing.
	if err := sc.Run(ctx, env, repo, engine.NewOut(env, sc.Name(), repo)); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.Findings(rid); len(again) != len(fs) {
		t.Errorf("rescan duplicated findings: %d -> %d", len(fs), len(again))
	}
}

func TestRepoScope(t *testing.T) {
	cases := []struct {
		e    store.Entity
		want string
	}{
		{store.Entity{Kind: KRepo, Platform: "github", Points: 8}, ScopeCompany},
		{store.Entity{Kind: KRepo, Platform: "github", Points: 2, Data: map[string]any{"scope": ScopeWorkEmail}}, ScopeWorkEmail},
		{store.Entity{Kind: KRepo, Platform: "github", Points: 0, Data: map[string]any{"scope": ScopeEmployee}}, ScopeEmployee},
		{store.Entity{Kind: KRepo, Platform: "github", Points: 2}, ""},
	}
	for _, c := range cases {
		if c.e.Data == nil {
			c.e.Data = map[string]any{}
		}
		if got := RepoScope(c.e); got != c.want {
			t.Errorf("RepoScope(%+v) = %q want %q", c.e, got, c.want)
		}
	}
}

// A repo first mirrored for an employee's work-email commits must be mirrored
// and scanned again in full once it turns out the employee owns it, and a
// mirror job must never write a stale scope back.
func TestScopeUpgradeRequeues(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	rid, _, _ := s.UpsertEntity(KRepo, "github", "jdoe/tool", "jdoe/tool", map[string]any{"scope": ScopeWorkEmail}, 2)
	repo, _ := s.Entity(rid)
	out := engine.NewOut(env, "test", repo)

	// Mirrored and scanned under work_email.
	if _, err := out.Entity(KRepo, "github", "jdoe/tool", "", map[string]any{"mirror": "full", "mirrored_scope": ScopeWorkEmail}); err != nil {
		t.Fatal(err)
	}
	for _, c := range mirrorJobs {
		if err := s.StartJob(c, rid); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishJob(c, rid, "done", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := setScope(env, out, rid, ScopeEmployee); err != nil {
		t.Fatal(err)
	}
	repo, _ = s.Entity(rid)
	if RepoScope(repo) != ScopeEmployee || str(repo.Data, "mirror") != "stale" {
		t.Fatalf("scope %q mirror %q, want employee/stale", RepoScope(repo), str(repo.Data, "mirror"))
	}
	for _, c := range mirrorJobs {
		if st, _, _ := s.JobState(c, rid); st != "" {
			t.Errorf("%s job not reset: %q", c, st)
		}
	}
	// Setting the same scope again changes nothing.
	if err := setScope(env, out, rid, ScopeWorkEmail); err != nil {
		t.Fatal(err)
	}
	if repo, _ = s.Entity(rid); RepoScope(repo) != ScopeEmployee {
		t.Fatalf("scope downgraded to %q", RepoScope(repo))
	}
}
