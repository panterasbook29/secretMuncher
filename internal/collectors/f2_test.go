package collectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/gitx"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func mustMirrorPath(t *testing.T, env *engine.Env, platform, key string) string {
	t.Helper()
	p, err := MirrorPath(env, platform, key)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// doneJobs marks jobs done on an entity.
func doneJobs(t *testing.T, s *store.Store, id int64, jobs ...string) {
	t.Helper()
	for _, c := range jobs {
		if err := s.StartJob(c, id); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishJob(c, id, "done", ""); err != nil {
			t.Fatal(err)
		}
	}
}

func jobState(s *store.Store, c string, id int64) string {
	st, _, _ := s.JobState(c, id)
	return st
}

func TestMirrorPathLegacyKeys(t *testing.T) {
	env := testEnv(t)
	base, _ := filepath.Abs(env.Run.Path)
	// The pre-D5b formula, for keys valid before this change.
	old := func(platform, key string) string {
		return filepath.Join(base, "git", platform, filepath.FromSlash(strings.ToLower(key))+".git")
	}
	for _, c := range [][2]string{{"github", "acme/api"}, {"github", "jdoe/my.repo-1"}, {"gist", "0123456789abcdef0123"},
		{"github", "acme/api" + WikiSuffix}, {"github", "acme/x.git"}} {
		if got := mustMirrorPath(t, env, c[0], c[1]); got != old(c[0], c[1]) {
			t.Errorf("%s %s: %s, was %s", c[0], c[1], got, old(c[0], c[1]))
		}
	}
	v, err := ViewPath(env, "github", "acme/api")
	if err != nil || v != filepath.Join(base, "views", "github", "acme", "api.git") {
		t.Errorf("ViewPath = %q, %v", v, err)
	}
}

func TestMirrorPathUnsafe(t *testing.T) {
	env := testEnv(t)
	for _, c := range [][2]string{
		{"github", ""}, {"github", ".."}, {"github", "../x"}, {"github", "a/../b"}, {"github", "a/./b"}, {"github", "/etc/x"},
		{"github", "a//b"}, {"github", "a/"}, {"github", "a\x00b"}, {"github", "a\nb"}, {"github", `a\..\b`}, {"github", "a/b/."},
		{"github", "x/..."}, {"github", strings.Repeat("a", 300)}, {"github", "a.git/objects"}, {"github", "\xff/x"},
		{"..", "x"}, {"a/b", "x"}, {"", "x"},
	} {
		if p, err := MirrorPath(env, c[0], c[1]); !errors.Is(err, ErrUnsafeKey) {
			t.Errorf("MirrorPath(%q, %q) = %q, %v", c[0], c[1], p, err)
		}
	}
}

func TestMirrorPathMapping(t *testing.T) {
	env := testEnv(t)
	base, _ := filepath.Abs(filepath.Join(env.Run.Path, "git"))
	upper := mustMirrorPath(t, env, "npm", "Express")
	lower := mustMirrorPath(t, env, "npm", "express")
	if upper == lower || lower != filepath.Join(base, "npm", "express.git") || !strings.HasPrefix(filepath.Base(upper), "express~") {
		t.Errorf("Express %s, express %s", upper, lower)
	}
	if got := mustMirrorPath(t, env, "selfhosted:gitlab", "git.example.test:8443/grp/sub/proj"); got != filepath.Join(base, "selfhosted_gitlab", "git.example.test_8443", "grp", "sub", "proj.git") {
		t.Errorf("self-hosted path %s", got)
	}
	if got := mustMirrorPath(t, env, "gitlab", "grp/sub/proj"); got != filepath.Join(base, "gitlab", "grp", "sub", "proj.git") {
		t.Errorf("gitlab subgroup path %s", got)
	}
	if got := mustMirrorPath(t, env, "huggingface", "datasets/org/name"); got != filepath.Join(base, "huggingface", "datasets", "org", "name.git") {
		t.Errorf("hf path %s", got)
	}
	// Unicode and a trailing dot are plain names on disk.
	for _, k := range []string{"grp/café", "grp/name.", "x/y.git"} {
		if _, err := MirrorPath(env, "gitlab", k); err != nil {
			t.Errorf("%q refused: %v", k, err)
		}
	}
}

func FuzzMirrorPath(f *testing.F) {
	for _, s := range []string{"acme/api", "../x", "a/../../b", "/abs", "a\x00b", "Express", "selfhosted:gitlab", "h:1/p", "x/y#wiki", "a.git/b"} {
		f.Add("github", s)
		f.Add(s, "k")
	}
	base := filepath.Join(f.TempDir(), "git")
	f.Fuzz(func(t *testing.T, platform, key string) {
		p, err := keyPath(base, platform, key)
		if err != nil {
			return
		}
		rel, rerr := filepath.Rel(base, p)
		// "..0" is a legal name inside base. Only a ".." component leaves it.
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			t.Fatalf("(%q, %q) -> %q leaves %q", platform, key, p, base)
		}
		if !strings.HasSuffix(p, ".git") || filepath.Clean(p) != p {
			t.Fatalf("(%q, %q) -> %q is not a clean mirror path", platform, key, p)
		}
		// Different keys of one platform never share a directory.
		if key2 := strings.ToUpper(key); key2 != key {
			if p2, err := keyPath(base, platform, key2); err == nil && p2 == p {
				t.Fatalf("%q and %q share %q", key, key2, p)
			}
		}
	})
}

func TestRemoveMirrorRefuses(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")
	if err := os.MkdirAll(keep, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.git")
	if err := os.Symlink(keep, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "relative.git", keep, link, dir + "/x/../keep.git", "/"} {
		if err := removeMirror(p); err == nil && p != dir+"/x/../keep.git" {
			t.Errorf("removeMirror(%q) accepted", p)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("target removed: %v", err)
	}
}

func TestStripUserinfo(t *testing.T) {
	cases := map[string][2]string{
		"https://user:tok@git.example.test/a/b.git": {"https://git.example.test/a/b.git", "y"},
		"https://tok@git.example.test/a.git":        {"https://git.example.test/a.git", "y"},
		"https://git.example.test/a.git":            {"https://git.example.test/a.git", ""},
		"https://us er:p%zz@git.example.test/a.git": {"https://git.example.test/a.git", "y"},
		"file:///tmp/x": {"file:///tmp/x", ""},
	}
	for in, want := range cases {
		got, had := StripUserinfo(in)
		if got != want[0] || had != (want[1] == "y") {
			t.Errorf("StripUserinfo(%q) = %q, %v", in, got, had)
		}
	}
	e := store.Entity{Kind: KRepo, Platform: "selfhosted:gitea", Key: "git.example.test/a/b",
		Data: map[string]any{"clone_url": "https://ci:tok3n@git.example.test/a/b.git"}}
	if u, stripped := cloneURLChecked(e); u != "https://git.example.test/a/b.git" || !stripped || strings.Contains(cloneURL(e), "tok3n") {
		t.Errorf("cloneURL = %q, %v", u, stripped)
	}
	// The template path too: a key is never a way to smuggle userinfo.
	e = store.Entity{Kind: KRepo, Platform: "selfhosted:gitea", Key: "ci:tok3n@git.example.test/a/b", Data: map[string]any{}}
	if u := cloneURL(e); strings.Contains(u, "tok3n") {
		t.Errorf("template cloneURL = %q", u)
	}
}

func FuzzStripUserinfo(f *testing.F) {
	for _, s := range []string{"https://u:p@h/x", "https://h/x", "http://a@b@c/x", "https://u:p%zz@h/x", "git@h:x/y", "https://[::1]:8/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		clean, _ := StripUserinfo(raw)
		if checkRemoteURL(clean, gitx.Opts{}) == nil && strings.Contains(raw, "@") {
			// Whatever git would be given carries no credentials.
			if _, had := StripUserinfo(clean); had {
				t.Fatalf("%q -> %q still has userinfo", raw, clean)
			}
		}
	})
}

func TestMirrorFullRefusesUnsafeURLs(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "x.git")
	for _, u := range []string{"https://user:tok@git.example.test/a.git", "ssh://git@git.example.test/a.git", "git@git.example.test:a/b.git",
		"file:///tmp/nothing", "ext::sh -c touch% /tmp/pwned", ""} {
		if err := MirrorFull(context.Background(), dst, u, nil, "", gitx.Opts{}); err == nil {
			t.Errorf("MirrorFull accepted %q", u)
		}
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Errorf("refused URL still created %s", dst)
	}
}

func TestClassifyFetch(t *testing.T) {
	cases := map[string]error{
		"remote: Repository not found.\nfatal: Authentication failed for 'https://github.com/o/r.git/'":                                                                                     ErrRepoGone,
		"remote: HTTP Basic: Access denied. If a password was provided for Git authentication, the password was incorrect.\nfatal: Authentication failed for 'https://gitlab.com/o/r.git/'": ErrRepoGone,
		"remote: Unauthorized\nfatal: Authentication failed for 'https://codeberg.org/o/r.git/'":                                                                                            ErrRepoGone,
		"remote: You may not have access to this repository or it no longer exists in this workspace.\nfatal: Authentication failed for 'https://bitbucket.org/o/r.git/'":                   ErrRepoGone,
		"remote: Invalid username or password.\nfatal: Authentication failed for 'https://huggingface.co/o/r/'":                                                                             ErrRepoGone,
		"fatal: could not read Username for 'https://git.example.test': terminal prompts disabled":                                                                                          ErrRepoNotPublic,
		"fatal: Authentication failed for 'https://git.example.test/o/r.git/'":                                                                                                              ErrRepoNotPublic,
		"fatal: unable to access 'https://git.example.test/': Could not resolve host: git.example.test":                                                                                     nil,
		"error: RPC failed; HTTP 500": nil,
	}
	for msg, want := range cases {
		if got := classifyFetch(msg); got != want {
			t.Errorf("classifyFetch(%q) = %v want %v", msg, got, want)
		}
	}
}

// A host that answers every git request with 401: the repo is not public,
// which is a skip with a gap, never exists=false, and the job is done (no retry).
func TestCodeMirrorNotPublic(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	env := testEnv(t)
	// A mirror_path from an earlier run: the refused fetch deletes the
	// directory, so the path must not survive.
	id, _, _ := env.Store.UpsertEntity(KRepo, "codeberg", "acme/tool", "acme/tool", map[string]any{
		"scope": ScopeCompany, "clone_url": srv.URL + "/acme/tool.git",
		"mirror_path": mustMirrorPath(t, env, "codeberg", "acme/tool")}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatalf("not-public repo returned an error (would be retried): %v", err)
	}
	e, _ = env.Store.Entity(id)
	if e.Data["mirror_path"] != nil {
		t.Errorf("mirror_path kept after the mirror was deleted: %v", e.Data["mirror_path"])
	}
	if e.Data["exists"] == false || str(e.Data, "mirror") != "skipped" || !strings.Contains(str(e.Data, "skip_reason"), "anonymous git refused") {
		t.Errorf("not-public repo: %v", e.Data)
	}
	if gaps, _ := env.Store.Gaps(); len(gaps) == 0 {
		t.Error("no gap for a not-public repo")
	}
	if hits == 0 || hits > 4 {
		t.Errorf("%d requests for one refused fetch", hits)
	}
	if _, err := os.Stat(mustMirrorPath(t, env, "codeberg", "acme/tool")); !os.IsNotExist(err) {
		t.Errorf("refused mirror left on disk: %v", err)
	}
}

// GitLab's refusal ("HTTP Basic: Access denied") means gone on gitlab.com,
// but on a self-hosted GitLab it can mean HTTP git is turned off: that repo is
// not public, never deleted (REVIEW C13).
func TestSelfHostedAuthRefusalNotGone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="GitLab"`)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "HTTP Basic: Access denied.\n")
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	for _, c := range []struct {
		platform, key string
		gone          bool
	}{{"selfhosted:gitlab", host + "/grp/proj", false}, {"gitlab", "grp/proj", true}} {
		env := testEnv(t)
		id, _, _ := env.Store.UpsertEntity(KRepo, c.platform, c.key, c.key, map[string]any{
			"scope": ScopeCompany, "clone_url": srv.URL + "/grp/proj.git"}, 1)
		e, _ := env.Store.Entity(id)
		if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
			t.Fatalf("%s: %v", c.platform, err)
		}
		e, _ = env.Store.Entity(id)
		if gone := e.Data["exists"] == false; gone != c.gone || str(e.Data, "mirror") != "skipped" {
			t.Errorf("%s: exists=%v mirror=%v reason=%q", c.platform, e.Data["exists"], e.Data["mirror"], str(e.Data, "skip_reason"))
		}
	}
}

// fixtureWithRefs is a repo whose extra commits are reachable only from the
// given refs (one per ref), each adding a file holding the AWS-shaped pair.
func fixtureWithRefs(t *testing.T, refs ...string) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	writeCommit(t, src, "README", "hello\n", "init")
	for i, ref := range refs {
		git(t, src, nil, "checkout", "-q", "-b", fmt.Sprintf("tmp%d", i))
		writeCommit(t, src, fmt.Sprintf("aws%d.ini", i), "aws_access_key_id = "+fakeAWSID+"\naws_secret_access_key = "+fakeAWSSecret+"\n", "only in "+ref)
		git(t, src, nil, "update-ref", ref, "HEAD")
		git(t, src, nil, "checkout", "-q", "main")
		git(t, src, nil, "branch", "-qD", fmt.Sprintf("tmp%d", i))
	}
	return src
}

func TestPlatformRefspecsAndAliases(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	ctx := context.Background()
	for _, c := range []struct{ platform, ref string }{
		{"gitlab", "refs/merge-requests/1/head"},
		{"huggingface", "refs/pr/1"},
		{"codeberg", "refs/pull/3/head"},
	} {
		t.Run(c.platform, func(t *testing.T) {
			env := testEnv(t)
			src := fixtureWithRefs(t, c.ref)
			tr, ok := PlatformTraits(c.platform)
			if !ok || tr.PRRefspec == "" {
				t.Fatalf("no PR refspec for %s", c.platform)
			}
			dst := mustMirrorPath(t, env, c.platform, "acme/tool")
			if err := MirrorFull(ctx, dst, "file://"+src, []string{tr.PRRefspec}, "main", gitx.Opts{}); err != nil {
				t.Fatal(err)
			}
			if gitCmd(ctx, dst, "rev-parse", "--verify", "--quiet", c.ref).Run() != nil {
				t.Fatalf("%s not fetched", c.ref)
			}
			if err := aliasRefs(ctx, dst, true); err != nil {
				t.Fatal(err)
			}
			b, _ := gitCmd(ctx, dst, "for-each-ref", "--format=%(refname)", aliasPrefix).Output()
			if !strings.Contains(string(b), aliasPrefix+strings.TrimPrefix(c.ref, "refs/")) {
				t.Errorf("no alias for %s: %q", c.ref, b)
			}
			if err := aliasRefs(ctx, dst, false); err != nil {
				t.Fatal(err)
			}
			if b, _ := gitCmd(ctx, dst, "for-each-ref", aliasPrefix).Output(); len(b) > 0 {
				t.Errorf("alias refs left: %s", b)
			}
		})
	}
	// Bitbucket Cloud advertises no PR refs.
	if tr, _ := PlatformTraits("bitbucket"); tr.PRRefspec != "" {
		t.Errorf("bitbucket refspec %q", tr.PRRefspec)
	}
}

// TruffleHog finds a commit reachable only from refs/merge-requests/1/head,
// through CodeMirror (which fetches it for a company repo) and Scanner.
func TestTrufflehogSeesMergeRequestOnlyCommit(t *testing.T) {
	if _, err := scan.Find("trufflehog", "MUNCHER_TRUFFLEHOG"); err != nil {
		t.Skip("trufflehog not installed: ", err)
	}
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	ctx := context.Background()
	env := testEnv(t)
	src := fixtureWithRefs(t, "refs/merge-requests/1/head")
	id, _, _ := env.Store.UpsertEntity(KRepo, "gitlab", "acme/tool", "acme/tool", map[string]any{
		"scope": ScopeCompany, "clone_url": "file://" + src}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(ctx, env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	if str(e.Data, "mirror") != "full" {
		t.Fatalf("mirror %v", e.Data)
	}
	th := Scanner{Tool: "trufflehog"}
	if !th.Accepts(env, e) {
		t.Fatal("trufflehog should accept a company gitlab mirror")
	}
	if err := th.Run(ctx, env, e, engine.NewOut(env, th.Name(), e)); err != nil {
		t.Fatal(err)
	}
	fs, _ := env.Store.Findings(id)
	found := false
	for _, f := range fs {
		if f.Scanner == "trufflehog" && f.Rule == "AWS" {
			found = true
			if f.OnBranch != 0 {
				t.Errorf("MR-only finding on_branch = %d", f.OnBranch)
			}
		}
	}
	if !found {
		t.Errorf("trufflehog missed the MR-only commit: %+v", fs)
	}
}

func TestMirrorJobsFor(t *testing.T) {
	real := mirrorJobsFor(store.Entity{Data: map[string]any{}})
	art := mirrorJobsFor(store.Entity{Data: map[string]any{"artifact": "npm"}})
	want := "code_mirror scan_gitleaks scan_trufflehog scan_kingfisher git_identities forcepush_recover"
	if strings.Join(real, " ") != want {
		t.Errorf("real repo jobs %v", real)
	}
	if strings.Join(art, " ") != "artifact_mirror scan_gitleaks scan_trufflehog scan_kingfisher" {
		t.Errorf("artifact jobs %v", art)
	}
}

func TestArtifactReposNeverFetched(t *testing.T) {
	env := testEnv(t)
	id, _, _ := env.Store.UpsertEntity(KRepo, "npm", "left-pad", "left-pad", map[string]any{"scope": ScopeCompany, "artifact": "npm"}, 1)
	e, _ := env.Store.Entity(id)
	if (CodeMirror{}).Accepts(env, e) {
		t.Error("CodeMirror accepts an artifact repo")
	}
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); !errors.Is(err, ErrArtifactRepo) {
		t.Errorf("CodeMirror.Run on an artifact repo: %v", err)
	}
	if _, _, _, err := recoverActivity(context.Background(), env, e, t.TempDir()); !errors.Is(err, ErrArtifactRepo) {
		t.Errorf("recoverActivity on an artifact repo: %v", err)
	}
	// A synthetic store has no origin: FetchCommit refuses it.
	dir := filepath.Join(t.TempDir(), "syn.git")
	git(t, filepath.Dir(dir), nil, "init", "-q", "--bare", dir)
	if err := FetchCommit(context.Background(), dir, strings.Repeat("a", 40)); !errors.Is(err, ErrArtifactRepo) {
		t.Errorf("FetchCommit without a remote: %v", err)
	}
	// An origin URL with credentials is never fetched from.
	git(t, dir, nil, "remote", "add", "origin", "https://u:tok@git.example.test/a.git")
	if err := FetchCommit(context.Background(), dir, strings.Repeat("a", 40)); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Errorf("FetchCommit with credentials in origin: %v", err)
	}
}

// A clone_url with credentials is mirrored without them: git never holds the
// token in its config.
func TestCodeMirrorStripsCredentials(t *testing.T) {
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src := fixtureWithRefs(t)
	id, _, _ := env.Store.UpsertEntity(KRepo, "gist", "feed", "feed", map[string]any{
		"scope": ScopeGist, "clone_url": "file://ci:s3cr3t@" + src}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	dst := str(e.Data, "mirror_path")
	b, _ := gitCmd(context.Background(), dst, "config", "--get", "remote.origin.url").Output()
	if str(e.Data, "mirror") != "full" || strings.Contains(string(b), "s3cr3t") || len(b) == 0 {
		t.Errorf("mirror %v origin %q", e.Data["mirror"], b)
	}
	if kb, _ := e.Data["disk_kb"].(float64); kb <= 0 {
		t.Errorf("disk_kb not recorded: %v", e.Data["disk_kb"])
	}
	gaps, _ := env.Store.Gaps()
	noted := false
	for _, g := range gaps {
		noted = noted || strings.Contains(g.Reason, "credentials")
		if strings.Contains(g.Reason, "s3cr3t") {
			t.Errorf("gap holds the credential: %s", g.Reason)
		}
	}
	if !noted {
		t.Error("stripped credentials not noted")
	}
}

func TestCodeMirrorUnsafeKey(t *testing.T) {
	env := testEnv(t)
	victim := filepath.Join(filepath.Dir(env.Run.Path), "victim.git")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	id, _, _ := env.Store.UpsertEntity(KRepo, "selfhosted:gitea", "git.example.test/../../../victim", "x", map[string]any{
		"scope": ScopeCompany, "clone_url": "https://git.example.test/x.git"}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	if str(e.Data, "mirror") != "skipped" || !strings.Contains(str(e.Data, "skip_reason"), "unsafe") {
		t.Errorf("unsafe key: %v", e.Data)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Errorf("victim removed: %v", err)
	}
}

func TestOversizeMirrorDeleted(t *testing.T) {
	t.Setenv("MUNCHER_MAX_REPO_MB", "0.001")
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	env := testEnv(t)
	src := fixtureWithRefs(t)
	id, _, _ := env.Store.UpsertEntity(KRepo, "gist", "big", "big", map[string]any{"scope": ScopeGist, "clone_url": "file://" + src}, 1)
	e, _ := env.Store.Entity(id)
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	e, _ = env.Store.Entity(id)
	if str(e.Data, "mirror") != "skipped" || e.Data["mirror_path"] != nil || e.Data["disk_kb"] != 0.0 ||
		!strings.Contains(str(e.Data, "skip_reason"), "MUNCHER_MAX_REPO_MB") {
		t.Errorf("oversize: %v", e.Data)
	}
	if _, err := os.Stat(mustMirrorPath(t, env, "gist", "big")); !os.IsNotExist(err) {
		t.Errorf("oversize mirror kept: %v", err)
	}
	if gaps, _ := env.Store.Gaps(); len(gaps) == 0 {
		t.Error("no gap")
	}
}

func TestReserveMirrorCaps(t *testing.T) {
	t.Setenv("MUNCHER_MAX_ARTIFACT_REPOS", "2")
	t.Setenv("MUNCHER_SELFHOSTED_MIRRORS", "1")
	t.Setenv("MUNCHER_MAX_TOTAL_GB", "1")
	t.Setenv("MUNCHER_DEFAULT_REPO_MB", "600")
	env := testEnv(t)
	s := env.Store
	mk := func(platform, key string, data map[string]any) store.Entity {
		id, _, _ := s.UpsertEntity(KRepo, platform, key, key, data, 1)
		e, _ := s.Entity(id)
		return e
	}
	// Two recorded artifact mirrors fill their cap. Their measured disk_kb,
	// not the larger size_kb estimate, counts against the disk.
	for _, k := range []string{"a", "b"} {
		mk("npm", k, map[string]any{"artifact": "npm", "mirror_path": "/x/" + k, "mirrored_scope": ScopeCompany, "size_kb": 400.0 * 1024, "disk_kb": 1.0})
	}
	if _, err := reserveMirror(s, mk("npm", "c", map[string]any{"artifact": "npm"}), ScopeCompany, 1); !errors.Is(err, engine.ErrOverBudget) ||
		!strings.Contains(err.Error(), "MUNCHER_MAX_ARTIFACT_REPOS") {
		t.Errorf("artifact cap: %v", err)
	}
	// Artifacts never count against MUNCHER_MAX_MIRRORS or the self-hosted cap.
	rel, err := reserveMirror(s, mk("selfhosted:gitlab", "git.example.test/a", map[string]any{}), ScopeCompany, 1)
	if err != nil {
		t.Fatalf("first self-hosted: %v", err)
	}
	if _, err := reserveMirror(s, mk("selfhosted:gitlab", "git.example.test/b", map[string]any{}), ScopeCompany, 1); !errors.Is(err, engine.ErrOverBudget) ||
		!strings.Contains(err.Error(), "MUNCHER_SELFHOSTED_MIRRORS") {
		t.Errorf("self-hosted cap with one in flight: %v", err)
	}
	rel()
	// Unknown size reserves the default (600 MB): two at once pass 1 GB.
	rel1, err := reserveMirror(s, mk("gitlab", "g/one", map[string]any{}), ScopeCompany, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer rel1()
	if _, err := reserveMirror(s, mk("gitlab", "g/two", map[string]any{}), ScopeCompany, -1); !errors.Is(err, engine.ErrOverBudget) ||
		!strings.Contains(err.Error(), "MUNCHER_MAX_TOTAL_GB") {
		t.Errorf("default reservation: %v", err)
	}
	if kb := knownSizeKB(map[string]any{}, store.Entity{Data: map[string]any{}}); kb != -1 {
		t.Errorf("unknown size = %v", kb)
	}
	if kb := knownSizeKB(map[string]any{"size_kb": 0.0}, store.Entity{Data: map[string]any{}}); kb != 0 {
		t.Errorf("reported empty = %v", kb)
	}
}

// Parallel reservations never pass a count cap.
func TestReserveMirrorParallel(t *testing.T) {
	t.Setenv("MUNCHER_MAX_THIRD_PARTY", "3")
	env := testEnv(t)
	var ents []store.Entity
	for i := 0; i < 16; i++ {
		id, _, _ := env.Store.UpsertEntity(KRepo, "github", fmt.Sprintf("o/r%d", i), "x", map[string]any{"scope": ScopeWorkEmail}, 1)
		e, _ := env.Store.Entity(id)
		ents = append(ents, e)
	}
	var mu sync.Mutex
	var ok int
	var rels []func()
	var wg sync.WaitGroup
	for _, e := range ents {
		wg.Add(1)
		go func(e store.Entity) {
			defer wg.Done()
			rel, err := reserveMirror(env.Store, e, ScopeWorkEmail, 10)
			if err == nil {
				mu.Lock()
				ok++
				rels = append(rels, rel)
				mu.Unlock()
			}
		}(e)
	}
	wg.Wait()
	for _, r := range rels {
		r()
	}
	if ok != 3 {
		t.Errorf("%d reservations passed a cap of 3", ok)
	}
}

func newWorkRepo(t *testing.T, env *engine.Env, key string, data map[string]any) (int64, *engine.Out) {
	t.Helper()
	data["scope"] = ScopeWorkEmail
	id, _, err := env.Store.UpsertEntity(KRepo, "github", key, key, data, 2)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := env.Store.Entity(id)
	return id, engine.NewOut(env, "gh_commit_email", e)
}

func TestAllowAuthor(t *testing.T) {
	env := testEnv(t)
	s := env.Store
	var resets [][]string
	authorResetHook = func(_ int64, jobs []string) { resets = append(resets, jobs) }
	defer func() { authorResetHook = nil }()
	const feat = "employee_commit_with_company_email"

	// A full work-email mirror already scanned: a new address re-queues gitleaks once.
	id, out := newWorkRepo(t, env, "third/full", map[string]any{"mirror": "full", "mirror_path": "/x"})
	doneJobs(t, s, id, "code_mirror", "scan_gitleaks")
	if err := allowAuthor(env, out, id, "Jane.Doe@acme.com", []string{"s1"}, feat, "https://example.test/c/s1"); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "scan_gitleaks", id) != "" || jobState(s, "code_mirror", id) != "done" || len(resets) != 1 {
		t.Errorf("new author on full: gitleaks %q mirror %q resets %v", jobState(s, "scan_gitleaks", id), jobState(s, "code_mirror", id), resets)
	}
	doneJobs(t, s, id, "scan_gitleaks")
	if err := allowAuthor(env, out, id, "<jane.doe@acme.com>", []string{"s2"}, feat); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "scan_gitleaks", id) != "done" || len(resets) != 1 {
		t.Errorf("known author re-queued: resets %v", resets)
	}
	e, _ := s.Entity(id)
	if shas, _ := e.Data["work_shas"].(map[string]any); len(shas) != 2 {
		t.Errorf("work_shas %v", e.Data["work_shas"])
	}
	allowed, _ := allowedAuthors(s, id)
	if len(allowed) != 1 || !allowed["jane.doe@acme.com"] {
		t.Errorf("allowed %v", allowed)
	}
	// The artifact feature counts as an allowed author too.
	if err := allowAuthor(env, out, id, "kim@acme.com", nil, "artifact_published_by_employee"); err != nil {
		t.Fatal(err)
	}
	if allowed, _ = allowedAuthors(s, id); !allowed["kim@acme.com"] || len(resets) != 2 {
		t.Errorf("artifact author: allowed %v resets %v", allowed, resets)
	}

	// An authors (G10) mirror without the address: every mirror job.
	id2, out2 := newWorkRepo(t, env, "third/view", map[string]any{"mirror": "authors", "mirror_authors": []any{"jane.doe@acme.com"}})
	doneJobs(t, s, id2, mirrorJobsFor(store.Entity{Data: map[string]any{}})...)
	if err := allowAuthor(env, out2, id2, "jane.doe@acme.com", nil, feat); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "code_mirror", id2) != "done" {
		t.Error("author already in the view re-queued the mirror")
	}
	if err := allowAuthor(env, out2, id2, "john@acme.com", nil, feat); err != nil {
		t.Fatal(err)
	}
	for _, j := range mirrorJobsFor(store.Entity{Data: map[string]any{}}) {
		if jobState(s, j, id2) != "" {
			t.Errorf("%s not reset for a new view author", j)
		}
	}

	// A repo skipped as a copy: new commits re-queue its mirror.
	id3, out3 := newWorkRepo(t, env, "third/copy", map[string]any{"mirror": "skipped", "copy_of": "acme/x", "work_shas": map[string]any{"a": true}})
	doneJobs(t, s, id3, "code_mirror")
	if err := allowAuthor(env, out3, id3, "jane.doe@acme.com", []string{"a"}, feat); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "code_mirror", id3) != "done" {
		t.Error("copy re-queued without new commits")
	}
	if err := allowAuthor(env, out3, id3, "jane.doe@acme.com", []string{"b"}, feat); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "code_mirror", id3) != "" {
		t.Error("copy not re-queued after a new commit")
	}

	// work_shas stops at the cap and marks the list incomplete.
	id4, out4 := newWorkRepo(t, env, "third/many", map[string]any{})
	var many []string
	for i := 0; i < maxWorkSHAs+5; i++ {
		many = append(many, fmt.Sprintf("%040x", i))
	}
	if err := allowAuthor(env, out4, id4, "jane.doe@acme.com", many, feat); err != nil {
		t.Fatal(err)
	}
	e4, _ := s.Entity(id4)
	if shas, _ := e4.Data["work_shas"].(map[string]any); len(shas) != maxWorkSHAs || !boolean(e4.Data, "work_shas_capped") {
		t.Errorf("cap: %d shas, capped %v", len(shas), e4.Data["work_shas_capped"])
	}

	if err := allowAuthor(env, out, id, "jane@acme.com", nil, "same_username_other_platform"); err == nil {
		t.Error("a feature outside the set was accepted")
	}
	if err := allowAuthor(env, out, id, "not an address", nil, feat); err == nil {
		t.Error("a non-address was accepted")
	}
}

// Parallel callers adding one address to one repo reset its scan exactly once.
func TestAllowAuthorParallel(t *testing.T) {
	env := testEnv(t)
	id, out := newWorkRepo(t, env, "third/race", map[string]any{"mirror": "full", "mirror_path": "/x"})
	doneJobs(t, env.Store, id, "scan_gitleaks")
	var mu sync.Mutex
	resets := 0
	authorResetHook = func(_ int64, _ []string) { mu.Lock(); resets++; mu.Unlock() }
	defer func() { authorResetHook = nil }()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := allowAuthor(env, out, id, "jane.doe@acme.com", []string{fmt.Sprintf("%040x", i)}, "employee_commit_with_company_email"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if resets != 1 {
		t.Errorf("%d resets for one new address", resets)
	}
	e, _ := env.Store.Entity(id)
	if shas, _ := e.Data["work_shas"].(map[string]any); len(shas) != 8 {
		t.Errorf("work_shas %d, want 8", len(shas))
	}
}

// Parallel callers adding one new address to an authors (G10) repo reset its
// mirror jobs exactly once, even before the view is rebuilt.
func TestAllowAuthorParallelAuthorsMirror(t *testing.T) {
	env := testEnv(t)
	id, out := newWorkRepo(t, env, "third/view-race", map[string]any{"mirror": "authors", "mirror_authors": []any{"old@acme.com"}})
	var mu sync.Mutex
	resets := 0
	authorResetHook = func(_ int64, jobs []string) {
		mu.Lock()
		resets++
		mu.Unlock()
		if strings.Join(jobs, " ") != strings.Join(mirrorJobsFor(store.Entity{Data: map[string]any{}}), " ") {
			t.Errorf("authors reset %v", jobs)
		}
	}
	defer func() { authorResetHook = nil }()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := allowAuthor(env, out, id, "new@acme.com", []string{fmt.Sprintf("%040x", i)}, "employee_commit_with_company_email"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if resets != 1 {
		t.Errorf("%d resets for one new view author", resets)
	}
}

// The work_shas cap applies per address, as commit search always recorded
// them: a second address adds its own commits to a repo the first one filled.
func TestAllowAuthorCapPerAddress(t *testing.T) {
	env := testEnv(t)
	id, out := newWorkRepo(t, env, "third/two", map[string]any{})
	shas := func(base int) []string {
		var l []string
		for i := 0; i < maxWorkSHAs; i++ {
			l = append(l, fmt.Sprintf("%040x", base+i))
		}
		return l
	}
	if err := allowAuthor(env, out, id, "a@acme.com", shas(0), "employee_commit_with_company_email"); err != nil {
		t.Fatal(err)
	}
	if err := allowAuthor(env, out, id, "b@acme.com", shas(10000), "employee_commit_with_company_email"); err != nil {
		t.Fatal(err)
	}
	e, _ := env.Store.Entity(id)
	if got, _ := e.Data["work_shas"].(map[string]any); len(got) != 2*maxWorkSHAs || boolean(e.Data, "work_shas_capped") {
		t.Errorf("%d shas, capped %v", len(got), e.Data["work_shas_capped"])
	}
}

// GHCommitEmail records its repos through allowAuthor. An address key that
// NormAddr rejects (an older run's git author with a space in it) leaves the
// repos out with a gap: the job does not fail, so it is not retried forever.
func TestGHCommitEmailUnnormalizableAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"total_count":1,"incomplete_results":false,"items":[{"sha":"%040d","html_url":"https://example.test/c/1",`+
			`"commit":{"author":{"name":"Jane Doe"}},"repository":{"full_name":"Third/Tool"}}]}`, 1)
	}))
	defer srv.Close()
	for _, c := range []struct {
		addr   string
		wantOK bool
	}{{"jane.doe@acme.com", true}, {"jane doe@acme.com", false}} {
		env := testEnv(t)
		env.HTTP.MinInterval = 0
		env.GitHub = github.New(env.HTTP, []string{"t"})
		env.GitHub.BaseURL, env.GitHub.Spacing = srv.URL, map[string]time.Duration{}
		id, _, _ := env.Store.UpsertEntity(KEmail, "", c.addr, c.addr, nil, 1)
		e, _ := env.Store.Entity(id)
		if err := (GHCommitEmail{}).Run(context.Background(), env, e, engine.NewOut(env, "gh_commit_email", e)); err != nil {
			t.Fatalf("%q: %v", c.addr, err)
		}
		rid, _ := env.Store.Lookup(KRepo, "github", "third/tool")
		if !c.wantOK {
			gaps, _ := env.Store.Gaps()
			if rid != 0 || len(gaps) == 0 {
				t.Errorf("%q: repo %d, gaps %v", c.addr, rid, gaps)
			}
			continue
		}
		if rid == 0 {
			t.Fatalf("%q: repo not recorded", c.addr)
		}
		if allowed, _ := allowedAuthors(env.Store, rid); !allowed[c.addr] {
			t.Errorf("%q: allowed authors %v", c.addr, allowed)
		}
		r, _ := env.Store.Entity(rid)
		if shas, _ := r.Data["work_shas"].(map[string]any); len(shas) != 1 || RepoScope(r) != ScopeWorkEmail {
			t.Errorf("%q: repo data %v", c.addr, r.Data)
		}
	}
}

// Scanner.Run on a work-email repo keeps the findings of every allowed author
// (here one allowed only by the artifact feature, committing under a
// mixed-case address) and drops an outsider's.
func TestScannerAllowedAuthorsNormalized(t *testing.T) {
	if _, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS"); err != nil {
		t.Skip("gitleaks not installed: ", err)
	}
	allowFileProtocol = true
	defer func() { allowFileProtocol = false }()
	ctx := context.Background()
	env := testEnv(t)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, nil, "init", "-q", "-b", "main")
	commit := func(email, file, content string) {
		if err := os.WriteFile(filepath.Join(src, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, src, nil, "add", file)
		git(t, src, []string{"GIT_AUTHOR_NAME=X", "GIT_AUTHOR_EMAIL=" + email, "GIT_COMMITTER_NAME=X", "GIT_COMMITTER_EMAIL=" + email}, "commit", "-qm", file)
	}
	commit("Kim.Park@Acme.com", "a.env", "GITHUB_TOKEN="+fakeToken+"\n")
	commit("outsider@example.org", "b.ini", "aws_access_key_id = "+fakeAWSID+"\naws_secret_access_key = "+fakeAWSSecret+"\n")
	dst := mustMirrorPath(t, env, "github", "third/lib")
	if err := MirrorFull(ctx, dst, "file://"+src, nil, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	id, out := newWorkRepo(t, env, "third/lib", map[string]any{"mirror": "full", "mirror_path": dst, "mirrored_scope": ScopeWorkEmail})
	if err := allowAuthor(env, out, id, "kim.park@acme.com", nil, "artifact_published_by_employee"); err != nil {
		t.Fatal(err)
	}
	e, _ := env.Store.Entity(id)
	sc := Scanner{Tool: "gitleaks"}
	if err := sc.Run(ctx, env, e, engine.NewOut(env, sc.Name(), e)); err != nil {
		t.Fatal(err)
	}
	fs, _ := env.Store.Findings(id)
	kim := 0
	for _, f := range fs {
		if !strings.EqualFold(f.Email, "kim.park@acme.com") {
			t.Errorf("finding by an author outside the allowed set: %q", f.Email)
		}
		kim++
	}
	if kim == 0 {
		t.Error("the allowed author's mixed-case commit was dropped")
	}
}

func TestPlatformTraitsTable(t *testing.T) {
	for _, p := range []string{"github", "gist", "gitlab", "codeberg", "bitbucket", "huggingface", "npm", "pypi", "gha", "dotgit",
		"selfhosted:gitlab", "selfhosted:gitea", "selfhosted:forgejo", "selfhosted:gogs", "selfhosted:bitbucket-dc",
		"selfhosted:jenkins", "selfhosted:sonarqube", "selfhosted:nexus", "selfhosted:artifactory", "selfhosted:gerrit"} {
		if _, ok := PlatformTraits(p); !ok {
			t.Errorf("platform %s missing", p)
		}
	}
	if RepoKey("npm", "Express") != "Express" || RepoKey("github", "Acme/API") != "acme/api" {
		t.Error("RepoKey case rules")
	}
	if u := hfCloneURL("models/org/m"); u != "https://huggingface.co/org/m" {
		t.Errorf("hf model url %s", u)
	}
	if u := hfCloneURL("datasets/org/d"); u != "https://huggingface.co/datasets/org/d" {
		t.Errorf("hf dataset url %s", u)
	}
	if tr, _ := PlatformTraits("github"); tr.CloneURL("acme/api") != CloneBase+"acme/api.git" || tr.WikiURL("https://github.com/acme/api.git") != "https://github.com/acme/api.wiki.git" {
		t.Error("github templates")
	}
	for _, p := range []string{"npm", "pypi", "gha", "selfhosted:jenkins"} {
		if tr, _ := PlatformTraits(p); !tr.Synthetic || tr.CloneURL != nil {
			t.Errorf("%s should be synthetic with no remote", p)
		}
	}
	got := strings.Join(prRefPrefixes(), " ")
	for _, want := range []string{"refs/pull/", "refs/merge-requests/", "refs/pr/", "refs/muncher/"} {
		if !strings.Contains(got, want) {
			t.Errorf("alias sources %q lack %s", got, want)
		}
	}
}
