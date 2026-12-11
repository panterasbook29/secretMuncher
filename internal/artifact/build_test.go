package artifact

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func day(n int) time.Time { return time.Unix(1700000000+int64(n)*86400, 0).UTC() }

// ver makes a version from alternating paths and contents. A path ending in
// "*" is executable.
func ver(name string, d int, kv ...string) Version {
	v := Version{Name: name, Tag: "v" + name, Date: day(d), Author: Ident{"Jane Doe", "jane@example.com"}, Message: "release " + name}
	for i := 0; i+1 < len(kv); i += 2 {
		p, exec := strings.CutSuffix(kv[i], "*")
		v.Files = append(v.Files, File{Path: p, Exec: exec, Data: []byte(kv[i+1])})
	}
	return v
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := git(context.Background(), dir, nil, &out, args...); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String())
}

// refs lists every ref and HEAD with the commit each points at.
func refs(t *testing.T, dir string) string {
	t.Helper()
	return gitOut(t, dir, "for-each-ref", "--format=%(refname) %(objectname)") + "\nHEAD " + gitOut(t, dir, "rev-parse", "HEAD")
}

// treeOf maps every path of rev to its content ("x:" marks an executable).
func treeOf(t *testing.T, dir, rev string) map[string]string {
	t.Helper()
	tr, err := lsTree(context.Background(), dir, rev)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for p, e := range tr {
		c := gitOut(t, dir, "cat-file", "blob", e.sha)
		if e.exec {
			c = "x:" + c
		}
		out[p] = c
	}
	return out
}

func mustBuild(t *testing.T, dst string, vs []Version, head string) Built {
	t.Helper()
	b, err := Build(context.Background(), dst, vs, head)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustAppend(t *testing.T, dst string, vs []Version, head string) Built {
	t.Helper()
	b, err := Append(context.Background(), dst, vs, head)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func releases() []Version {
	return []Version{
		ver("1.0.0", 1, "index.js", "one", "bin/run*", "#!/bin/sh", ".env", "TOKEN=synthetic"),
		ver("1.1.0", 2, "index.js", "two", "bin/run*", "#!/bin/sh", "lib/a.js", "a"),
		ver("1.2.0", 3, "index.js", "three", "lib/a.js", "a"),
		ver("2.0.0", 4, "index.js", "four"),
	}
}

func TestBuildDeterministic(t *testing.T) {
	root := t.TempDir()
	a, b := filepath.Join(root, "a.git"), filepath.Join(root, "b.git")
	ba := mustBuild(t, a, releases(), "")
	bb := mustBuild(t, b, releases(), "")
	if refs(t, a) != refs(t, b) || ba.Head != bb.Head {
		t.Fatalf("two builds differ:\n%s\n%s", refs(t, a), refs(t, b))
	}
	// Rebuilding in place gives the same ids too.
	mustBuild(t, a, releases(), "")
	if refs(t, a) != refs(t, b) {
		t.Fatal("rebuild in place changed the ids")
	}
	if !slices.Equal(ba.Versions, []string{"1.0.0", "1.1.0", "1.2.0", "2.0.0"}) || ba.Latest != "2.0.0" || ba.Head != ba.Commits["2.0.0"] {
		t.Fatalf("%+v", ba)
	}
	if got := gitOut(t, a, "fsck", "--strict", "--no-progress"); got != "" {
		t.Fatalf("fsck: %s", got)
	}
	if gitOut(t, a, "symbolic-ref", "HEAD") != "refs/heads/main" || gitOut(t, a, "rev-parse", "refs/tags/v1.0.0") != ba.Commits["1.0.0"] {
		t.Fatal("HEAD or tags wrong")
	}
	// Author is the publisher, committer the fixed identity, dates in UTC.
	if got := gitOut(t, a, "log", "-1", "--format=%an <%ae> %at %cn <%ce> %ct %cd", "--date=raw", ba.Commits["1.0.0"]); got !=
		"Jane Doe <jane@example.com> 1700086400 secretMuncher <artifact@muncher.invalid> 1700086400 1700086400 +0000" {
		t.Fatalf("identity: %s", got)
	}
}

func TestBuildTrees(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "x.git")
	vs := []Version{
		ver("1", 1, "a", "shadowed", "a/b", "kept", "dup", "first", "dup", "second", "run.sh*", "x", `we"ird name.txt`, "q"),
		ver("2", 2, "only", "y"),
	}
	b := mustBuild(t, dst, vs, "")
	got := treeOf(t, dst, b.Commits["1"])
	want := map[string]string{"a/b": "kept", "dup": "second", "run.sh": "x:x", `we"ird name.txt`: "q"}
	if len(got) != len(want) {
		t.Fatalf("tree %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if !slices.Equal(b.Dropped["1"], []string{"a"}) {
		t.Fatalf("dropped %v", b.Dropped)
	}
	// Each commit holds exactly its version's files.
	if got := treeOf(t, dst, b.Commits["2"]); len(got) != 1 || got["only"] != "y" {
		t.Fatalf("version 2 tree %v", got)
	}
	if msg := gitOut(t, dst, "log", "-1", "--format=%B", b.Commits["2"]); !strings.HasSuffix(msg, markVersion+"2") {
		t.Fatalf("message %q", msg)
	}
}

// A backport published after the registry's latest: HEAD restores latest's
// tree, so in_head means "in the latest version".
func TestBuildLatestRestore(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "x.git")
	vs := []Version{ver("1.0.0", 1, "f", "old"), ver("1.1.0", 2, "f", "new", "g", "g"), ver("0.9.9", 3, "f", "backport")}
	b := mustBuild(t, dst, vs, "1.1.0")
	if b.Latest != "1.1.0" || b.Head == b.Commits["0.9.9"] {
		t.Fatalf("%+v", b)
	}
	if got := treeOf(t, dst, "HEAD"); got["f"] != "new" || got["g"] != "g" {
		t.Fatalf("HEAD tree %v", got)
	}
	if gitOut(t, dst, "rev-parse", "HEAD^") != b.Commits["0.9.9"] {
		t.Fatal("restore commit must sit on the newest version")
	}
	r, err := Read(context.Background(), dst)
	if err != nil || r.Latest != "1.1.0" || r.Head != b.Head || !slices.Equal(r.Versions, b.Versions) {
		t.Fatalf("Read %+v %v", r, err)
	}
	if _, err := Build(context.Background(), dst, vs, "3.0.0"); err == nil {
		t.Fatal("unknown head must fail")
	}
}

func TestAppendKeepsIDs(t *testing.T) {
	root := t.TempDir()
	inc, full := filepath.Join(root, "inc.git"), filepath.Join(root, "full.git")
	all := releases()
	first := mustBuild(t, inc, all[:2], "")
	// The caller may pass the whole list: versions already built are skipped.
	b := mustAppend(t, inc, all, "")
	for _, n := range first.Versions {
		if b.Commits[n] != first.Commits[n] {
			t.Fatalf("%s changed: %s -> %s", n, first.Commits[n], b.Commits[n])
		}
	}
	if !slices.Equal(b.Added, []string{"1.2.0", "2.0.0"}) || len(b.Replaced) != 0 {
		t.Fatalf("%+v", b)
	}
	// Appending gives the same repo as building everything at once.
	mustBuild(t, full, all, "")
	if refs(t, inc) != refs(t, full) {
		t.Fatalf("append differs from a full build:\n%s\n%s", refs(t, inc), refs(t, full))
	}
	// A rerun adds nothing and changes nothing.
	again := mustAppend(t, inc, all, "")
	if len(again.Added) != 0 || refs(t, inc) != refs(t, full) {
		t.Fatalf("rerun: %+v", again)
	}
	// The objects of the old repo are shared, not duplicated, and the
	// directory next to dst holds nothing else.
	ents, _ := os.ReadDir(root)
	if len(ents) != 2 {
		t.Fatalf("left in %s: %v", root, ents)
	}
}

func TestAppendMovesRestore(t *testing.T) {
	root := t.TempDir()
	dst := filepath.Join(root, "x.git")
	vs := releases()
	old := mustBuild(t, dst, vs[:3], "1.1.0")
	b := mustAppend(t, dst, vs, "")
	if !slices.Equal(b.Replaced, []string{old.Head}) || b.Head != b.Commits["2.0.0"] || b.Latest != "2.0.0" {
		t.Fatalf("%+v (old head %s)", b, old.Head)
	}
	for _, n := range old.Versions {
		if b.Commits[n] != old.Commits[n] {
			t.Fatalf("%s changed", n)
		}
	}
	ref := filepath.Join(root, "ref.git")
	mustBuild(t, ref, vs, "")
	if refs(t, dst) != refs(t, ref) {
		t.Fatalf("append over a restore commit differs from a full build")
	}

	// No new version, HEAD back on the newest: the ref is reset.
	mustBuild(t, dst, vs[:3], "1.1.0")
	b = mustAppend(t, dst, vs[:3], "")
	if b.Head != b.Commits["1.2.0"] || len(b.Added) != 0 || len(b.Replaced) != 1 {
		t.Fatalf("reset: %+v", b)
	}
	if gitOut(t, dst, "rev-parse", "HEAD") != b.Commits["1.2.0"] {
		t.Fatal("HEAD was not moved")
	}
	// No new version, HEAD moved to an older version: a new restore commit.
	b = mustAppend(t, dst, nil, "1.0.0")
	if r, _ := Read(context.Background(), dst); r.Latest != "1.0.0" || b.Latest != "1.0.0" || treeOf(t, dst, "HEAD")[".env"] == "" {
		t.Fatalf("restore: %+v %+v", r, b)
	}
	// The same request again is a no-op.
	if again := mustAppend(t, dst, nil, "1.0.0"); again.Head != b.Head || len(again.Replaced) != 0 {
		t.Fatalf("no-op: %+v", again)
	}
}

func TestAppendNeedsRebuild(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dst := filepath.Join(root, "x.git")
	if _, err := Append(ctx, dst, releases(), ""); !errors.Is(err, ErrRebuild) {
		t.Fatalf("missing repo: %v", err)
	}
	mustBuild(t, dst, releases()[1:3], "")
	before := refs(t, dst)
	// 1.0.0 is older than the tip: the chain cannot hold it.
	if _, err := Append(ctx, dst, releases(), ""); !errors.Is(err, ErrRebuild) {
		t.Fatalf("older version: %v", err)
	}
	if refs(t, dst) != before {
		t.Fatal("a refused append changed the repo")
	}
	// A repo this package did not build is never extended.
	foreign := filepath.Join(root, "foreign.git")
	mustBuild(t, foreign, releases()[:1], "")
	var c bytes.Buffer
	if err := git(ctx, foreign, strings.NewReader("hand-made\n"), &c, "-c", "user.name=t", "-c", "user.email=t@example.com",
		"commit-tree", "HEAD^{tree}", "-p", "HEAD"); err != nil {
		t.Fatal(err)
	}
	gitOut(t, foreign, "update-ref", "refs/heads/main", strings.TrimSpace(c.String()))
	if _, err := Append(ctx, foreign, releases(), ""); !errors.Is(err, ErrRebuild) {
		t.Fatalf("foreign commit: %v", err)
	}
	// Borrowed objects and odd files are refused as well.
	alt := filepath.Join(root, "alt.git")
	mustBuild(t, alt, releases()[:1], "")
	os.WriteFile(filepath.Join(alt, "objects", "info", "alternates"), []byte(dst+"/objects\n"), 0o600)
	if _, err := Append(ctx, alt, releases(), ""); !errors.Is(err, ErrRebuild) {
		t.Fatalf("alternates: %v", err)
	}
	link := filepath.Join(root, "link.git")
	mustBuild(t, link, releases()[:1], "")
	os.Symlink("/etc/passwd", filepath.Join(link, "description2"))
	if _, err := Append(ctx, link, releases(), ""); !errors.Is(err, ErrRebuild) {
		t.Fatalf("symlink in repo: %v", err)
	}
}

// Actions mode: each run replaces only its workflow's directory, so HEAD
// holds the latest run of every workflow.
func TestBuildActionsDir(t *testing.T) {
	root := t.TempDir()
	run := func(id string, d int, wf, body string) Version {
		v := ver(id, d, "build.txt", body)
		v.Tag, v.Dir = "run-"+id+"-1", wf
		return v
	}
	vs := []Version{run("1", 1, "ci.yml", "ci one"), run("2", 2, "deploy.yml", "deploy two"), run("3", 3, "ci.yml", "ci three")}
	full := filepath.Join(root, "full.git")
	b := mustBuild(t, full, vs, "")
	if got := treeOf(t, full, "HEAD"); len(got) != 2 || got["ci.yml/build.txt"] != "ci three" || got["deploy.yml/build.txt"] != "deploy two" {
		t.Fatalf("HEAD %v", got)
	}
	if got := treeOf(t, full, b.Commits["2"]); got["ci.yml/build.txt"] != "ci one" {
		t.Fatalf("run 2 tree %v", got)
	}
	inc := filepath.Join(root, "inc.git")
	mustBuild(t, inc, vs[:2], "")
	mustAppend(t, inc, vs, "")
	if refs(t, inc) != refs(t, full) {
		t.Fatal("Actions append differs from a full build")
	}
}

// Names, tags, paths and identities that would be fast-import commands if
// they reached the stream unquoted.
func TestBuildStreamInjection(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "x.git")
	nasty := []string{"data 5", "commit refs/heads/evil", ":1", `"quoted"`, "done", "reset refs/tags/x", "from :1", "M 100644 :1 evil"}
	var vs []Version
	for i, n := range nasty {
		v := ver(n, i, n, n, ":1", "x", "data 5", "y")
		v.Tag = ""
		v.Message = "msg\ndone\ncommit refs/heads/evil\n" + n
		v.Author = Ident{"Eve <evil@x> 0 +0000\ncommitter x", "a>b\n<c"}
		v.Trailer = []string{"Signed-off-by: x\x00y"}
		vs = append(vs, v)
	}
	b := mustBuild(t, dst, vs, "")
	if got := gitOut(t, dst, "for-each-ref", "--format=%(refname)"); got != "refs/heads/main" {
		t.Fatalf("refs %q", got)
	}
	r, err := Read(context.Background(), dst)
	if err != nil || !slices.Equal(r.Versions, nasty) {
		t.Fatalf("Read %v %v", r.Versions, err)
	}
	if got := treeOf(t, dst, b.Commits["done"]); len(got) != 3 || got["done"] != "done" || got[":1"] != "x" || got["data 5"] != "y" {
		t.Fatalf("tree %v", got)
	}
	if got := gitOut(t, dst, "log", "-1", "--format=%an|%ae", b.Commits[":1"]); got != "Eve evil@x 0 +0000committer x|abc" {
		t.Fatalf("ident %q", got)
	}

	for _, bad := range []Version{
		{Name: "a\ncommit refs/heads/x", Date: day(1)},
		{Name: " padded", Date: day(1)},
		{Name: "ok", Tag: "x\ncommit refs/heads/y", Date: day(1)},
		{Name: "ok", Tag: "a..b", Date: day(1)},
		{Name: "ok", Tag: "x y", Date: day(1)},
		{Name: "ok", Date: day(1), Files: []File{{Path: "a\nM 100644 :1 b"}}},
		{Name: "ok", Date: day(1), Files: []File{{Path: "../x"}}},
		{Name: "ok", Date: day(1), Files: []File{{Path: ".git/config"}}},
		{Name: "ok", Date: day(1), Files: []File{{Path: `a\b`}}},
		{Name: "ok", Date: day(1), Files: []File{{Path: "/abs"}}},
		{Name: "ok", Date: day(1), Dir: "../up", Files: []File{{Path: "f"}}},
		{Name: "ok", Date: day(1), Dir: "x\n", Files: []File{{Path: "f"}}},
	} {
		if _, err := Build(context.Background(), filepath.Join(t.TempDir(), "y.git"), []Version{bad}, ""); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestBuildRefusesBadInput(t *testing.T) {
	ctx := context.Background()
	dst := filepath.Join(t.TempDir(), "x.git")
	for name, vs := range map[string][]Version{
		"empty":      nil,
		"duplicate":  {ver("1", 1), ver("1", 2)},
		"same tag":   {ver("1", 1), func() Version { v := ver("2", 2); v.Tag = "v1"; return v }()},
		"dates back": {ver("1", 2), ver("2", 1)},
	} {
		if _, err := Build(ctx, dst, vs, ""); err == nil || errors.Is(err, ErrRebuild) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, d := range []string{"", ".", "/"} {
		if _, err := Build(ctx, d, releases(), ""); err == nil {
			t.Errorf("dst %q accepted", d)
		}
	}
	if _, err := os.Lstat(dst); err == nil {
		t.Fatal("a refused build left a repo")
	}
}

// A crash leaves either nothing, the old repo or the new one at dst, and the
// next call cleans up what was left next to it.
func TestBuildCrashRecovery(t *testing.T) {
	root := t.TempDir()
	dst := filepath.Join(root, "x.git")

	// Canceled mid-build: no repo at dst, no build directory left.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Build(ctx, dst, releases(), ""); err == nil {
		t.Fatal("canceled build succeeded")
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}

	// A crash between the two renames of swap: dst is gone and the old repo
	// sits aside. An unfinished build sits next to it.
	b := mustBuild(t, dst, releases()[:2], "")
	if err := os.Rename(dst, filepath.Join(root, ".x.git.old-123")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(root, ".x.git.build-456", "objects"), 0o750)
	os.WriteFile(filepath.Join(root, ".x.git.build-456", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	// Names this package does not make are left alone.
	os.Mkdir(filepath.Join(root, ".y.git.build-1"), 0o750)
	a := mustAppend(t, dst, releases(), "")
	if a.Commits["1.0.0"] != b.Commits["1.0.0"] || !slices.Equal(a.Added, []string{"1.2.0", "2.0.0"}) {
		t.Fatalf("recovered append %+v", a)
	}
	ents, _ := os.ReadDir(root)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{".y.git.build-1", "x.git"}) {
		t.Fatalf("left behind: %v", names)
	}

	// Read never repairs or creates anything.
	if _, err := Read(context.Background(), filepath.Join(root, "none.git")); !errors.Is(err, ErrRebuild) {
		t.Fatalf("Read missing: %v", err)
	}
}

// git runs with no user or system configuration, no templates, no hooks and
// none of the caller's GIT_* variables, and writes nowhere but the repo.
func TestBuildIsolation(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	elsewhere := filepath.Join(root, "elsewhere")
	tmpl := filepath.Join(root, "tmpl")
	for _, d := range []string{home, elsewhere, filepath.Join(tmpl, "hooks")} {
		os.MkdirAll(d, 0o750)
	}
	marker := filepath.Join(root, "hook-ran")
	hook := "#!/bin/sh\ntouch " + marker + "\n"
	os.WriteFile(filepath.Join(tmpl, "hooks", "post-commit"), []byte(hook), 0o700)
	os.WriteFile(filepath.Join(tmpl, "hooks", "reference-transaction"), []byte(hook), 0o700)
	os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[init]\n\ttemplateDir = "+tmpl+"\n[core]\n\thooksPath = "+filepath.Join(tmpl, "hooks")+"\n[user]\n\tname = Leak\n"), 0o600)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("GIT_DIR", elsewhere)
	t.Setenv("GIT_TEMPLATE_DIR", tmpl)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
	t.Setenv("GIT_CONFIG_VALUE_0", filepath.Join(tmpl, "hooks"))
	t.Setenv("GIT_CONFIG_PARAMETERS", "'user.name'='Leak'")
	t.Setenv("GIT_OBJECT_DIRECTORY", elsewhere)
	t.Setenv("GIT_AUTHOR_NAME", "Leak")
	t.Setenv("GIT_COMMITTER_DATE", "1 +0000")

	repos := filepath.Join(root, "repos")
	dst := filepath.Join(repos, "x.git")
	a := mustBuild(t, dst, releases()[:2], "1.0.0")
	mustAppend(t, dst, releases(), "")

	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a hook ran")
	}
	if ents, _ := os.ReadDir(filepath.Join(dst, "hooks")); len(ents) != 0 {
		t.Fatalf("hooks copied: %v", ents)
	}
	for _, d := range []string{elsewhere, home} {
		if ents, _ := os.ReadDir(d); len(ents) > 0 && !(d == home && len(ents) == 1 && ents[0].Name() == ".gitconfig") {
			t.Fatalf("%s written: %v", d, ents)
		}
	}
	if ents, _ := os.ReadDir(repos); len(ents) != 1 {
		t.Fatalf("next to dst: %v", ents)
	}
	if strings.Contains(gitOut(t, dst, "log", "--format=%an %cn %ct", "--all"), "Leak") {
		t.Fatal("the caller's identity leaked in")
	}
	// The ids do not depend on the caller's environment.
	clean := filepath.Join(root, "clean.git")
	for _, k := range []string{"GIT_DIR", "GIT_TEMPLATE_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_OBJECT_DIRECTORY", "GIT_AUTHOR_NAME", "GIT_COMMITTER_DATE"} {
		os.Unsetenv(k)
	}
	if c := mustBuild(t, clean, releases()[:2], "1.0.0"); c.Head != a.Head {
		t.Fatal("ids depend on the environment")
	}
	for _, kv := range gitEnv("/r") {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains([]string{"PATH", "HOME", "LC_ALL", "GIT_DIR", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_ATTR_NOSYSTEM",
			"GIT_TERMINAL_PROMPT", "GIT_ASKPASS", "GIT_NO_LAZY_FETCH", "GIT_NO_REPLACE_OBJECTS", "GIT_OPTIONAL_LOCKS"}, k) {
			t.Errorf("unexpected variable %s", kv)
		}
	}
}

// Errors never carry archive content: fast-import echoes the failing input
// line, and only the first stderr line is kept, made printable and capped.
func TestGitErrIsShort(t *testing.T) {
	var se bytes.Buffer
	se.WriteString("fatal: bad\x1b[31m line\n" + strings.Repeat("secret ", 100))
	err := gitErr([]string{"fast-import"}, errors.New("exit status 128"), &se)
	if strings.Contains(err.Error(), "secret") || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("%q", err)
	}
}
