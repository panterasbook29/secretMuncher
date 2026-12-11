package collectors

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/gitx"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// G10 phase A tests. The fixture is a third-party repo where Jane
// (jane.doe@acme.com) is the company address, Bob and Carol are outsiders
// and Kim (kim.park@acme.com) is a company address allowed only later. All
// tokens are synthetic.

const (
	janeAddr = "jane.doe@acme.com"
	kimAddr  = "kim.park@acme.com"
	bobAddr  = "bob@example.org"
	carolAdr = "carol@example.net"
)

// fakePAT returns a synthetic GitHub token shape (not a credential).
func fakePAT(seed uint32) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 36)
	for i := range b {
		seed = seed*1664525 + 1013904223
		b[i] = alpha[(seed>>16)%uint32(len(alpha))]
	}
	return "ghp_" + string(b)
}

// g10Fixture is the source repo and what each commit holds.
type g10Fixture struct {
	src  string
	tok  map[string]string // label -> token
	sha  map[string]string // label -> commit
	blob map[string]string // label -> blob id
	n    int               // commit date counter
}

func (fx *g10Fixture) git(t *testing.T, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = fx.src
	cmd.Env = append(os.Environ(), append([]string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files (nil deletes) and commits them as author, committed by
// committer, with strictly increasing dates.
func (fx *g10Fixture) commit(t *testing.T, author, committer string, files map[string]string, msg string) string {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(fx.src, filepath.FromSlash(n))
		if files[n] == "\x00delete" {
			fx.git(t, nil, "rm", "-q", n)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			t.Fatal(err)
		}
		fx.git(t, nil, "add", n)
	}
	return fx.commitIndex(t, author, committer, msg)
}

func (fx *g10Fixture) commitIndex(t *testing.T, author, committer, msg string, extra ...string) string {
	t.Helper()
	fx.n++
	date := fmt.Sprintf("2024-01-01T00:%02d:%02dZ", fx.n/60, fx.n%60)
	name := func(a string) string { n, _, _ := strings.Cut(a, "@"); return n }
	env := []string{"GIT_AUTHOR_NAME=" + name(author), "GIT_AUTHOR_EMAIL=" + author, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=" + name(committer), "GIT_COMMITTER_EMAIL=" + committer, "GIT_COMMITTER_DATE=" + date}
	fx.git(t, env, append([]string{"commit", "-qm", msg}, extra...)...)
	return fx.git(t, nil, "rev-parse", "HEAD")
}

// synthPEMKey is shaped like a PEM private key (random text, not a key).
func synthPEMKey() string {
	var b strings.Builder
	b.WriteString("-----BEGIN PRIVATE KEY-----\n")
	for i := 0; i < 8; i++ {
		b.WriteString(synthB64(64, uint32(40+i)) + "\n")
	}
	b.WriteString("-----END PRIVATE KEY-----\n")
	return b.String()
}

const fillerLines = "a=1\nb=2\nc=3\nd=4\ne=5\nf=6\ng=7\nh=8\ni=9\nj=10\n"

// newG10Fixture builds the third-party repo. Labels: B* Bob, C* Carol, J* Jane,
// K* Kim.
func newG10Fixture(t *testing.T) *g10Fixture {
	t.Helper()
	fx := &g10Fixture{src: filepath.Join(t.TempDir(), "third"), tok: map[string]string{}, sha: map[string]string{}, blob: map[string]string{}}
	if err := os.MkdirAll(fx.src, 0o755); err != nil {
		t.Fatal(err)
	}
	for i, l := range []string{"B1", "B2", "B6", "J1", "J2", "J3", "J5", "J8", "J9", "K1"} {
		fx.tok[l] = fakePAT(uint32(1000 + i*7919))
	}
	fx.git(t, nil, "init", "-q", "-b", "main")
	fx.git(t, nil, "config", "uploadpack.allowFilter", "true")
	fx.git(t, nil, "config", "uploadpack.allowAnySHA1InWant", "true")
	big := synthB64(300<<10, 7)
	fx.sha["root"] = fx.commit(t, bobAddr, bobAddr, map[string]string{
		"README.md": "third-party project\n", "bob.env": "TOKEN=" + fx.tok["B1"] + "\n", "lib.py": "x = 1\n",
		"big.txt": big, "certs/gen.sh": "openssl genrsa -out server.key 2048\n",
	}, "bob root")
	fx.sha["J1"] = fx.commit(t, janeAddr, janeAddr, map[string]string{"jane.env": "TOKEN=" + fx.tok["J1"] + "\nA=1\n"}, "jane adds env")
	fx.sha["B2"] = fx.commit(t, bobAddr, bobAddr, map[string]string{"settings.py": fillerLines + "B=" + fx.tok["B2"] + "\n"}, "bob settings")
	fx.sha["J2"] = fx.commit(t, janeAddr, janeAddr, map[string]string{"settings.py": fillerLines + "B=" + fx.tok["B2"] + "\nJ=" + fx.tok["J2"] + "\n"}, "jane edits bob's file")
	// Rename and modify: only the added line is Jane's.
	fx.git(t, nil, "mv", "settings.py", "conf.py")
	fx.sha["J3"] = fx.commit(t, janeAddr, janeAddr, map[string]string{"conf.py": fillerLines + "B=" + fx.tok["B2"] + "\nJ=" + fx.tok["J2"] + "\nK=" + fx.tok["J3"] + "\n"}, "jane renames and edits")
	// Pure rename of Bob's secret file.
	fx.git(t, nil, "mv", "bob.env", "moved.env")
	fx.sha["rename"] = fx.commitIndex(t, janeAddr, janeAddr, "jane renames bob's env")
	// A private key next to Bob's keygen script: the script is fetched for
	// the key's context.
	fx.sha["J5"] = fx.commit(t, janeAddr, janeAddr, map[string]string{"certs/notes.txt": "token " + fx.tok["J5"] + "\n",
		"certs/server.key": synthPEMKey()}, "jane notes and key next to bob's script")
	fx.sha["B6"] = fx.commit(t, bobAddr, janeAddr, map[string]string{"fix.py": "T='" + fx.tok["B6"] + "'\n"}, "bob's patch applied by jane")
	fx.sha["J9"] = fx.commit(t, janeAddr, bobAddr, map[string]string{"applied.py": "T='" + fx.tok["J9"] + "'\n"}, "jane's patch applied by bob")
	fx.sha["del"] = fx.commit(t, janeAddr, janeAddr, map[string]string{"README.md": "\x00delete"}, "jane deletes the readme")
	fx.sha["K1"] = fx.commit(t, kimAddr, kimAddr, map[string]string{"kim.env": "TOKEN=" + fx.tok["K1"] + "\n"}, "kim")
	// A topic branch by Bob merged by Jane (clean merge: no diff).
	fx.git(t, nil, "checkout", "-qb", "topic")
	fx.commit(t, bobAddr, bobAddr, map[string]string{"topic.txt": "topic\n"}, "bob topic")
	fx.git(t, nil, "checkout", "-q", "main")
	fx.commit(t, carolAdr, carolAdr, map[string]string{"carol.txt": "c\n"}, "carol unrelated")
	fx.n++
	date := fmt.Sprintf("2024-01-01T00:%02d:%02dZ", fx.n/60, fx.n%60)
	fx.git(t, []string{"GIT_AUTHOR_NAME=jane.doe", "GIT_AUTHOR_EMAIL=" + janeAddr, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=jane.doe", "GIT_COMMITTER_EMAIL=" + janeAddr, "GIT_COMMITTER_DATE=" + date},
		"merge", "-q", "--no-ff", "-m", "jane merges topic", "topic")
	fx.git(t, nil, "branch", "-qD", "topic")
	// Carol edits Jane's files later: J1 and J3 stay, J2's line goes.
	fx.commit(t, carolAdr, carolAdr, map[string]string{
		"jane.env": "TOKEN=" + fx.tok["J1"] + "\nA=2\n",
		"conf.py":  fillerLines + "B=" + fx.tok["B2"] + "\nK=" + fx.tok["J3"] + "\n",
	}, "carol edits")
	// A tag-only root commit by Jane.
	fx.git(t, nil, "checkout", "-q", "--orphan", "orphan")
	fx.git(t, nil, "rm", "-rq", "--cached", ".")
	fx.sha["J8"] = fx.commit(t, janeAddr, janeAddr, map[string]string{"orphan.env": "TOKEN=" + fx.tok["J8"] + "\n"}, "jane orphan root")
	fx.git(t, nil, "tag", "v-orphan")
	fx.git(t, nil, "checkout", "-qf", "main")
	fx.git(t, nil, "branch", "-qD", "orphan")
	for label, spec := range map[string]string{"lib": "main:lib.py", "big": "main:big.txt", "readme": fx.sha["root"] + ":README.md",
		"gen": "main:certs/gen.sh", "bobenv": fx.sha["root"] + ":bob.env", "fix": "main:fix.py", "headjane": "main:jane.env",
		"headconf": "main:conf.py", "kim": "main:kim.env", "carol": "main:carol.txt"} {
		fx.blob[label] = fx.git(t, nil, "rev-parse", spec)
	}
	return fx
}

// g10Env is testEnv with a GitHub API that reports every repo as a small,
// public, non-fork repo on main.
func g10Env(t *testing.T) *engine.Env {
	t.Helper()
	env := testEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"size":10,"fork":false,"default_branch":"main","private":false,"visibility":"public"}`)
	}))
	t.Cleanup(srv.Close)
	h := fetch.New("")
	h.MinInterval = 0
	env.GitHub = github.New(h, []string{"test-token"})
	env.GitHub.BaseURL = srv.URL
	return env
}

// g10Repo records a work-email repo for the fixture with Jane allowed.
func g10Repo(t *testing.T, env *engine.Env, fx *g10Fixture, key string) int64 {
	t.Helper()
	id, out := newWorkRepo(t, env, key, map[string]any{"clone_url": "file://" + fx.src})
	if err := allowAuthor(env, out, id, janeAddr, []string{fx.sha["J1"]}, "employee_commit_with_company_email"); err != nil {
		t.Fatal(err)
	}
	return id
}

func runJob(t *testing.T, env *engine.Env, c engine.Collector, id int64) {
	t.Helper()
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Accepts(env, e) {
		t.Fatalf("%s does not accept %s (mirror %v)", c.Name(), e.Key, e.Data["mirror"])
	}
	if err := c.Run(context.Background(), env, e, engine.NewOut(env, c.Name(), e)); err != nil {
		t.Fatalf("%s: %v", c.Name(), err)
	}
}

func needGitleaks(t *testing.T) string {
	t.Helper()
	bin, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS")
	if err != nil {
		t.Skip("gitleaks not installed: ", err)
	}
	return bin
}

func objectCount(t *testing.T, dir string) int {
	t.Helper()
	b, err := gitCmd(context.Background(), dir, "count-objects", "-v").Output()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ": ")
		if k == "count" || k == "in-pack" {
			x, _ := strconv.Atoi(strings.TrimSpace(v))
			n += x
		}
	}
	return n
}

func hasObject(dir, oid string) bool {
	return gitCmd(context.Background(), dir, "cat-file", "-e", oid).Run() == nil
}

// secretsOf maps each token label found in fs to its findings.
func secretsOf(fx *g10Fixture, fs []store.Finding) map[string][]store.Finding {
	byTok := map[string]string{}
	for l, tok := range fx.tok {
		byTok[tok] = l
	}
	out := map[string][]store.Finding{}
	for _, f := range fs {
		for tok, l := range byTok {
			if strings.Contains(f.Secret, tok) {
				out[l] = append(out[l], f)
			}
		}
	}
	return out
}

func labels(m map[string][]store.Finding) []string {
	out := make([]string, 0, len(m))
	for l := range m {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func withFileProtocol(t *testing.T) {
	t.Helper()
	allowFileProtocol = true
	t.Cleanup(func() { allowFileProtocol = false })
}

// T1 + T4 + T6: the author-only mirror holds the authors' blobs only, and
// gitleaks finds exactly the authors' secrets, as on a full mirror.
func TestAuthorsMirrorFindsOnlyAuthorSecrets(t *testing.T) {
	gl := needGitleaks(t)
	withFileProtocol(t)
	env := g10Env(t)
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/proj")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	dst := str(e.Data, "mirror_path")
	if str(e.Data, "mirror") != mirrorAuthorsState || dst == "" {
		t.Fatalf("mirror state %v path %q", e.Data["mirror"], dst)
	}
	if !inList(e.Data["mirror_authors"], janeAddr) || inList(e.Data["mirror_authors"], kimAddr) {
		t.Errorf("mirror_authors %v", e.Data["mirror_authors"])
	}
	// Jane's non-merge commits: J1 J2 J3 rename J5 J9 del J8 (8); her merge
	// is counted apart; Bob's patch that Jane committed is committer-only.
	if n, _ := e.Data["authors_commits"].(float64); n != 8 {
		t.Errorf("authors_commits %v", e.Data["authors_commits"])
	}
	if e.Data["authors_scanned"] != e.Data["authors_commits"] || e.Data["authors_capped"] != false {
		t.Errorf("scanned %v of %v, capped %v", e.Data["authors_scanned"], e.Data["authors_commits"], e.Data["authors_capped"])
	}
	if e.Data["authors_merges"] != 1.0 || e.Data["authors_committer_only"] != 1.0 {
		t.Errorf("merges %v committer-only %v", e.Data["authors_merges"], e.Data["authors_committer_only"])
	}
	if kb, _ := e.Data["disk_kb"].(float64); kb <= 0 {
		t.Errorf("disk_kb %v", e.Data["disk_kb"])
	}
	if promisorSet(context.Background(), dst) || isPartial(context.Background(), dst) {
		t.Error("promisor settings left on the mirror")
	}
	// T6: the blob set. Bob's untouched files are not local; what Jane's diffs
	// read, the HEAD versions of her paths and the script next to her file are.
	for _, l := range []string{"lib", "big", "fix", "kim", "carol"} {
		if hasObject(dst, fx.blob[l]) {
			t.Errorf("blob %s (%s) fetched", l, fx.blob[l])
		}
	}
	// Jane deleted the readme: git log -p prints its lines.
	for _, l := range []string{"gen", "bobenv", "headjane", "headconf", "readme"} {
		if !hasObject(dst, fx.blob[l]) {
			t.Errorf("blob %s (%s) not fetched", l, fx.blob[l])
		}
	}
	full := filepath.Join(t.TempDir(), "full.git")
	if err := MirrorFull(context.Background(), full, "file://"+fx.src, nil, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	if a, f := objectCount(t, dst), objectCount(t, full); a >= f {
		t.Errorf("authors mirror has %d objects, full %d", a, f)
	}
	if a, f := dirKB(dst), dirKB(full); a >= f {
		t.Errorf("authors mirror %.0f KB, full %.0f KB", a, f)
	}

	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	fs, _ := env.Store.Findings(id)
	got := secretsOf(fx, fs)
	want := []string{"J1", "J2", "J3", "J5", "J8", "J9"}
	if !equalStrings(labels(got), want) {
		t.Errorf("secrets %v, want %v", labels(got), want)
	}
	for _, f := range fs {
		if !strings.EqualFold(f.Email, janeAddr) {
			t.Errorf("finding by %q kept", f.Email)
		}
	}
	for l, want := range map[string]string{"J1": "jane.env", "J2": "settings.py", "J3": "conf.py", "J8": "orphan.env"} {
		if len(got[l]) == 0 || got[l][0].Commit != fx.sha[l] || got[l][0].File != want {
			t.Errorf("%s located at %+v", l, got[l])
		}
	}
	// Parity: gitleaks on a full mirror, limited to Jane, finds the same.
	ref, err := scan.Gitleaks(context.Background(), gl, full, t.TempDir(), []string{janeAddr})
	if err != nil {
		t.Fatal(err)
	}
	refSet, gotSet := map[string]bool{}, map[string]bool{}
	for _, f := range ref {
		refSet[f.Commit+" "+f.File+" "+strconv.Itoa(f.Line)+" "+f.Rule] = true
	}
	for _, f := range fs {
		gotSet[f.Commit+" "+f.File+" "+strconv.Itoa(f.Line)+" "+f.Rule] = true
	}
	if !equalStrings(sortedSet(refSet), sortedSet(gotSet)) {
		t.Errorf("parity with a full mirror:\nauthors %v\nfull    %v", sortedSet(gotSet), sortedSet(refSet))
	}
	// T8: in_head is exact where Carol changed Jane's file after her commit.
	for l, want := range map[string]int{"J1": 1, "J3": 1, "J2": 0, "J8": 0} {
		for _, f := range got[l] {
			if f.InHead != want {
				t.Errorf("%s in_head %d, want %d", l, f.InHead, want)
			}
		}
	}
	for _, f := range got["J8"] {
		if f.OnBranch != 1 { // a tag is a real ref
			t.Errorf("J8 on_branch %d", f.OnBranch)
		}
	}
	// The key's context sees Bob's keygen script, fetched as its sibling.
	keys := 0
	for _, f := range fs {
		if f.File == "certs/server.key" {
			keys++
			if c := locctx.Parse(f.Ctx); c == nil || !c.Keygen {
				t.Errorf("key context %q: keygen not seen", f.Ctx)
			}
		}
	}
	if keys == 0 {
		t.Error("the private key was not found")
	}
	if gaps := runGaps(t, env, "run:"+thNoteSkipped); len(gaps) != 1 && trufflehogPresent() {
		t.Errorf("trufflehog coverage line: %v", gaps)
	}
}

func trufflehogPresent() bool {
	_, err := scan.Find("trufflehog", "MUNCHER_TRUFFLEHOG")
	return err == nil
}

func runGaps(t *testing.T, env *engine.Env, subject string) []string {
	t.Helper()
	gs, err := env.Store.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range gs {
		if g.Subject == subject {
			out = append(out, g.Reason)
		}
	}
	return out
}

func equalStrings(a, b []string) bool {
	return strings.Join(a, "\n") == strings.Join(b, "\n")
}

// T7: after the mirror, nothing fetches: not a plain git read without
// GIT_NO_LAZY_FETCH while the remote is still there, and not the scan and
// locate steps once the remote is gone.
func TestAuthorsNoLazyFetch(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	env := g10Env(t)
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/nolazy")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	dst := str(e.Data, "mirror_path")
	before := objectCount(t, dst)
	// The remote still serves everything, and this git has no
	// GIT_NO_LAZY_FETCH: only the removed promisor settings stop a fetch.
	cmd := exec.Command("git", "-c", "protocol.file.allow=always", "cat-file", "-p", fx.blob["big"])
	cmd.Dir = dst
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("a third-party blob was read: %s", out)
	}
	if objectCount(t, dst) != before {
		t.Fatal("a plain git read fetched objects")
	}
	// Remote gone: scan, locate and backfill still work and fetch nothing.
	if err := os.Rename(fx.src, fx.src+".gone"); err != nil {
		t.Fatal(err)
	}
	// Every git process (ours and gitleaks') traces to this file: no transport
	// may start, not even one that would fail on the missing remote.
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("GIT_TRACE", trace)
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	if err := BackfillCtx(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if objectCount(t, dst) != before {
		t.Errorf("objects %d -> %d during scan and locate", before, objectCount(t, dst))
	}
	tr, err := os.ReadFile(trace)
	if err != nil || !strings.Contains(string(tr), "log -p -U0") {
		t.Fatalf("the trace misses gitleaks' git log: %v", err)
	}
	for _, l := range strings.Split(string(tr), "\n") {
		for _, bad := range []string{"upload-pack", "remote-", " fetch", "promisor"} {
			if strings.Contains(l, bad) {
				t.Errorf("a transport ran after the mirror: %s", l)
			}
		}
	}
	fs, _ := env.Store.Findings(id)
	if len(fs) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range fs {
		if f.Ctx == "" || f.OnBranch == -1 {
			t.Errorf("finding %s not located: on_branch %d ctx %q", f.File, f.OnBranch, f.Ctx)
		}
	}
}

// T8: a HEAD blob that is not local is unknown, never absent.
func TestAuthorsInHeadUnknown(t *testing.T) {
	withFileProtocol(t)
	fx := newG10Fixture(t)
	dst := filepath.Join(t.TempDir(), "blobless.git")
	if err := Mirror(context.Background(), dst, "file://"+fx.src); err != nil {
		t.Fatal(err)
	}
	_ = gitCmd(context.Background(), dst, "symbolic-ref", "HEAD", "refs/heads/main").Run()
	ctx := context.Background()
	if h := readHeadFile(ctx, dst, "jane.env"); h.missing || !h.unknown {
		t.Errorf("non-local HEAD blob: missing %v unknown %v", h.missing, h.unknown)
	}
	if h := readHeadFile(ctx, dst, "nope.env"); !h.missing || h.unknown {
		t.Errorf("absent path: missing %v unknown %v", h.missing, h.unknown)
	}
	if h := readHeadFile(ctx, dst, "certs"); !h.missing {
		t.Error("a directory read as a file")
	}
	r := newCtxReader(ctx, dst)
	en, ok := r.entry("HEAD", "jane.env")
	if !ok || en.size != -1 {
		t.Errorf("ls-tree size of a non-local blob: %+v %v", en, ok)
	}
	if _, ok := r.sibling("HEAD", "certs")("gen.sh"); ok {
		t.Error("a non-local sibling was read")
	}
	// Once fetched, the same file reads exactly.
	if err := setPromisor(ctx, dst, true); err != nil {
		t.Fatal(err)
	}
	if err := fetchMissing(ctx, dst, gitx.Opts{}, []string{fx.blob["headjane"]}); err != nil {
		t.Fatal(err)
	}
	if h := readHeadFile(ctx, dst, "jane.env"); h.missing || h.unknown || !strings.Contains(string(h.body), fx.tok["J1"]) {
		t.Errorf("local HEAD blob: %+v", h)
	}
}

// T9: an address allowed later re-queues the mirror, which fetches only the
// new author's blobs and re-queues gitleaks once. Old rows are not duplicated.
func TestAuthorsNewAddressRescan(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	env := g10Env(t)
	s := env.Store
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/later")
	runJob(t, env, CodeMirror{}, id)
	doneJobs(t, s, id, "code_mirror")
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	doneJobs(t, s, id, "scan_gitleaks")
	first, _ := s.Findings(id)
	e, _ := s.Entity(id)
	dst := str(e.Data, "mirror_path")
	if hasObject(dst, fx.blob["kim"]) {
		t.Fatal("kim's blob fetched before kim was allowed")
	}
	before := objectCount(t, dst)

	out := engine.NewOut(env, "gh_commit_email", e)
	if err := allowAuthor(env, out, id, kimAddr, []string{fx.sha["K1"]}, "employee_commit_with_company_email"); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "code_mirror", id) != "" || jobState(s, "scan_gitleaks", id) != "" {
		t.Fatal("allowAuthor did not re-queue the mirror jobs")
	}
	runJob(t, env, CodeMirror{}, id)
	doneJobs(t, s, id, "code_mirror")
	if !hasObject(dst, fx.blob["kim"]) {
		t.Error("kim's blob not fetched")
	}
	// Kim's one commit adds one blob, and kim.env at HEAD is the same blob.
	if got := objectCount(t, dst) - before; got != 1 {
		t.Errorf("refresh fetched %d objects, want 1", got)
	}
	if jobState(s, "scan_gitleaks", id) != "" {
		t.Error("gitleaks not queued after the new author's blobs arrived")
	}
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	doneJobs(t, s, id, "scan_gitleaks")
	after, _ := s.Findings(id)
	got := secretsOf(fx, after)
	if len(got["K1"]) == 0 {
		t.Error("kim's secret not found")
	}
	if len(after) != len(first)+len(got["K1"]) {
		t.Errorf("rescan: %d findings before, %d after (K1 %d)", len(first), len(after), len(got["K1"]))
	}
	// A rerun with the same authors does not queue gitleaks again.
	runJob(t, env, CodeMirror{}, id)
	if jobState(s, "scan_gitleaks", id) != "done" {
		t.Error("gitleaks re-queued with unchanged authors")
	}
}

// T12: the commit cap keeps the newest commits, says so in a gap, and the
// scan reads only those (a cap repo), with no missing-blob failure.
func TestAuthorsCap(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	t.Setenv("MUNCHER_MAX_AUTHOR_COMMITS", "3")
	env := g10Env(t)
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/capped")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	if e.Data["authors_capped"] != true || e.Data["authors_scanned"] != 3.0 || e.Data["authors_commits"] != 8.0 {
		t.Fatalf("cap: capped %v scanned %v of %v", e.Data["authors_capped"], e.Data["authors_scanned"], e.Data["authors_commits"])
	}
	gaps := jobGaps(t, env, id, "code_mirror")
	if len(gaps) != 1 || !strings.Contains(gaps[0], "scanned 3 of 8") || !strings.Contains(gaps[0], "MUNCHER_MAX_AUTHOR_COMMITS") {
		t.Errorf("cap gap: %v", gaps)
	}
	dst := str(e.Data, "mirror_path")
	// jane.env is touched only by J1, the oldest: its HEAD version is not fetched.
	if hasObject(dst, fx.blob["headjane"]) {
		t.Error("a blob of a commit past the cap was fetched")
	}
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	fs, _ := env.Store.Findings(id)
	// Newest three of Jane's non-merge commits: J8 (orphan), del, J9.
	if got := labels(secretsOf(fx, fs)); !equalStrings(got, []string{"J8", "J9"}) {
		t.Errorf("capped scan found %v", got)
	}
	if _, err := os.Stat(filepath.Join(env.Run.Path, "work", "scan", "gitleaks", strconv.FormatInt(id, 10), "capped.git")); !os.IsNotExist(err) {
		t.Errorf("cap repo left behind: %v", err)
	}
	// Raising the cap resumes: the rest is fetched and scanned.
	t.Setenv("MUNCHER_MAX_AUTHOR_COMMITS", "100")
	runJob(t, env, CodeMirror{}, id)
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	fs, _ = env.Store.Findings(id)
	if got := labels(secretsOf(fx, fs)); !equalStrings(got, []string{"J1", "J2", "J3", "J5", "J8", "J9"}) {
		t.Errorf("after raising the cap: %v", got)
	}
}

func jobGaps(t *testing.T, env *engine.Env, id int64, collector string) []string {
	t.Helper()
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	gs, err := env.Store.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range gs {
		if g.Collector == collector && g.Subject == "repo:"+e.Platform+":"+e.Key {
			out = append(out, g.Reason)
		}
	}
	return out
}

// The blob byte cap stops between batches, and MirrorStats counts the
// measured disk size (T13).
func TestAuthorsBlobCapAndBudget(t *testing.T) {
	withFileProtocol(t)
	t.Setenv("MUNCHER_MAX_AUTHOR_BLOBS_MB", "1")
	old := authorBatchCommits
	authorBatchCommits = 1
	defer func() { authorBatchCommits = old }()
	env := g10Env(t)
	fx := newG10Fixture(t)
	// Jane's newest commit is 2 MB of incompressible-ish text.
	fx.commit(t, janeAddr, janeAddr, map[string]string{"dump.txt": synthB64(2<<20, 99)}, "jane dump")
	id := g10Repo(t, env, fx, "third/bytes")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	if e.Data["authors_capped"] != true || e.Data["authors_scanned"] != 1.0 {
		t.Errorf("byte cap: capped %v scanned %v", e.Data["authors_capped"], e.Data["authors_scanned"])
	}
	if gaps := jobGaps(t, env, id, "code_mirror"); len(gaps) != 1 || !strings.Contains(gaps[0], "MUNCHER_MAX_AUTHOR_BLOBS_MB") {
		t.Errorf("byte cap gap: %v", gaps)
	}
	// A rerun under the same cap fetches nothing more: the cap counts every
	// run's blob bytes.
	kb1, _ := e.Data["authors_fetched_kb"].(float64)
	dst := str(e.Data, "mirror_path")
	before := objectCount(t, dst)
	runJob(t, env, CodeMirror{}, id)
	e, _ = env.Store.Entity(id)
	if objectCount(t, dst) != before || e.Data["authors_scanned"] != 1.0 || e.Data["authors_fetched_kb"] != kb1 {
		t.Errorf("rerun: objects %d -> %d, scanned %v, fetched %v -> %v", before, objectCount(t, dst), e.Data["authors_scanned"], kb1, e.Data["authors_fetched_kb"])
	}
	_, total, err := env.Store.MirrorStats()
	if err != nil {
		t.Fatal(err)
	}
	if kb, _ := e.Data["disk_kb"].(float64); kb <= 0 || total != kb {
		t.Errorf("MirrorStats total %.0f, disk_kb %v", total, e.Data["disk_kb"])
	}
}

// A remote that ignores the blob filter is detected: under the byte cap the
// mirror is kept with a gap, over it the mirror is deleted and skipped.
func TestAuthorsFilterIgnored(t *testing.T) {
	withFileProtocol(t)
	for _, c := range []struct {
		mb   string
		want string
	}{{"1", "skipped"}, {"100", mirrorAuthorsState}} {
		t.Run(c.mb, func(t *testing.T) {
			t.Setenv("MUNCHER_MAX_AUTHOR_BLOBS_MB", c.mb)
			env := g10Env(t)
			fx := newG10Fixture(t)
			fx.commit(t, bobAddr, bobAddr, map[string]string{"bulk.txt": synthB64(2<<20, 5)}, "bob bulk")
			fx.git(t, nil, "config", "uploadpack.allowFilter", "false")
			id := g10Repo(t, env, fx, "third/nofilter")
			runJob(t, env, CodeMirror{}, id)
			e, _ := env.Store.Entity(id)
			if str(e.Data, "mirror") != c.want {
				t.Fatalf("mirror %v (%v)", e.Data["mirror"], e.Data["skip_reason"])
			}
			gaps := strings.Join(jobGaps(t, env, id, "code_mirror"), "\n")
			if !strings.Contains(gaps, "ignored the blob filter") {
				t.Errorf("no gap for the ignored filter: %q", gaps)
			}
			dst := mustMirrorPath(t, env, "github", "third/nofilter")
			if _, err := os.Stat(dst); (c.want == "skipped") != os.IsNotExist(err) {
				t.Errorf("mirror directory present=%v", err == nil)
			}
		})
	}
}

// A commit too big for git's rename detection makes git log -p warn on
// stderr. gitleaks tolerates that warning, so the pre-scan check must too.
func TestAuthorsRenameLimitWarning(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	src := filepath.Join(t.TempDir(), "wide")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git := func(stdin string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("", "init", "-q", "-b", "main")
	git("", "config", "uploadpack.allowFilter", "true")
	git("", "config", "uploadpack.allowAnySHA1InWant", "true")
	// Bob adds 1100 files, Jane deletes them and adds 1100 others: past the
	// default rename limit, so git skips inexact rename detection and warns.
	var fi strings.Builder
	const n = 1100
	fmt.Fprintf(&fi, "commit refs/heads/main\nmark :1\nauthor bob <%s> 1700000000 +0000\ncommitter bob <%s> 1700000000 +0000\ndata 3\nbob\n", bobAddr, bobAddr)
	for i := 0; i < n; i++ {
		body := fmt.Sprintf("old file %d %s\n", i, synthB64(40, uint32(i)))
		fmt.Fprintf(&fi, "M 100644 inline old/%d.txt\ndata %d\n%s\n", i, len(body), body)
	}
	fmt.Fprintf(&fi, "commit refs/heads/main\nmark :2\nauthor jane <%s> 1700000100 +0000\ncommitter jane <%s> 1700000100 +0000\ndata 4\njane\nfrom :1\nD old\n", janeAddr, janeAddr)
	for i := 0; i < n; i++ {
		body := fmt.Sprintf("new file %d %s\n", i, synthB64(40, uint32(5000+i)))
		fmt.Fprintf(&fi, "M 100644 inline new/%d.txt\ndata %d\n%s\n", i, len(body), body)
	}
	tok := fakePAT(4242)
	body := "TOKEN=" + tok + "\n"
	fmt.Fprintf(&fi, "M 100644 inline new/jane.env\ndata %d\n%s\n", len(body), body)
	git(fi.String(), "fast-import", "--quiet")
	env := g10Env(t)
	id, out := newWorkRepo(t, env, "third/wide", map[string]any{"clone_url": "file://" + src})
	if err := allowAuthor(env, out, id, janeAddr, nil, "employee_commit_with_company_email"); err != nil {
		t.Fatal(err)
	}
	runJob(t, env, CodeMirror{}, id)
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	fs, _ := env.Store.Findings(id)
	found := false
	for _, f := range fs {
		found = found || f.Secret == tok
	}
	if !found {
		t.Errorf("jane's token not found (%d findings)", len(fs))
	}
}

// An authors mirror that is skipped on a later run keeps none of its
// author-only keys.
func TestAuthorsSkipClearsKeys(t *testing.T) {
	withFileProtocol(t)
	t.Setenv("MUNCHER_MAX_AUTHOR_BLOBS_MB", "1")
	env := g10Env(t)
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/later-skip")
	runJob(t, env, CodeMirror{}, id)
	if e, _ := env.Store.Entity(id); str(e.Data, "mirror") != mirrorAuthorsState || e.Data["mirror_authors"] == nil {
		t.Fatalf("first run: %v", e.Data["mirror"])
	}
	fx.commit(t, bobAddr, bobAddr, map[string]string{"bulk.txt": synthB64(2<<20, 5)}, "bob bulk")
	fx.git(t, nil, "config", "uploadpack.allowFilter", "false")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	if str(e.Data, "mirror") != "skipped" {
		t.Fatalf("second run: %v (%v)", e.Data["mirror"], e.Data["skip_reason"])
	}
	for _, k := range authorsKeys {
		if _, ok := e.Data[k]; ok {
			t.Errorf("key %s left on a skipped repo: %v", k, e.Data[k])
		}
	}
}

// A server that refuses blobs by id (protocol v0 without
// allowAnySHA1InWant) gets a full mirror and a gap saying so.
func TestAuthorsBlobsRefusedFallsBackToFull(t *testing.T) {
	withFileProtocol(t)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "protocol.version")
	t.Setenv("GIT_CONFIG_VALUE_0", "0")
	env := g10Env(t)
	fx := newG10Fixture(t)
	fx.git(t, nil, "config", "uploadpack.allowAnySHA1InWant", "false")
	id := g10Repo(t, env, fx, "third/refuse")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	if str(e.Data, "mirror") != "full" || e.Data["mirror_authors"] != nil {
		t.Fatalf("mirror %v, authors %v (%v)", e.Data["mirror"], e.Data["mirror_authors"], e.Data["skip_reason"])
	}
	gaps := strings.Join(jobGaps(t, env, id, "code_mirror"), "\n")
	if !strings.Contains(gaps, "mirrored in full instead") || !strings.Contains(gaps, "unadvertised object") {
		t.Errorf("gaps: %q", gaps)
	}
	if !hasObject(str(e.Data, "mirror_path"), fx.blob["carol"]) {
		t.Error("the full mirror lacks a third-party blob")
	}
}

// An authors mirror that a refresh turns into a full mirror (the remote now
// refuses blobs by id) is scanned again, even when gitleaks already ran for
// the new address before the refresh.
func TestAuthorsFallbackRequeuesScan(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	env := g10Env(t)
	s := env.Store
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/fallback")
	runJob(t, env, CodeMirror{}, id)
	doneJobs(t, s, id, "code_mirror")
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	doneJobs(t, s, id, "scan_gitleaks")
	e, _ := s.Entity(id)
	if err := allowAuthor(env, engine.NewOut(env, "gh_commit_email", e), id, kimAddr, []string{fx.sha["K1"]}, "employee_commit_with_company_email"); err != nil {
		t.Fatal(err)
	}
	// gitleaks runs first, on the authors mirror that has no blob of Kim's.
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	doneJobs(t, s, id, "scan_gitleaks")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "protocol.version")
	t.Setenv("GIT_CONFIG_VALUE_0", "0")
	fx.git(t, nil, "config", "uploadpack.allowAnySHA1InWant", "false")
	runJob(t, env, CodeMirror{}, id)
	if e, _ = s.Entity(id); str(e.Data, "mirror") != "full" {
		t.Fatalf("mirror %v", e.Data["mirror"])
	}
	if jobState(s, "scan_gitleaks", id) != "" {
		t.Fatal("the full mirror that replaced the authors mirror is not scanned again")
	}
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	fs, _ := s.Findings(id)
	if got := secretsOf(fx, fs); len(got["K1"]) == 0 {
		t.Errorf("kim's secret not found after the fallback: %v", labels(got))
	}
}

// Item 6: an authors mirror whose repo becomes the employee's is mirrored in
// full, loses the author-only keys, and every scanner accepts it.
func TestAuthorsScopeUpgrade(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	env := g10Env(t)
	s := env.Store
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/upgrade")
	runJob(t, env, CodeMirror{}, id)
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	doneJobs(t, s, id, mirrorJobsFor(store.Entity{Data: map[string]any{}})...)
	before, _ := s.Findings(id)
	e, _ := s.Entity(id)
	if err := setScope(env, engine.NewOut(env, "test", e), id, ScopeEmployee); err != nil {
		t.Fatal(err)
	}
	if e, _ = s.Entity(id); str(e.Data, "mirror") != "stale" || jobState(s, "code_mirror", id) != "" {
		t.Fatalf("not re-queued: mirror %v", e.Data["mirror"])
	}
	runJob(t, env, CodeMirror{}, id)
	e, _ = s.Entity(id)
	dst := str(e.Data, "mirror_path")
	if str(e.Data, "mirror") != "full" || isPartial(context.Background(), dst) || hasPromisorPack(dst) {
		t.Fatalf("not converted to full: %v", e.Data["mirror"])
	}
	for _, k := range authorsKeys {
		if _, ok := e.Data[k]; ok {
			t.Errorf("key %s left: %v", k, e.Data[k])
		}
	}
	if !hasObject(dst, fx.blob["lib"]) {
		t.Error("full mirror lacks a third-party blob")
	}
	for _, tool := range []string{"gitleaks", "trufflehog", kfTool} {
		if !(Scanner{Tool: tool}).Accepts(env, e) {
			t.Errorf("%s refuses the upgraded repo", tool)
		}
	}
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	after, _ := s.Findings(id)
	if len(after) < len(before) {
		t.Errorf("findings %d -> %d", len(before), len(after))
	}
	if got := secretsOf(fx, after); len(got["B1"]) == 0 {
		t.Error("the whole repo is in scope now: Bob's secret should be found")
	}
}

// Item 7: a full mirror made before G10 stays full.
func TestAuthorsLegacyFullKept(t *testing.T) {
	withFileProtocol(t)
	env := g10Env(t)
	fx := newG10Fixture(t)
	dst := mustMirrorPath(t, env, "github", "third/legacy")
	if err := MirrorFull(context.Background(), dst, "file://"+fx.src, nil, "main", gitx.Opts{}); err != nil {
		t.Fatal(err)
	}
	id := g10Repo(t, env, fx, "third/legacy")
	if _, _, err := env.Store.UpsertEntity(KRepo, "github", "third/legacy", "", map[string]any{"mirror": "full", "mirror_path": dst, "mirrored_scope": ScopeWorkEmail}, 2); err != nil {
		t.Fatal(err)
	}
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	if str(e.Data, "mirror") != "full" || hasPromisorPack(dst) || !hasObject(dst, fx.blob["lib"]) {
		t.Errorf("legacy mirror changed: %v", e.Data["mirror"])
	}
	if !(Scanner{Tool: "gitleaks"}).Accepts(env, e) || (Scanner{Tool: "trufflehog"}).Accepts(env, e) {
		t.Error("legacy work-email mirror: gitleaks only")
	}
}

// Item 8: an authors mirror counts as the original of a copy, and its copies
// are re-queued once it stops holding the work.
func TestAuthorsCopies(t *testing.T) {
	env := g10Env(t)
	s := env.Store
	orig, _, _ := s.UpsertEntity(KRepo, "github", "u1/tool", "u1/tool", map[string]any{
		"scope": ScopeWorkEmail, "mirror": mirrorAuthorsState, "mirror_path": "/x/u1", "work_shas": map[string]any{"d4": true}}, 2)
	cp, _, _ := s.UpsertEntity(KRepo, "github", "u2/tool", "u2/tool", map[string]any{
		"scope": ScopeWorkEmail, "work_shas": map[string]any{"d4": true}}, 2)
	e, _ := s.Entity(cp)
	if by, err := workCopyOf(s, e); err != nil || by != "u1/tool" {
		t.Fatalf("copy of %q (%v)", by, err)
	}
	if err := (CodeMirror{}).Run(context.Background(), env, e, engine.NewOut(env, "code_mirror", e)); err != nil {
		t.Fatal(err)
	}
	if e, _ = s.Entity(cp); str(e.Data, "mirror") != "skipped" || str(e.Data, "copy_of") != "u1/tool" {
		t.Fatalf("not skipped as a copy: %v", e.Data)
	}
	doneJobs(t, s, cp, "code_mirror")
	_, _, _ = s.UpsertEntity(KRepo, "github", "u1/tool", "", map[string]any{"mirror": "skipped"}, 2)
	if err := requeueCopies(s, "u1/tool"); err != nil {
		t.Fatal(err)
	}
	if jobState(s, "code_mirror", cp) != "" {
		t.Error("copy not re-queued")
	}
	_ = orig
	// A capped authors mirror skipped its oldest commits: it is no original.
	_, _, _ = s.UpsertEntity(KRepo, "github", "u1/tool", "", map[string]any{"mirror": mirrorAuthorsState, "authors_capped": true}, 2)
	e, _ = s.Entity(cp)
	if by, err := workCopyOf(s, e); err != nil || by != "" {
		t.Errorf("copy of a capped authors mirror: %q (%v)", by, err)
	}
	if holdsAllWork(map[string]any{"mirror": mirrorAuthorsState, "authors_capped": true}) || !holdsAllWork(map[string]any{"mirror": mirrorAuthorsState, "authors_capped": false}) {
		t.Error("holdsAllWork")
	}
}

// A capped authors mirror re-queues the repos skipped as its copies: the
// commits they hold may be past its cap.
func TestAuthorsCappedRequeuesCopies(t *testing.T) {
	withFileProtocol(t)
	t.Setenv("MUNCHER_MAX_AUTHOR_COMMITS", "1")
	env := g10Env(t)
	s := env.Store
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/orig")
	cp, _, _ := s.UpsertEntity(KRepo, "github", "u2/copy", "u2/copy", map[string]any{
		"scope": ScopeWorkEmail, "mirror": "skipped", "copy_of": "third/orig", "work_shas": map[string]any{fx.sha["J1"]: true}}, 2)
	doneJobs(t, s, cp, "code_mirror")
	runJob(t, env, CodeMirror{}, id)
	if e, _ := s.Entity(id); e.Data["authors_capped"] != true {
		t.Fatalf("not capped: %v", e.Data["authors_capped"])
	}
	if jobState(s, "code_mirror", cp) != "" {
		t.Error("the copy of a capped mirror was not re-queued")
	}
}

// Mirror refresh, scan and a new allowed author on one repo at once: the
// mirror lock serializes the git work (run with -race).
func TestAuthorsRefreshScanRace(t *testing.T) {
	needGitleaks(t)
	withFileProtocol(t)
	env := g10Env(t)
	fx := newG10Fixture(t)
	id := g10Repo(t, env, fx, "third/race")
	runJob(t, env, CodeMirror{}, id)
	e, _ := env.Store.Entity(id)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 2; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			cur, _ := env.Store.Entity(id)
			errs <- CodeMirror{}.Run(context.Background(), env, cur, engine.NewOut(env, "code_mirror", cur))
		}()
		go func() {
			defer wg.Done()
			errs <- Scanner{Tool: "gitleaks"}.Run(context.Background(), env, e, engine.NewOut(env, "scan_gitleaks", e))
		}()
		go func() {
			defer wg.Done()
			errs <- allowAuthor(env, engine.NewOut(env, "gh_commit_email", e), id, kimAddr, []string{fx.sha["K1"]}, "employee_commit_with_company_email")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	runJob(t, env, CodeMirror{}, id)
	runJob(t, env, Scanner{Tool: "gitleaks"}, id)
	fs, _ := env.Store.Findings(id)
	if got := secretsOf(fx, fs); len(got["K1"]) == 0 || len(got["J1"]) != 1 {
		t.Errorf("after the race: %v", labels(got))
	}
}

func TestDiffBlobs(t *testing.T) {
	z := strings.Repeat("0", 40)
	o := func(c byte) string { return strings.Repeat(string(c), 40) }
	// git log -p prints a deletion's lines and both sides of a change; a
	// submodule has no blob.
	scanB, added := diffBlobs([]rawChange{
		{OldMode: "100644", NewMode: "000000", OldOID: o('a'), NewOID: z, Status: "D", Path: "gone"},
		{OldMode: "100644", NewMode: "100644", OldOID: o('b'), NewOID: o('c'), Status: "M", Path: "mod"},
		{OldMode: "160000", NewMode: "160000", OldOID: o('d'), NewOID: o('e'), Status: "M", Path: "sub"},
		{OldMode: "000000", NewMode: "120000", OldOID: z, NewOID: o('f'), Status: "A", Path: "link"},
	})
	if !equalStrings(scanB, []string{o('a'), o('b'), o('c'), o('f')}) || len(added) != 2 || added["mod"] != o('c') || added["link"] != o('f') {
		t.Errorf("changes: %v %v", scanB, added)
	}
}

func TestParseDiffTree(t *testing.T) {
	c := strings.Repeat("1", 40)
	in := c + "\x00:000000 100644 " + strings.Repeat("0", 40) + " " + strings.Repeat("2", 40) + " A\x00dir/a b\x00" +
		":100644 000000 " + strings.Repeat("3", 40) + " " + strings.Repeat("0", 40) + " D\x00x\ty\x00"
	got := parseDiffTree([]byte(in))
	if len(got[c]) != 2 || got[c][0].Path != "dir/a b" || got[c][1].Path != "x\ty" || got[c][1].Status != "D" {
		t.Errorf("%+v", got)
	}
}

func TestParseTreeBatch(t *testing.T) {
	id := make([]byte, 20)
	id[19] = 0xab
	tree := append([]byte("100644 gen.sh\x00"), id...)
	tree = append(tree, append([]byte("40000 sub\x00"), id...)...)
	in := []byte(strings.Repeat("e", 40) + " tree " + strconv.Itoa(len(tree)) + "\n")
	in = append(in, tree...)
	in = append(in, []byte("\nabc:x missing\n")...)
	got, err := parseTreeBatch(in, 20)
	if err != nil || len(got) != 2 || len(got[0]) != 2 || got[0][0].Name != "gen.sh" || got[0][0].OID != strings.Repeat("00", 19)+"ab" || got[1] != nil {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := parseTreeBatch([]byte(strings.Repeat("e", 40)+" tree 99\nshort"), 20); err == nil {
		t.Error("truncated body accepted")
	}
}

func TestParseAuthorLog(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	got := parseAuthorLog([]byte(a + "\x1f" + b + "\x1f1700000000\x1f2023-11-14T22:13:20Z\n" + b + "\x1f\x1f1\x1fx\nbad line\n"))
	if len(got) != 2 || got[0].SHA != a || len(got[0].Parents) != 1 || got[0].Time != 1700000000 || len(got[1].Parents) != 0 {
		t.Errorf("%+v", got)
	}
}

func FuzzParseDiffTree(f *testing.F) {
	f.Add([]byte(strings.Repeat("1", 40) + "\x00:000000 100644 " + strings.Repeat("0", 40) + " " + strings.Repeat("2", 40) + " A\x00p\x00"))
	f.Add([]byte(":\x00\x00:1 2 3 4 5"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for c, chs := range parseDiffTree(b) {
			if !reObjectID.MatchString(c) {
				t.Fatalf("commit key %q", c)
			}
			scanB, added := diffBlobs(chs)
			if len(added) > len(chs) || len(scanB) > 2*len(chs) {
				t.Fatal("more blobs than changes")
			}
		}
	})
}

func FuzzParseTreeBatch(f *testing.F) {
	id := make([]byte, 20)
	tree := append([]byte("100644 a\x00"), id...)
	f.Add(append([]byte(strings.Repeat("e", 40)+" tree "+strconv.Itoa(len(tree))+"\n"), append(tree, '\n')...), 20)
	f.Add([]byte("x missing\n"), 32)
	f.Add([]byte("x tree -1\n"), 20)
	f.Fuzz(func(t *testing.T, b []byte, n int) {
		if n != 20 && n != 32 {
			n = 20
		}
		trees, _ := parseTreeBatch(b, n)
		for _, items := range trees {
			for _, it := range items {
				if len(it.OID) != 2*n {
					t.Fatalf("oid %q", it.OID)
				}
			}
		}
	})
}

func FuzzParseLsTree(f *testing.F) {
	f.Add([]byte("100644 blob " + strings.Repeat("a", 40) + "\tx y\x00040000 tree " + strings.Repeat("b", 40) + "\td\x00"))
	f.Add([]byte("\t\x00 \t"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, e := range parseLsTree(b) {
			if e.Path == "" || e.Type == "" {
				t.Fatalf("empty field: %+v", e)
			}
		}
	})
}

func FuzzParseAuthorLog(f *testing.F) {
	f.Add([]byte(strings.Repeat("a", 40) + "\x1f\x1f1\x1fd\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, c := range parseAuthorLog(b) {
			if !reObjectID.MatchString(c.SHA) {
				t.Fatalf("sha %q", c.SHA)
			}
		}
	})
}

func TestScanBatchStraddle(t *testing.T) {
	body := strings.Repeat("x", 70<<10-3) + "PRIVATE KEY" + "tail"
	in := strings.Repeat("a", 40) + " blob " + strconv.Itoa(len(body)) + "\n" + body + "\n" +
		strings.Repeat("b", 40) + " blob 3\nkey\n" + strings.Repeat("c", 40) + " missing\n"
	out := map[string]bool{}
	if err := scanBatch(bufio.NewReader(strings.NewReader(in)), []byte("private key"), out); err != nil {
		t.Fatal(err)
	}
	if !out[strings.Repeat("a", 40)] || len(out) != 1 {
		t.Errorf("%v", out)
	}
}

func FuzzScanBatch(f *testing.F) {
	f.Add([]byte(strings.Repeat("a", 40) + " blob 11\nprivate key\n"))
	f.Add([]byte("x blob 99999\nshort"))
	f.Fuzz(func(t *testing.T, b []byte) {
		out := map[string]bool{}
		_ = scanBatch(bufio.NewReader(bytes.NewReader(b)), []byte("private key"), out)
		for id := range out {
			if !bytes.Contains(bytes.ToLower(b), []byte("private key")) {
				t.Fatalf("%q marked without the needle", id)
			}
		}
	})
}
