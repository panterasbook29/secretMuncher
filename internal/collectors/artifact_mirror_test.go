package collectors

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// All package names, addresses and values below are synthetic. acme.com is
// testEnv's seed domain.

// amServer is a registry file host: it serves archives by path and counts
// requests. A path can carry its own handler (redirects, removals).
type amServer struct {
	srv   *httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	hooks map[string]http.HandlerFunc
	hits  map[string]int
}

func newAMServer(t *testing.T) *amServer {
	t.Helper()
	s := &amServer{files: map[string][]byte{}, hooks: map[string]http.HandlerFunc{}, hits: map[string]int{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		body, ok := s.files[r.URL.Path]
		hook := s.hooks[r.URL.Path]
		s.mu.Unlock()
		switch {
		case hook != nil:
			hook(w, r)
		case !ok:
			http.NotFound(w, r)
		default:
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(s.srv.Close)
	old := RegistryBases
	RegistryBases.NPM, RegistryBases.PyPI = s.srv.URL, s.srv.URL
	t.Cleanup(func() { RegistryBases = old })
	return s
}

func (s *amServer) put(p string, body []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[p] = body
	return s.srv.URL + p
}

func (s *amServer) hook(p string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hooks[p] = h
}

func (s *amServer) hit(p string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[p]
}

// amEntry is one tar member. typ 0 means a regular file.
type amEntry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func amTgz(t *testing.T, es ...amEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg, ModTime: time.Unix(499162500, 0)}
		if e.mode != 0 {
			h.Mode = e.mode
		}
		if e.typ != 0 {
			h.Typeflag, h.Linkname, h.Size = e.typ, e.link, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func amZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func amSRI(b []byte) string {
	sum := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func amSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

var amT0 = time.Date(2022, 3, 1, 12, 0, 0, 0, time.UTC)

// amNPMVersion serves an npm tarball and returns its data.versions record,
// shaped like packages.go writes it.
func amNPMVersion(s *amServer, name, v string, at time.Time, publisher string, tgz []byte) map[string]any {
	base := name[strings.LastIndex(name, "/")+1:]
	u := s.put("/"+name+"/-/"+base+"-"+v+".tgz", tgz)
	rec := map[string]any{"version": v, "publisher": publisher, "deprecated": false,
		"files": []any{map[string]any{"url": u, "filename": base + "-" + v + ".tgz", "digest": amSRI(tgz), "size": float64(len(tgz)), "kind": "tgz"}}}
	if !at.IsZero() {
		rec["time"] = at.Format(time.RFC3339)
	}
	return rec
}

// amPackage upserts a collected package repo the way packages.go leaves it.
func amPackage(t *testing.T, env *engine.Env, platform, key, scope, latest string, versions ...map[string]any) store.Entity {
	t.Helper()
	vs := make([]any, len(versions))
	for i, v := range versions {
		vs[i] = v
	}
	data := map[string]any{"artifact": platform, "scope": scope, "name": key, "latest": latest, "versions": vs}
	id, _, err := env.Store.UpsertEntity(KRepo, platform, key, key, data, 2)
	if err != nil {
		t.Fatal(err)
	}
	return amEntity(t, env, id)
}

func amEntity(t *testing.T, env *engine.Env, id int64) store.Entity {
	t.Helper()
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// amSetVersions replaces data.versions (packages.go writes the whole list).
func amSetVersions(t *testing.T, env *engine.Env, e store.Entity, latest string, versions ...map[string]any) store.Entity {
	t.Helper()
	vs := make([]any, len(versions))
	for i, v := range versions {
		vs[i] = v
	}
	if _, _, err := env.Store.UpsertEntity(KRepo, e.Platform, e.Key, "", map[string]any{"versions": vs, "latest": latest}, 2); err != nil {
		t.Fatal(err)
	}
	return amEntity(t, env, e.ID)
}

// amRun runs artifact_mirror on the entity as the store has it now.
func amRun(t *testing.T, ctx context.Context, env *engine.Env, id int64) error {
	t.Helper()
	e := amEntity(t, env, id)
	c := ArtifactMirror{}
	if !c.Accepts(env, e) {
		t.Fatalf("artifact_mirror does not accept %s/%s", e.Platform, e.Key)
	}
	return c.Run(ctx, env, e, engine.NewOut(env, c.Name(), e))
}

// amGit runs git on a bare repo and returns its trimmed output.
func amGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"--git-dir=" + dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// amCommits maps version -> commit id from data.commits.
func amCommits(e store.Entity) map[string]string {
	out := map[string]string{}
	cs, _ := e.Data["commits"].(map[string]any)
	for sha, x := range cs {
		c, _ := x.(map[string]any)
		if v := str(c, "v"); v != "" && !boolean(c, "latest_restore") {
			out[v] = sha
		}
	}
	return out
}

func amBuilt(e store.Entity) []string {
	var out []string
	l, _ := e.Data["built"].([]any)
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func amAddFinding(t *testing.T, env *engine.Env, repo int64, commit string) {
	t.Helper()
	if _, err := env.Store.AddFinding(store.Finding{RepoID: repo, Scanner: "gitleaks", Rule: "generic-api-key", SecretHash: "h-" + commit[:8],
		Secret: "synthetic", File: "x.js", Commit: commit, Line: 1, OnBranch: -1, InHead: -1}); err != nil {
		t.Fatal(err)
	}
}

func amFindingCount(t *testing.T, env *engine.Env, repo int64) int {
	t.Helper()
	fs, err := env.Store.Findings(repo)
	if err != nil {
		t.Fatal(err)
	}
	return len(fs)
}

var amScans = []string{"scan_gitleaks", "scan_trufflehog", "scan_kingfisher"}

func amScansDone(t *testing.T, env *engine.Env, id int64) bool {
	t.Helper()
	for _, j := range amScans {
		if jobState(env.Store, j, id) != "done" {
			return false
		}
	}
	return true
}

func amPkgTgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	var es []amEntry
	for _, n := range names {
		es = append(es, amEntry{name: "package/" + n, body: files[n]})
	}
	return amTgz(t, es...)
}

// TestArtifactMirrorBuildAppend: two versions become two commits under
// MirrorPath with the publisher as author, the top directory stripped, a
// tag per version and the version map in data.commits. A rerun changes
// nothing (same ids, scans not queued). A newer version is appended: the
// old ids and findings stay, and the scans run again.
func TestArtifactMirrorBuildAppend(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	v1 := amNPMVersion(s, "acme-widgets", "1.0.0", amT0, "jdoe <jdoe@acme.com>",
		amPkgTgz(t, map[string]string{"index.js": "module.exports = 1\n", ".env": "API_TOKEN=Q7mZpL2xVb9KtR4n\n"}))
	v2 := amNPMVersion(s, "acme-widgets", "1.1.0", amT0.Add(24*time.Hour), "bob <bob@acme.com>",
		amPkgTgz(t, map[string]string{"index.js": "module.exports = 2\n"}))
	e := amPackage(t, env, "npm", "acme-widgets", ScopeCompany, "1.1.0", v1, v2)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	dst := mustMirrorPath(t, env, "npm", "acme-widgets")
	if str(e.Data, "mirror") != "full" || str(e.Data, "mirror_path") != dst || str(e.Data, "mirrored_scope") != ScopeCompany {
		t.Fatalf("mirror state: %v %v %v", e.Data["mirror"], e.Data["mirror_path"], e.Data["mirrored_scope"])
	}
	if got := amBuilt(e); !slices.Equal(got, []string{"1.0.0", "1.1.0"}) {
		t.Fatalf("built %v", got)
	}
	ids := amCommits(e)
	if amGit(t, dst, "rev-parse", "refs/tags/1.0.0") != ids["1.0.0"] || amGit(t, dst, "rev-parse", "HEAD") != ids["1.1.0"] {
		t.Fatalf("tags or HEAD do not match data.commits %v", ids)
	}
	if got := amGit(t, dst, "log", "-1", "--format=%an <%ae>|%cn <%ce>|%aI", ids["1.0.0"]); got != "jdoe <jdoe@acme.com>|secretMuncher <artifact@muncher.invalid>|2022-03-01T12:00:00Z" {
		t.Errorf("1.0.0 identity: %q", got)
	}
	if got := amGit(t, dst, "ls-tree", "-r", "--name-only", ids["1.0.0"]); got != ".env\nindex.js" {
		t.Errorf("1.0.0 tree: %q", got)
	}
	cs, _ := e.Data["commits"].(map[string]any)
	c1, _ := cs[ids["1.0.0"]].(map[string]any)
	if str(c1, "prefix") != "package" || str(c1, "kind") != "tgz" || !strings.HasPrefix(str(c1, "src"), s.srv.URL+"/") || str(c1, "publisher") != "jdoe <jdoe@acme.com>" {
		t.Errorf("commit info: %v", c1)
	}
	if kb, _ := e.Data["disk_kb"].(float64); kb <= 0 {
		t.Errorf("disk_kb %v", e.Data["disk_kb"])
	}

	// Rerun: nothing new, nothing queued, nothing downloaded.
	doneJobs(t, env.Store, e.ID, amScans...)
	amAddFinding(t, env, e.ID, ids["1.0.0"])
	before := s.hit("/acme-widgets/-/acme-widgets-1.0.0.tgz")
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if !amScansDone(t, env, e.ID) || !amMapsEqual(amCommits(e), ids) || s.hit("/acme-widgets/-/acme-widgets-1.0.0.tgz") != before {
		t.Fatalf("rerun changed something: commits %v, scans done %v", amCommits(e), amScansDone(t, env, e.ID))
	}

	// A newer version is appended.
	v3 := amNPMVersion(s, "acme-widgets", "1.2.0", amT0.Add(48*time.Hour), "jdoe <jdoe@acme.com>",
		amPkgTgz(t, map[string]string{"index.js": "module.exports = 3\n"}))
	e = amSetVersions(t, env, e, "1.2.0", v1, v2, v3)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	got := amCommits(e)
	if got["1.0.0"] != ids["1.0.0"] || got["1.1.0"] != ids["1.1.0"] || got["1.2.0"] == "" {
		t.Fatalf("append changed old ids: %v -> %v", ids, got)
	}
	if amScansDone(t, env, e.ID) {
		t.Error("scans not queued after an append")
	}
	if amFindingCount(t, env, e.ID) != 1 {
		t.Error("an append dropped findings")
	}
}

func amMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestArtifactMirrorRebuild: a version older than the newest built one
// cannot be appended. The chain is rebuilt from scratch with the old
// versions kept (one no longer listed), the repo's findings are dropped and
// its scans queued, and rebuild_pending is cleared.
func TestArtifactMirrorRebuild(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	mk := func(v string, day int) map[string]any {
		return amNPMVersion(s, "acme-cli", v, amT0.Add(time.Duration(day)*24*time.Hour), "jdoe <jdoe@acme.com>",
			amPkgTgz(t, map[string]string{"cli.js": "v" + v + "\n"}))
	}
	v1, v2, v3 := mk("1.0.0", 0), mk("1.1.0", 1), mk("1.2.0", 2)
	e := amPackage(t, env, "npm", "acme-cli", ScopeEmployee, "1.2.0", v2, v3)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	old := amCommits(e)
	amAddFinding(t, env, e.ID, old["1.1.0"])
	doneJobs(t, env.Store, e.ID, amScans...)

	// The window now lists the first version and drops 1.1.0.
	e = amSetVersions(t, env, e, "1.2.0", v1, v3)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if got := amBuilt(e); !slices.Equal(got, []string{"1.0.0", "1.1.0", "1.2.0"}) {
		t.Fatalf("built %v", got)
	}
	now := amCommits(e)
	if now["1.1.0"] == old["1.1.0"] || len(now) != 3 {
		t.Errorf("chain not rebuilt: %v -> %v", old, now)
	}
	if cs, _ := e.Data["commits"].(map[string]any); cs[old["1.1.0"]] != nil || len(cs) != 3 {
		t.Errorf("old commit ids left in data.commits: %v", cs)
	}
	if amFindingCount(t, env, e.ID) != 0 || amScansDone(t, env, e.ID) {
		t.Error("rebuild kept findings or did not queue the scans")
	}
	if e.Data["rebuild_pending"] != nil {
		t.Error("rebuild_pending left set")
	}
	if u, _ := e.Data["unlisted"].([]any); len(u) != 1 || u[0] != "1.1.0" {
		t.Errorf("unlisted %v", e.Data["unlisted"])
	}
	dst := mustMirrorPath(t, env, "npm", "acme-cli")
	if amGit(t, dst, "rev-parse", "HEAD") != now["1.2.0"] || amGit(t, dst, "rev-list", "--count", "HEAD") != "3" {
		t.Error("HEAD is not the newest version of a 3-commit chain")
	}
}

// TestArtifactMirrorRebuildStopped: a rebuild interrupted before it reaches
// versions the registry no longer lists keeps their records, so the next run
// puts them back instead of losing them. A kept version that is gone from the
// registry by then is a gap, its record is dropped, and later runs do not
// ask for it again.
func TestArtifactMirrorRebuildStopped(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	mk := func(v string, day int) map[string]any {
		return amNPMVersion(s, "acme-core", v, amT0.Add(time.Duration(day)*24*time.Hour), "jdoe <jdoe@acme.com>",
			amPkgTgz(t, map[string]string{"core.js": "v" + v + "\n"}))
	}
	v0, v1, v2, v3, v4 := mk("0.9.0", 0), mk("1.0.0", 1), mk("1.1.0", 2), mk("1.2.0", 3), mk("1.3.0", 4)
	e := amPackage(t, env, "npm", "acme-core", ScopeCompany, "1.3.0", v1, v2, v3, v4)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	old := amCommits(amEntity(t, env, e.ID))
	amAddFinding(t, env, e.ID, old["1.2.0"])

	// The window moves back to 0.9.0 and drops 1.0.0 to 1.2.0. The rebuild
	// is cancelled while it downloads 1.1.0.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p2 := "/acme-core/-/acme-core-1.1.0.tgz"
	body := s.files[p2]
	s.hook(p2, func(w http.ResponseWriter, r *http.Request) {
		cancel()
		_, _ = w.Write(body)
	})
	e = amSetVersions(t, env, e, "1.3.0", v0, v4)
	if err := amRun(t, ctx, env, e.ID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run: %v", err)
	}
	e = amEntity(t, env, e.ID)
	if got := amBuilt(e); !slices.Equal(got, []string{"0.9.0", "1.0.0"}) {
		t.Fatalf("built after the cancel: %v", got)
	}
	if !boolean(e.Data, "rebuild_pending") {
		t.Error("rebuild_pending cleared by an interrupted rebuild")
	}
	cs, _ := e.Data["commits"].(map[string]any)
	if cs[old["1.2.0"]] == nil || cs[old["1.1.0"]] == nil || cs[old["1.0.0"]] != nil {
		t.Errorf("records of versions not rebuilt yet: %v", cs)
	}

	// 1.2.0 is removed from the registry before the next run.
	s.hook(p2, nil)
	p3 := "/acme-core/-/acme-core-1.2.0.tgz"
	s.hook(p3, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if got := amBuilt(e); !slices.Equal(got, []string{"0.9.0", "1.0.0", "1.1.0", "1.3.0"}) {
		t.Fatalf("built after the resumed rebuild: %v", got)
	}
	if cs, _ := e.Data["commits"].(map[string]any); len(cs) != 4 {
		t.Errorf("data.commits after the rebuild: %v", cs)
	}
	if !strings.Contains(gapsOf(t, env), "1.2.0 not built: file gone from the registry") {
		t.Error("no gap for the version that is gone")
	}
	if amFindingCount(t, env, e.ID) != 0 || e.Data["rebuild_pending"] != nil {
		t.Error("the finished rebuild kept the old findings or rebuild_pending")
	}
	hits := s.hit(p3)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	if s.hit(p3) != hits {
		t.Error("the gone version was asked for again")
	}
}

// TestArtifactMirrorHostileArchive: traversal names, an absolute path, a
// symlink, a .git member and a 2 GB declared entry never leave the archive.
// The safe file is built, nothing lands outside the mirror, and every
// skipped entry is a counted gap.
func TestArtifactMirrorHostileArchive(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	good := amTgz(t,
		amEntry{name: "package/index.js", body: "ok\n"},
		amEntry{name: "package/../../../amEvilOutside.txt", body: "x"},
		amEntry{name: "/tmp/amEvilAbsolute.txt", body: "x"},
		amEntry{name: "package/link", typ: tar.TypeSymlink, link: "/etc/passwd"},
		amEntry{name: "package/hard", typ: tar.TypeLink, link: "package/index.js"},
		amEntry{name: "package/.git/config", body: "[core]\n"},
	)
	// A header that declares 2 GB with almost nothing behind it.
	var hdr bytes.Buffer
	tw := tar.NewWriter(&hdr)
	if err := tw.WriteHeader(&tar.Header{Name: "package/huge.bin", Mode: 0o644, Size: 2 << 30, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	raw := amGunzip(t, good)
	raw = append(raw[:len(raw)-1024], hdr.Bytes()[:512]...) // drop the end blocks, add the header
	raw = append(raw, bytes.Repeat([]byte{'A'}, 4096)...)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	v := amNPMVersion(s, "acme-evil", "1.0.0", amT0, "jdoe <jdoe@acme.com>", gz.Bytes())
	e := amPackage(t, env, "npm", "acme-evil", ScopeCompany, "1.0.0", v)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	dst := mustMirrorPath(t, env, "npm", "acme-evil")
	if got := amGit(t, dst, "ls-tree", "-r", "--name-only", "HEAD"); got != "index.js" {
		t.Errorf("tree %q", got)
	}
	root := filepath.Dir(filepath.Dir(env.Run.Path))
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.Contains(d.Name(), "amEvil") {
			t.Errorf("archive member written to disk: %s", p)
		}
		return nil
	})
	if _, err := os.Stat("/tmp/amEvilAbsolute.txt"); err == nil {
		t.Error("absolute member written")
	}
	gaps := gapsOf(t, env)
	for _, want := range []string{"archive entries not kept", "symlink 1", "parent directory reference 1", "absolute path 1", "git metadata name 1", "hard link 1", "archive damaged"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("gaps lack %q:\n%s", want, gaps)
		}
	}
	sk, _ := e.Data["skipped"].(map[string]any)
	if m, _ := sk["1.0.0"].(map[string]any); pkgInt(m["symlink"]) != 1 && m["symlink"] != float64(1) {
		t.Errorf("data.skipped %v", e.Data["skipped"])
	}
}

func amGunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := out.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestArtifactMirrorRefusals: a digest mismatch stores nothing, a URL off
// the registry's file hosts is never requested, a redirect is not followed,
// a removed file is a gap. Each is a gap and the good version is built.
func TestArtifactMirrorRefusals(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	var elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write(amPkgTgz(t, map[string]string{"a.js": "x"}))
	}))
	defer other.Close()

	mk := func(v string, day int) map[string]any {
		return amNPMVersion(s, "acme-ui", v, amT0.Add(time.Duration(day)*time.Hour), "jdoe <jdoe@acme.com>",
			amPkgTgz(t, map[string]string{"ui.js": "v" + v + "\n"}))
	}
	bad, offHost, moved, gone, ok := mk("1.0.0", 0), mk("1.1.0", 1), mk("1.2.0", 2), mk("1.3.0", 3), mk("1.4.0", 4)
	bad["files"].([]any)[0].(map[string]any)["digest"] = amSRI([]byte("something else"))
	offHost["files"].([]any)[0].(map[string]any)["url"] = "https://files.example.invalid/acme-ui-1.1.0.tgz"
	s.hook("/acme-ui/-/acme-ui-1.2.0.tgz", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/acme-ui-1.2.0.tgz", http.StatusFound)
	})
	s.hook("/acme-ui/-/acme-ui-1.3.0.tgz", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	e := amPackage(t, env, "npm", "acme-ui", ScopeCompany, "1.4.0", bad, offHost, moved, gone, ok)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if got := amBuilt(e); !slices.Equal(got, []string{"1.4.0"}) {
		t.Fatalf("built %v", got)
	}
	if elsewhere.Load() != 0 {
		t.Errorf("%d requests left the registry's file hosts", elsewhere.Load())
	}
	gaps := gapsOf(t, env)
	for _, want := range []string{"1.0.0 not built: digest mismatch", "1.1.0 not built:", "not an artifact host", "1.2.0 not built: the file host answered HTTP 302", "1.3.0 not built: file gone from the registry (HTTP 404)"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("gaps lack %q:\n%s", want, gaps)
		}
	}
	failed, _ := e.Data["versions_failed"].(map[string]any)
	if len(failed) != 4 || failed["1.4.0"] != nil {
		t.Errorf("versions_failed %v", failed)
	}
	if strings.Contains(gaps, "?") {
		t.Errorf("a gap holds a query string:\n%s", gaps)
	}
}

// TestArtifactMirrorUnverifiedDigest: a version without a digest (npm sha1
// only) is built, and the missing check is a gap.
func TestArtifactMirrorUnverifiedDigest(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	v := amNPMVersion(s, "acme-old", "0.1.0", amT0, "", amPkgTgz(t, map[string]string{"a.js": "1"}))
	v["files"].([]any)[0].(map[string]any)["digest"] = ""
	e := amPackage(t, env, "npm", "acme-old", ScopeCompany, "0.1.0", v)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	if got := amBuilt(amEntity(t, env, e.ID)); !slices.Equal(got, []string{"0.1.0"}) {
		t.Fatalf("built %v", got)
	}
	if !strings.Contains(gapsOf(t, env), "0.1.0: download not verified") {
		t.Error("no gap for the unverified download")
	}
	dst := mustMirrorPath(t, env, "npm", "acme-old")
	if got := amGit(t, dst, "log", "-1", "--format=%an <%ae>"); got != "secretMuncher <artifact@muncher.invalid>" {
		t.Errorf("author without a publisher: %q", got)
	}
}

// TestArtifactMirrorInterrupted: a job cancelled after the first version
// keeps it on disk, a leftover build directory is cleaned up, and the next
// run finishes with the same commit ids a clean build gives.
func TestArtifactMirrorInterrupted(t *testing.T) {
	build := func(cancelOn string) (*engine.Env, store.Entity, error) {
		env := pkgEnv(t)
		s := newAMServer(t)
		mk := func(v string, day int) map[string]any {
			return amNPMVersion(s, "acme-api", v, amT0.Add(time.Duration(day)*time.Hour), "jdoe <jdoe@acme.com>",
				amPkgTgz(t, map[string]string{"api.js": "v" + v + "\n"}))
		}
		vs := []map[string]any{mk("1.0.0", 0), mk("1.1.0", 1), mk("1.2.0", 2)}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if cancelOn != "" {
			p := "/acme-api/-/acme-api-" + cancelOn + ".tgz"
			body := s.files[p]
			s.hook(p, func(w http.ResponseWriter, r *http.Request) {
				cancel()
				_, _ = w.Write(body)
			})
		}
		e := amPackage(t, env, "npm", "acme-api", ScopeCompany, "1.2.0", vs...)
		err := amRun(t, ctx, env, e.ID)
		if cancelOn != "" {
			s.hook("/acme-api/-/acme-api-"+cancelOn+".tgz", nil)
		}
		return env, amEntity(t, env, e.ID), err
	}
	_, clean, err := build("")
	if err != nil {
		t.Fatal(err)
	}
	env, e, err := build("1.1.0")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run: %v", err)
	}
	if got := amBuilt(e); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatalf("kept after cancel: %v", got)
	}
	dst := mustMirrorPath(t, env, "npm", "acme-api")
	leftover := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".build-123")
	if err := os.MkdirAll(filepath.Join(leftover, "objects"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if !amMapsEqual(amCommits(e), amCommits(clean)) {
		t.Errorf("resumed chain differs from a clean build:\n%v\n%v", amCommits(e), amCommits(clean))
	}
	if _, err := os.Stat(leftover); err == nil {
		t.Error("leftover build directory not removed")
	}
}

// TestArtifactMirrorUnpublished: a version built earlier and removed from
// the registry stays in the chain and is not asked for again. A newer
// version is still appended.
func TestArtifactMirrorUnpublished(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	mk := func(v string, day int) map[string]any {
		return amNPMVersion(s, "acme-sdk", v, amT0.Add(time.Duration(day)*time.Hour), "jdoe <jdoe@acme.com>",
			amPkgTgz(t, map[string]string{"sdk.js": "v" + v + "\n"}))
	}
	v1, v2, v3 := mk("1.0.0", 0), mk("1.1.0", 1), mk("1.2.0", 2)
	e := amPackage(t, env, "npm", "acme-sdk", ScopeCompany, "1.1.0", v1, v2)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	ids := amCommits(amEntity(t, env, e.ID))
	p1 := "/acme-sdk/-/acme-sdk-1.0.0.tgz"
	s.hook(p1, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	hits := s.hit(p1)
	e = amSetVersions(t, env, e, "1.2.0", v2, v3)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if got := amBuilt(e); !slices.Equal(got, []string{"1.0.0", "1.1.0", "1.2.0"}) {
		t.Fatalf("built %v", got)
	}
	if amCommits(e)["1.0.0"] != ids["1.0.0"] || s.hit(p1) != hits {
		t.Error("the unpublished version was rebuilt or requested again")
	}
}

// TestArtifactMirrorLatestRestore: a backport published after the latest
// version gets a restore commit on top, so HEAD holds latest's tree, and
// the restore commit is mapped to latest in data.commits.
func TestArtifactMirrorLatestRestore(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	v2 := amNPMVersion(s, "acme-lib", "2.0.0", amT0, "jdoe <jdoe@acme.com>", amPkgTgz(t, map[string]string{"lib.js": "two\n"}))
	v1 := amNPMVersion(s, "acme-lib", "1.9.9", amT0.Add(time.Hour), "jdoe <jdoe@acme.com>", amPkgTgz(t, map[string]string{"lib.js": "backport\n"}))
	e := amPackage(t, env, "npm", "acme-lib", ScopeCompany, "2.0.0", v2, v1)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	dst := mustMirrorPath(t, env, "npm", "acme-lib")
	if got := amGit(t, dst, "show", "HEAD:lib.js"); got != "two" {
		t.Errorf("HEAD holds %q, want latest's tree", got)
	}
	head := amGit(t, dst, "rev-parse", "HEAD")
	cs, _ := e.Data["commits"].(map[string]any)
	if c, _ := cs[head].(map[string]any); str(c, "v") != "2.0.0" || !boolean(c, "latest_restore") {
		t.Errorf("restore commit info %v", cs[head])
	}
	if str(e.Data, "latest_built") != "2.0.0" {
		t.Errorf("latest_built %v", e.Data["latest_built"])
	}
}

// TestArtifactMirrorPyPI: an sdist and a pure wheel. The sdist's top
// directory is stripped and recorded, the wheel's dist-info gets a stable
// name, and each commit's author is the address its own metadata declares.
func TestArtifactMirrorPyPI(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	sdist := amTgz(t,
		amEntry{name: "acme_tools-1.0/PKG-INFO", body: "Metadata-Version: 2.1\nName: acme-tools\nVersion: 1.0\nAuthor: Jane Doe\nAuthor-email: jane.doe@acme.com\n\nlong description\nAuthor-email: spoof@other.example\n"},
		amEntry{name: "acme_tools-1.0/acme_tools/settings.py", body: "DEBUG = False\n"},
	)
	wheel := amZip(t, map[string]string{
		"acme_tools/__init__.py":                 "VERSION = '1.1'\n",
		"acme_tools-1.1.dist-info/METADATA":      "Metadata-Version: 2.1\nName: acme-tools\nVersion: 1.1\nMaintainer-email: \"Bob Roe\" <bob.roe@acme.com>\n",
		"acme_tools-1.1.dist-info/RECORD":        "acme_tools/__init__.py,sha256=AbCd,20\n",
		"acme_tools-1.1.dist-info/top_level.txt": "acme_tools\n",
	})
	u1 := s.put("/packages/ab/cd/acme_tools-1.0.tar.gz", sdist)
	u2 := s.put("/packages/ab/cd/acme_tools-1.1-py3-none-any.whl", wheel)
	rec := func(v, u, fn, kind string, b []byte, at time.Time) map[string]any {
		return map[string]any{"version": v, "time": at.Format(time.RFC3339), "yanked": false,
			"files": []any{map[string]any{"url": u, "filename": fn, "digest": amSHA256(b), "size": float64(len(b)), "kind": kind}}}
	}
	e := amPackage(t, env, "pypi", "acme-tools", ScopeCompany, "1.1",
		rec("1.0", u1, "acme_tools-1.0.tar.gz", "sdist", sdist, amT0), rec("1.1", u2, "acme_tools-1.1-py3-none-any.whl", "wheel", wheel, amT0.Add(time.Hour)))
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	ids := amCommits(e)
	dst := mustMirrorPath(t, env, "pypi", "acme-tools")
	if got := amGit(t, dst, "log", "-1", "--format=%an <%ae>", ids["1.0"]); got != "Jane Doe <jane.doe@acme.com>" {
		t.Errorf("sdist author %q", got)
	}
	if got := amGit(t, dst, "log", "-1", "--format=%an <%ae>", ids["1.1"]); got != "Bob Roe <bob.roe@acme.com>" {
		t.Errorf("wheel author %q", got)
	}
	if got := amGit(t, dst, "ls-tree", "-r", "--name-only", ids["1.1"]); !strings.Contains(got, "acme_tools.dist-info/RECORD") {
		t.Errorf("wheel tree %q", got)
	}
	cs, _ := e.Data["commits"].(map[string]any)
	if c, _ := cs[ids["1.0"]].(map[string]any); str(c, "prefix") != "acme_tools-1.0" || str(c, "kind") != "sdist" {
		t.Errorf("sdist info %v", c)
	}
}

// TestArtifactMirrorBudgets: the shared registry request budget stops the
// job after what it allows (that much is kept), the artifact repo cap
// refuses a new repo, and a disabled source is a skip with a reason.
func TestArtifactMirrorBudgets(t *testing.T) {
	t.Run("requests", func(t *testing.T) {
		t.Setenv(registryBudgetVar, "1")
		env := pkgEnv(t)
		s := newAMServer(t)
		v1 := amNPMVersion(s, "acme-a", "1.0.0", amT0, "", amPkgTgz(t, map[string]string{"a.js": "1"}))
		v2 := amNPMVersion(s, "acme-a", "1.1.0", amT0.Add(time.Hour), "", amPkgTgz(t, map[string]string{"a.js": "2"}))
		e := amPackage(t, env, "npm", "acme-a", ScopeCompany, "1.1.0", v1, v2)
		err := amRun(t, context.Background(), env, e.ID)
		if !errors.Is(err, fetch.ErrBudgetExhausted) {
			t.Fatalf("err %v", err)
		}
		if got := amBuilt(amEntity(t, env, e.ID)); !slices.Equal(got, []string{"1.0.0"}) {
			t.Errorf("built %v", got)
		}
		if !strings.Contains(gapsOf(t, env), "1 of 2 versions left for the next run") {
			t.Errorf("gaps:\n%s", gapsOf(t, env))
		}
	})
	t.Run("repos", func(t *testing.T) {
		t.Setenv("MUNCHER_MAX_ARTIFACT_REPOS", "1")
		env := pkgEnv(t)
		s := newAMServer(t)
		if _, _, err := env.Store.UpsertEntity(KRepo, "npm", "acme-first", "acme-first",
			map[string]any{"artifact": "npm", "scope": ScopeCompany, "mirror": "full", "mirror_path": "/x", "mirrored_scope": ScopeCompany, "disk_kb": 1.0}, 2); err != nil {
			t.Fatal(err)
		}
		v := amNPMVersion(s, "acme-b", "1.0.0", amT0, "", amPkgTgz(t, map[string]string{"b.js": "1"}))
		e := amPackage(t, env, "npm", "acme-b", ScopeCompany, "1.0.0", v)
		if err := amRun(t, context.Background(), env, e.ID); !errors.Is(err, engine.ErrOverBudget) {
			t.Fatalf("err %v", err)
		}
		if e = amEntity(t, env, e.ID); str(e.Data, "mirror") != "skipped" || !strings.Contains(str(e.Data, "skip_reason"), "MUNCHER_MAX_ARTIFACT_REPOS") {
			t.Errorf("state %v %v", e.Data["mirror"], e.Data["skip_reason"])
		}
		if s.hit("/acme-b/-/acme-b-1.0.0.tgz") != 0 {
			t.Error("downloaded over the repo cap")
		}
	})
	t.Run("disabled", func(t *testing.T) {
		env := pkgEnv(t)
		env.Run.Config.Sources = map[string]bool{SrcNPM: false}
		e := amPackage(t, env, "npm", "acme-c", ScopeCompany, "1.0.0", map[string]any{"version": "1.0.0",
			"files": []any{map[string]any{"url": "https://registry.npmjs.org/acme-c/-/acme-c-1.0.0.tgz", "kind": "tgz"}}})
		if err := amRun(t, context.Background(), env, e.ID); !errors.Is(err, engine.ErrNotConfigured) || !strings.Contains(err.Error(), "--enable npm") {
			t.Fatalf("err %v", err)
		}
	})
}

func TestArtifactMirrorAccepts(t *testing.T) {
	env := pkgEnv(t)
	vs := []any{map[string]any{"version": "1"}}
	for _, c := range []struct {
		name string
		e    store.Entity
		want bool
	}{
		{"company npm", store.Entity{Kind: KRepo, Platform: "npm", Data: map[string]any{"artifact": "npm", "scope": ScopeCompany, "versions": vs}}, true},
		{"employee pypi", store.Entity{Kind: KRepo, Platform: "pypi", Data: map[string]any{"artifact": "pypi", "scope": ScopeEmployee, "versions": vs}}, true},
		{"work email npm", store.Entity{Kind: KRepo, Platform: "npm", Data: map[string]any{"artifact": "npm", "scope": ScopeWorkEmail, "versions": vs}}, true},
		{"no versions", store.Entity{Kind: KRepo, Platform: "npm", Data: map[string]any{"artifact": "npm", "scope": ScopeCompany}}, false},
		{"no scope", store.Entity{Kind: KRepo, Platform: "npm", Data: map[string]any{"artifact": "npm", "versions": vs}}, false},
		{"actions logs", store.Entity{Kind: KRepo, Platform: "gha", Data: map[string]any{"artifact": "gha", "scope": ScopeCompany, "versions": vs}}, false},
		{"platform mismatch", store.Entity{Kind: KRepo, Platform: "github", Data: map[string]any{"artifact": "npm", "scope": ScopeCompany, "versions": vs}}, false},
		{"real repo", store.Entity{Kind: KRepo, Platform: "github", Data: map[string]any{"scope": ScopeCompany}}, false},
	} {
		if got := (ArtifactMirror{}).Accepts(env, c.e); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if (CodeMirror{}).Accepts(env, store.Entity{Kind: KRepo, Platform: "npm", Data: map[string]any{"artifact": "npm", "scope": ScopeCompany}}) {
		t.Error("code_mirror accepts an artifact repo")
	}
}

// TestArtifactMirrorScan runs the real scanners on a built package: the
// secret of the first version is found at that version's commit, with the
// publisher as author, still in the latest version. A second
// artifact_mirror run plus scans adds no findings.
func TestArtifactMirrorScan(t *testing.T) {
	if _, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS"); err != nil {
		t.Skip("gitleaks not installed")
	}
	env := pkgEnv(t)
	s := newAMServer(t)
	v1 := amNPMVersion(s, "acme-scan", "1.0.0", amT0, "jdoe <jdoe@acme.com>",
		amPkgTgz(t, map[string]string{"lib/config.js": "// config\nmodule.exports = {\n  token: \"" + fakeToken + "\",\n}\n"}))
	v2 := amNPMVersion(s, "acme-scan", "1.1.0", amT0.Add(time.Hour), "bob <bob@acme.com>",
		amPkgTgz(t, map[string]string{"lib/config.js": "// config\nmodule.exports = {\n  token: \"" + fakeToken + "\",\n}\n", "README.md": "hi\n"}))
	e := amPackage(t, env, "npm", "acme-scan", ScopeCompany, "1.1.0", v1, v2)
	scanAll := func() {
		for _, tool := range []string{"gitleaks", "trufflehog"} {
			if _, err := scan.Find(tool, "MUNCHER_"+strings.ToUpper(tool)); err != nil {
				continue
			}
			cur := amEntity(t, env, e.ID)
			sc := Scanner{Tool: tool}
			if !sc.Accepts(env, cur) {
				t.Fatalf("%s does not accept the artifact repo", tool)
			}
			if err := sc.Run(context.Background(), env, cur, engine.NewOut(env, sc.Name(), cur)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	scanAll()
	e = amEntity(t, env, e.ID)
	ids := amCommits(e)
	fs, err := env.Store.Findings(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.Secret == fakeToken && f.Scanner == "gitleaks" {
			found = true
			if f.Commit != ids["1.0.0"] || f.File != "lib/config.js" || f.Line != 3 || f.Email != "jdoe@acme.com" || f.Author != "jdoe" || f.InHead != 1 || f.OnBranch != 1 {
				t.Errorf("finding %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("token not found in %d findings", len(fs))
	}
	n := len(fs)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	scanAll()
	if got := amFindingCount(t, env, e.ID); got != n {
		t.Errorf("second run: %d findings, want %d", got, n)
	}
}

func TestAMParsePublisher(t *testing.T) {
	for in, want := range map[string][2]string{
		"jdoe <jdoe@acme.com>": {"jdoe", "jdoe@acme.com"},
		"  jdoe   <j@x.io>  ":  {"jdoe", "j@x.io"},
		"<only@x.io>":          {"", "only@x.io"},
		"jdoe":                 {"jdoe", ""},
		"jdoe <broken":         {"jdoe <broken", ""},
		"a <b> <c@d.io>":       {"a <b>", "c@d.io"},
		"":                     {"", ""},
	} {
		got := amParsePublisher(in)
		if got.Name != want[0] || got.Email != want[1] {
			t.Errorf("%q: %+v", in, got)
		}
	}
}

func TestAMMetadataAuthor(t *testing.T) {
	for _, c := range []struct{ meta, name, email string }{
		{"Name: x\nAuthor: Jane Doe\nAuthor-email: jane@acme.com\n", "Jane Doe", "jane@acme.com"},
		{"Author-email: \"Doe, Jane\" <Jane@Acme.com>, bob@acme.com\n", "Doe, Jane", "jane@acme.com"},
		{"Maintainer-email: m@acme.com\n", "", "m@acme.com"},
		{"Author-email: \n  folded@acme.com\n", "", "folded@acme.com"},
		{"Author-email: UNKNOWN\nMaintainer-email: m@acme.com\n", "", "m@acme.com"},
		{"Summary: x\n\nAuthor-email: body@acme.com\n", "", ""},
		{"", "", ""},
	} {
		got := amMetadataAuthor([]byte(c.meta))
		if got.Name != c.name || got.Email != c.email {
			t.Errorf("%q: %+v", c.meta, got)
		}
	}
}

func TestAMTagAndOrder(t *testing.T) {
	for v, want := range map[string]string{"1.0.0": "1.0.0", "1.0.0-beta.1+b7": "1.0.0-beta.1+b7", "2.0.post1": "2.0.post1",
		".hidden": "", "1..2": "", "1.0.lock": "", "v/1": "", "a b": "", "1.0.": "", "-x": ""} {
		if got := amTag(v); got != want {
			t.Errorf("amTag(%q) = %q", v, got)
		}
	}
	at := func(h int) time.Time { return amT0.Add(time.Duration(h) * time.Hour) }
	vs := []amVersion{{Name: "b"}, {Name: "1.10", Time: at(1)}, {Name: "1.9", Time: at(1)}, {Name: "0.1", Time: at(0)}, {Name: "a"}}
	amSortChain(vs)
	var got []string
	for _, v := range vs {
		got = append(got, v.Name)
	}
	if !slices.Equal(got, []string{"0.1", "1.9", "1.10", "a", "b"}) {
		t.Errorf("order %v", got)
	}
	if d := amDateOf(amVersion{}, at(5)); !d.Equal(at(5)) {
		t.Errorf("undated version dated %v", d)
	}
	if d := amDateOf(amVersion{Time: at(1)}, at(5)); !d.Equal(at(5)) {
		t.Errorf("dates went back: %v", d)
	}
}

// FuzzAMMetadataAuthor: any metadata gives either no address or one the
// shared normalizer accepts.
func FuzzAMMetadataAuthor(f *testing.F) {
	f.Add([]byte("Author: Jane\nAuthor-email: jane@acme.com\n"))
	f.Add([]byte("Author-email: \"a, b\" <x@y.io>; z@w.io\n continued\n\nbody"))
	f.Add([]byte("Maintainer-email:\r\n\t<m@acme.com>\r\n"))
	f.Add([]byte(strings.Repeat("A", 70000)))
	f.Fuzz(func(t *testing.T, b []byte) {
		got := amMetadataAuthor(b)
		if got.Email != "" {
			if a, ok := people.NormAddr(got.Email); !ok || a != got.Email {
				t.Fatalf("address %q not normalized", got.Email)
			}
		}
	})
}

// FuzzAMParsePublisher: the npm publisher string comes from the registry.
func FuzzAMParsePublisher(f *testing.F) {
	f.Add("jdoe <jdoe@acme.com>")
	f.Add("<>")
	f.Add("a<b>c<")
	f.Fuzz(func(t *testing.T, s string) {
		got := amParsePublisher(s)
		if len(got.Name)+len(got.Email) > len(s) {
			t.Fatalf("%q grew into %+v", s, got)
		}
	})
}

// FuzzAMParseVersions: data.versions comes from a registry document. Every
// kept version has a name and a file, and no name repeats.
func FuzzAMParseVersions(f *testing.F) {
	f.Add(`[{"version":"1.0.0","time":"2022-03-01T12:00:00Z","files":[{"url":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","kind":"tgz","size":12}]}]`)
	f.Add(`[{"version":"1"},{"version":"1","files":[{}]},null,3,"x"]`)
	f.Add(`{"version":"1"}`)
	f.Fuzz(func(t *testing.T, s string) {
		var raw any
		if json.Unmarshal([]byte(s), &raw) != nil {
			return
		}
		out, bad := amParseVersions(raw)
		if bad < 0 {
			t.Fatal("negative bad count")
		}
		seen := map[string]bool{}
		for _, v := range out {
			if v.Name == "" || len(v.Files) == 0 || seen[v.Name] {
				t.Fatalf("kept %+v", v)
			}
			seen[v.Name] = true
		}
	})
}

// TestArtifactMirrorFailedNotRetried: a listed version that failed for good
// (gone, refused) and is older than the chain's newest version is not asked
// for again on a later run. Retrying it would rebuild the chain, drop the
// repo's findings and download every version again, on every rerun. The
// version stays a gap on each run.
func TestArtifactMirrorFailedNotRetried(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	mk := func(v string, day int) map[string]any {
		return amNPMVersion(s, "acme-gone", v, amT0.Add(time.Duration(day)*24*time.Hour), "jdoe <jdoe@acme.com>",
			amPkgTgz(t, map[string]string{"gone.js": "v" + v + "\n"}))
	}
	v1, v2, v3 := mk("1.0.0", 0), mk("1.1.0", 1), mk("1.2.0", 2)
	p1, p2 := "/acme-gone/-/acme-gone-1.0.0.tgz", "/acme-gone/-/acme-gone-1.1.0.tgz"
	s.hook(p1, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	e := amPackage(t, env, "npm", "acme-gone", ScopeCompany, "1.2.0", v1, v2, v3)
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	ids := amCommits(e)
	if got := amBuilt(e); !slices.Equal(got, []string{"1.1.0", "1.2.0"}) {
		t.Fatalf("built %v", got)
	}
	amAddFinding(t, env, e.ID, ids["1.1.0"])
	doneJobs(t, env.Store, e.ID, amScans...)
	h1, h2 := s.hit(p1), s.hit(p2)

	// The job runs again (a rescope or a new allowed author reset it). The
	// engine clears the job's gaps when it starts.
	if err := env.Store.ClearJobGaps("artifact_mirror", e.ID, e.Key); err != nil {
		t.Fatal(err)
	}
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if !amMapsEqual(amCommits(e), ids) || amFindingCount(t, env, e.ID) != 1 || !amScansDone(t, env, e.ID) {
		t.Errorf("rerun rebuilt the chain: commits %v -> %v, findings %d", ids, amCommits(e), amFindingCount(t, env, e.ID))
	}
	if s.hit(p1) != h1 || s.hit(p2) != h2 {
		t.Errorf("rerun downloaded again: 1.0.0 %d -> %d, 1.1.0 %d -> %d", h1, s.hit(p1), h2, s.hit(p2))
	}
	if !strings.Contains(gapsOf(t, env), "1.0.0 not built: file gone from the registry") {
		t.Errorf("the failed version is no longer a gap:\n%s", gapsOf(t, env))
	}
}

// TestArtifactMirrorFromNPMPackages runs the real chain on an httptest
// registry: npm_user_packages reads the account's packages and writes
// data.versions, artifact_mirror downloads and verifies each tarball and
// builds the chain, and gitleaks (when installed) finds the secret at the
// version that first shipped it, with the publisher as author.
func TestArtifactMirrorFromNPMPackages(t *testing.T) {
	env := pkgEnv(t)
	s := newAMServer(t)
	acct := tiedNPMAccount(t, env, "jdoe")
	cfg := "// config\nmodule.exports = {\n  token: \"" + fakeToken + "\",\n}\n"
	tgz := map[string][]byte{
		"1.0.0": amPkgTgz(t, map[string]string{"lib/config.js": cfg}),
		"1.1.0": amPkgTgz(t, map[string]string{"lib/config.js": cfg, "README.md": "hi\n"}),
	}
	versions, times := map[string]any{}, map[string]any{}
	for i, v := range []string{"1.0.0", "1.1.0"} {
		u := s.put("/acme-chain/-/acme-chain-"+v+".tgz", tgz[v])
		versions[v] = map[string]any{"name": "acme-chain", "version": v,
			"dist":     map[string]any{"tarball": u, "integrity": amSRI(tgz[v])},
			"_npmUser": map[string]any{"name": "jdoe", "email": "jane.doe@acme.com"}}
		times[v] = amT0.Add(time.Duration(i) * time.Hour).Format(time.RFC3339)
	}
	doc, err := json.Marshal(map[string]any{"_id": "acme-chain", "name": "acme-chain", "dist-tags": map[string]any{"latest": "1.1.0"},
		"maintainers": []any{map[string]any{"name": "jdoe", "email": "jane.doe@acme.com"}}, "versions": versions, "time": times})
	if err != nil {
		t.Fatal(err)
	}
	s.put("/acme-chain", doc)
	s.put("/-/user/jdoe/package", []byte(`{"acme-chain":"write"}`))

	if err := runCollector(t, env, NPMUserPackages{}, acct); err != nil {
		t.Fatal(err)
	}
	e := pkgEntity(t, env, KRepo, "npm", "acme-chain")
	if err := amRun(t, context.Background(), env, e.ID); err != nil {
		t.Fatal(err)
	}
	e = amEntity(t, env, e.ID)
	if got := amBuilt(e); !slices.Equal(got, []string{"1.0.0", "1.1.0"}) {
		t.Fatalf("built %v\n%s", got, gapsOf(t, env))
	}
	if g := gapsOf(t, env); strings.Contains(g, "not verified") || strings.Contains(g, "not built") {
		t.Errorf("unexpected gaps:\n%s", g)
	}
	ids := amCommits(e)
	dst := mustMirrorPath(t, env, "npm", "acme-chain")
	if got := amGit(t, dst, "log", "-1", "--format=%an <%ae>", ids["1.0.0"]); got != "jdoe <jane.doe@acme.com>" {
		t.Errorf("author %q", got)
	}
	if _, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS"); err != nil {
		t.Log("gitleaks not installed: scan step skipped")
		return
	}
	sc := Scanner{Tool: "gitleaks"}
	if err := sc.Run(context.Background(), env, e, engine.NewOut(env, sc.Name(), e)); err != nil {
		t.Fatal(err)
	}
	fs, err := env.Store.Findings(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fs, func(f store.Finding) bool {
		return f.Secret == fakeToken && f.Commit == ids["1.0.0"] && f.File == "lib/config.js" && f.Email == "jane.doe@acme.com"
	}) {
		t.Errorf("token not found at 1.0.0 in %d findings", len(fs))
	}
}
