package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// All values below are synthetic. acme.com is the test seed domain of
// testEnv. Registry documents are built here, not copied from real packages.

// fakeRegistry serves npm and PyPI documents and counts every request by
// escaped path, so a test can prove what was and was not asked for.
type fakeRegistry struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits map[string]int
	docs map[string]any      // escaped path -> JSON document
	rpc  map[string][]string // PyPI user -> projects (XML-RPC user_packages)
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{hits: map[string]int{}, docs: map[string]any{}, rpc: map[string][]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	old := RegistryBases
	RegistryBases.NPM, RegistryBases.PyPI = f.srv.URL, f.srv.URL
	t.Cleanup(func() { RegistryBases = old })
	return f
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	p := r.URL.EscapedPath()
	f.mu.Lock()
	f.hits[p]++
	doc, ok := f.docs[p]
	f.mu.Unlock()
	if r.Method == http.MethodPost && p == "/pypi" {
		f.serveRPC(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"Not found"}`)
		return
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func (f *fakeRegistry) serveRPC(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	user := between(string(body), "<string>", "</string>")
	var items strings.Builder
	for _, p := range f.rpc[user] {
		fmt.Fprintf(&items, "<value><array><data><value><string>Owner</string></value><value><string>%s</string></value></data></array></value>", p)
	}
	w.Header().Set("Content-Type", "text/xml")
	fmt.Fprintf(w, "<?xml version='1.0'?><methodResponse><params><param><value><array><data>%s</data></array></value></param></params></methodResponse>", items.String())
}

func between(s, a, b string) string {
	_, rest, _ := strings.Cut(s, a)
	v, _, _ := strings.Cut(rest, b)
	return v
}

func (f *fakeRegistry) hit(p string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[p]
}

func (f *fakeRegistry) set(p string, doc any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.docs[p] = doc
}

// npmVer is one version of a synthetic packument.
type npmVer struct {
	v, publisher string      // publisher "name <addr>"
	maint        [][2]string // maintainers at publish time
	tarball      string      // "" = on the registry
	at           time.Time
}

var sri = "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))

func person(p [2]string) map[string]any { return map[string]any{"name": p[0], "email": p[1]} }

func people2(ps [][2]string) []any {
	out := []any{}
	for _, p := range ps {
		out = append(out, person(p))
	}
	return out
}

// packument builds a full npm document.
func (f *fakeRegistry) packument(name string, maint [][2]string, repo, author string, vs []npmVer) map[string]any {
	versions, times := map[string]any{}, map[string]any{}
	latest := ""
	for i, v := range vs {
		tb := v.tarball
		if tb == "" {
			base := name
			if i := strings.LastIndex(name, "/"); i >= 0 {
				base = name[i+1:]
			}
			tb = f.srv.URL + "/" + name + "/-/" + base + "-" + v.v + ".tgz"
		}
		doc := map[string]any{"name": name, "version": v.v, "dist": map[string]any{"tarball": tb, "integrity": sri}}
		if v.publisher != "" {
			n, a, _ := strings.Cut(v.publisher, " <")
			doc["_npmUser"] = map[string]any{"name": n, "email": strings.TrimSuffix(a, ">")}
		}
		if v.maint != nil {
			doc["maintainers"] = people2(v.maint)
		}
		versions[v.v] = doc
		at := v.at
		if at.IsZero() {
			at = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour)
		}
		times[v.v] = at.Format(time.RFC3339)
		latest = v.v
	}
	doc := map[string]any{"_id": name, "name": name, "dist-tags": map[string]any{"latest": latest},
		"maintainers": people2(maint), "versions": versions, "time": times}
	if repo != "" {
		doc["repository"] = map[string]any{"type": "git", "url": repo}
	}
	if author != "" {
		doc["author"] = author
	}
	return doc
}

func npmPath(name string) string { return "/" + strings.Replace(name, "/", "%2f", 1) }

// pypiProject builds a PyPI JSON API document with one sdist per version.
func (f *fakeRegistry) pypiProject(name, sourceURL, authorEmail, org string, roles []string, versions ...string) map[string]any {
	rel := map[string]any{}
	for i, v := range versions {
		fn := name + "-" + v + ".tar.gz"
		rel[v] = []any{map[string]any{
			"filename": fn, "url": f.srv.URL + "/packages/" + fn, "packagetype": "sdist", "size": 100,
			"digests":              map[string]any{"sha256": strings.Repeat("ab", 32)},
			"upload_time_iso_8601": time.Date(2021, 1, 1+i, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), "yanked": false,
		}}
	}
	rs := []any{}
	for _, u := range roles {
		rs = append(rs, map[string]any{"role": "Owner", "user": u})
	}
	own := map[string]any{"organization": nil, "roles": rs}
	if org != "" {
		own["organization"] = org
	}
	info := map[string]any{"name": name, "version": versions[len(versions)-1], "author_email": authorEmail}
	if sourceURL != "" {
		info["project_urls"] = map[string]any{"Source": sourceURL}
	}
	return map[string]any{"info": info, "ownership": own, "releases": rel, "urls": []any{}}
}

// pkgEnv is testEnv with no pacing, so tests do not wait between requests.
func pkgEnv(t *testing.T) *engine.Env {
	t.Helper()
	env := testEnv(t)
	env.HTTP.MinInterval = 0
	env.HTTP.MaxRetries = 0
	return env
}

// mirrorFixture commits files to a fresh repo and returns a bare clone.
func mirrorFixture(t *testing.T, files map[string][]byte) string {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, work, nil, "init", "-q", "-b", "main")
	commitFiles(t, work, files, "manifests")
	bare := filepath.Join(t.TempDir(), "mirror.git")
	git(t, filepath.Dir(bare), nil, "clone", "-q", "--bare", work, bare)
	return bare
}

// mirroredCompanyRepo creates a mirrored company repo entity.
func mirroredCompanyRepo(t *testing.T, env *engine.Env, key, mirror string) store.Entity {
	t.Helper()
	id, _, err := env.Store.UpsertEntity(KRepo, "github", key, key, map[string]any{"scope": ScopeCompany, "mirror": "full", "mirror_path": mirror}, 1)
	if err != nil {
		t.Fatal(err)
	}
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func pkgEntity(t *testing.T, env *engine.Env, kind, platform, key string) store.Entity {
	t.Helper()
	id, err := env.Store.Lookup(kind, platform, key)
	if err != nil || id == 0 {
		t.Fatalf("no %s/%s/%s (err %v)", kind, platform, key, err)
	}
	e, err := env.Store.Entity(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func noEntity(t *testing.T, env *engine.Env, kind, platform, key string) {
	t.Helper()
	if id, _ := env.Store.Lookup(kind, platform, key); id != 0 {
		t.Errorf("%s/%s/%s exists, want none", kind, platform, key)
	}
}

func evidencePoints(t *testing.T, env *engine.Env, id int64, feature string) float64 {
	t.Helper()
	evs, err := env.Store.Evidence(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.Feature == feature {
			return e.Points
		}
	}
	return -100
}

func matchPoints(t *testing.T, env *engine.Env, pid, aid int64, feature string) float64 {
	t.Helper()
	ms, err := env.Store.Matches(pid, aid)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Feature == feature {
			return m.Points
		}
	}
	return -100
}

func gapsOf(t *testing.T, env *engine.Env) string {
	t.Helper()
	gs, err := env.Store.Gaps()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, g := range gs {
		fmt.Fprintf(&b, "%s | %s | %s\n", g.Collector, g.Subject, g.Reason)
	}
	return b.String()
}

func runCollector(t *testing.T, env *engine.Env, c engine.Collector, e store.Entity) error {
	t.Helper()
	if !c.Accepts(env, e) {
		t.Fatalf("%s does not accept %s/%s/%s", c.Name(), e.Kind, e.Platform, e.Key)
	}
	return c.Run(context.Background(), env, e, engine.NewOut(env, c.Name(), e))
}

// privateRegistryTrap sends any connection for a host other than the test
// registry to a trap server and counts it, so a test can prove that no
// request ever went to a private registry named in a manifest. Connections
// are counted when dialed: an https request to the plain-http trap fails its
// handshake and never reaches a handler, so a handler count would miss it.
func privateRegistryTrap(t *testing.T, env *engine.Env) func() int64 {
	t.Helper()
	var n atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(trap.Close)
	d := &net.Dialer{Timeout: 5 * time.Second}
	env.HTTP.HTTP = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(addr, "127.0.0.1:") {
				n.Add(1)
				addr = trap.Listener.Addr().String()
			}
			return d.DialContext(ctx, network, addr)
		},
	}}
	return n.Load
}

// TestManifestNamesAttribution covers discovery from a company repo: a name
// whose registry entry links back to the repo is collected; a legacy
// case-variant name with no tie is a lead and its lower-case twin is never
// asked for; private and internal names never reach the public registry as
// the company's, and the private registry gets no request at all.
func TestManifestNamesAttribution(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	trapped := privateRegistryTrap(t, env)
	mirror := mirrorFixture(t, map[string][]byte{
		"package.json":                  []byte(`{"name":"acme-widgets","repository":"github:acme/web"}`),
		"packages/legacy/package.json":  []byte(`{"name":"Express"}`),
		"packages/private/package.json": []byte(`{"name":"acme-private","private":true}`),
		"packages/pub/package.json":     []byte(`{"name":"acme-pub-private","publishConfig":{"registry":"https://npm.acme-corp.internal/"}}`),
		"packages/tool/package.json":    []byte(`{"name":"@acme/internal-tool"}`),
		"packages/ui/package.json":      []byte(`{"name":"@acmeui/button"}`),
		".npmrc":                        []byte("@acme:registry=https://npm.acme-corp.internal/\n"),
		"node_modules/x/package.json":   []byte(`{"name":"vendored-dep"}`),
		"sdk/pyproject.toml":            []byte("[project]\nname = \"Acme_SDK\"\n"),
	})
	repo := mirroredCompanyRepo(t, env, "acme/web", mirror)

	reg.set("/acme-widgets", reg.packument("acme-widgets", [][2]string{{"jdoe", "jane.doe@acme.com"}},
		"git+https://github.com/acme/web.git", "Jane Doe <jane.doe@acme.com>",
		[]npmVer{{v: "1.0.0", publisher: "jdoe <jane.doe@acme.com>"}, {v: "1.1.0", publisher: "jdoe <jane.doe@acme.com>"}}))
	reg.set("/Express", reg.packument("Express", [][2]string{{"someone", "someone@example.org"}},
		"git+https://github.com/someone/Express.git", "", []npmVer{{v: "3.0.1"}}))
	reg.set("/express", reg.packument("express", [][2]string{{"other", "other@example.org"}}, "", "", []npmVer{{v: "5.0.0"}}))
	reg.set("/acme-pub-private/latest", map[string]any{"name": "acme-pub-private", "version": "9.9.9"})
	reg.set("/pypi/acme-sdk/json", reg.pypiProject("Acme-SDK", "https://github.com/acme/web", "Jane Doe <jane.doe@acme.com>", "", []string{"janed"}, "0.1.0", "0.2.0"))

	if err := runCollector(t, env, NPMManifestNames{}, repo); err != nil {
		t.Fatal(err)
	}
	if err := runCollector(t, env, PyPIManifestNames{}, pkgEntity(t, env, KRepo, "github", "acme/web")); err != nil {
		t.Fatal(err)
	}
	gaps := gapsOf(t, env)

	pkg := pkgEntity(t, env, KRepo, "npm", "acme-widgets")
	if RepoScope(pkg) != ScopeCompany || str(pkg.Data, "artifact") != "npm" {
		t.Errorf("acme-widgets: scope %q artifact %q", RepoScope(pkg), str(pkg.Data, "artifact"))
	}
	if vs, _ := pkg.Data["versions"].([]any); len(vs) != 2 {
		t.Errorf("acme-widgets versions = %v", pkg.Data["versions"])
	}
	if got := evidencePoints(t, env, pkg.ID, "package_links_company_repo"); got != 0 {
		t.Errorf("attribution evidence: %v", got)
	}

	// The legacy-case name is a different package: looked up exactly, not
	// collected, and "express" is never requested.
	noEntity(t, env, KRepo, "npm", "Express")
	noEntity(t, env, KRepo, "npm", "express")
	if reg.hit("/Express") != 1 || reg.hit("/express") != 0 {
		t.Errorf("hits /Express=%d /express=%d", reg.hit("/Express"), reg.hit("/express"))
	}
	if !strings.Contains(gaps, "npm:Express (from repo:github:acme/web) | "+leadText[leadNameOnly]) {
		t.Errorf("no lead for Express:\n%s", gaps)
	}

	// private:true, vendored and internal names: never looked up as the
	// company's. The internal ones get one public existence check each.
	for _, p := range []string{"/acme-private", "/vendored-dep", "/acme-pub-private", "/@acme%2finternal-tool"} {
		if reg.hit(p) != 0 {
			t.Errorf("%s requested %d times", p, reg.hit(p))
		}
	}
	if reg.hit("/acme-pub-private/latest") != 1 || reg.hit("/@acme%2finternal-tool/latest") != 1 {
		t.Errorf("internal names: %v", reg.hits)
	}
	if !strings.Contains(gaps, "npm:@acme/internal-tool (from repo:github:acme/web) | "+leadText[leadInternalFree]) ||
		!strings.Contains(gaps, "npm:acme-pub-private (from repo:github:acme/web) | "+leadText[leadInternalUsed]) {
		t.Errorf("internal-name leads missing:\n%s", gaps)
	}
	if !strings.Contains(gaps, "npm registry npm.acme-corp.internal") || trapped() != 0 {
		t.Errorf("private registry: lead missing or %d connections made:\n%s", trapped(), gaps)
	}
	src := pkgEntity(t, env, KRepo, "github", "acme/web")
	if names, _ := src.Data["package_names"].(map[string]any); names["npm:acme-widgets"] != true || names["pypi:acme-sdk"] != true || names["npm:acme-private"] != nil {
		t.Errorf("package_names = %v", src.Data["package_names"])
	}
	if leads, _ := src.Data["package_leads"].(map[string]any); leads["npm:Express"] != leadNameOnly {
		t.Errorf("package_leads = %v", src.Data["package_leads"])
	}
	// The scope of a public scoped company name is a 0-point candidate. A
	// scope mapped to a private registry is not proposed.
	if sc := pkgEntity(t, env, KOrg, "npm", "acmeui"); sc.Points != 0 {
		t.Errorf("scope candidate points = %v", sc.Points)
	}
	noEntity(t, env, KOrg, "npm", "acme")
	if !strings.Contains(gaps, "npm:@acmeui/button (from repo:github:acme/web) | "+leadText[leadNotPublic]) {
		t.Errorf("not-public lead missing:\n%s", gaps)
	}

	// Identity, npm (C11): a verified seed-domain maintainer address ties the
	// account (8), the person and the address (8), and the pair (8).
	acct := pkgEntity(t, env, KAccount, "npm", "jdoe")
	p := pkgEntity(t, env, KPerson, "", "jane doe")
	em := pkgEntity(t, env, KEmail, "", "jane.doe@acme.com")
	if acct.Points != 8 || evidencePoints(t, env, p.ID, "package_email_on_company_domain") != 8 ||
		evidencePoints(t, env, em.ID, "package_email_on_company_domain") != 8 {
		t.Errorf("npm identity points: account %v person %v email %v", acct.Points,
			evidencePoints(t, env, p.ID, "package_email_on_company_domain"), evidencePoints(t, env, em.ID, "package_email_on_company_domain"))
	}
	if got := matchPoints(t, env, p.ID, acct.ID, "package_email_is_work_email"); got != 8 {
		t.Errorf("npm match = %v", got)
	}
	if p.Depth != engine.AnchorDepth || em.Depth != engine.AnchorDepth {
		t.Errorf("depths person %d email %d, want %d", p.Depth, em.Depth, engine.AnchorDepth)
	}

	// PyPI: collected through the link, self-declared address 5 on the
	// person, 4 on the pair with the one role user.
	py := pkgEntity(t, env, KRepo, "pypi", "acme-sdk")
	if RepoScope(py) != ScopeCompany || str(py.Data, "name") != "Acme-SDK" {
		t.Errorf("pypi: scope %q name %q", RepoScope(py), str(py.Data, "name"))
	}
	if got := evidencePoints(t, env, p.ID, "manifest_lists_company_address"); got != 5 {
		t.Errorf("pypi person evidence = %v", got)
	}
	pa := pkgEntity(t, env, KAccount, "pypi", "janed")
	if got := matchPoints(t, env, p.ID, pa.ID, "package_metadata_email_is_work_email"); got != 4 {
		t.Errorf("pypi match = %v", got)
	}
}

// TestNPMPersonalAddress: a maintainer address on a public mail domain that
// is already a person's address links the account to that person at 6
// (probable, not confirmed) and gives the account no company points.
func TestNPMPersonalAddress(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	out := engine.NewOut(env, "test", store.Entity{})
	pid, err := out.Entity(KPerson, "", "kim park", "Kim Park", nil)
	if err != nil {
		t.Fatal(err)
	}
	eid, err := out.Entity(KEmail, "", "kim.park@gmail.com", "kim.park@gmail.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Edge(pid, eid, "has_email"); err != nil {
		t.Fatal(err)
	}
	reg.set("/kp-tool", reg.packument("kp-tool", [][2]string{{"kpark", "kim.park@gmail.com"}}, "", "", []npmVer{{v: "1.0.0", publisher: "kpark <kim.park@gmail.com>"}}))
	src, _, _ := env.Store.UpsertEntity(KAccount, "github", "kpark", "kpark", nil, 1)
	se, _ := env.Store.Entity(src)
	r := newPkgRun(env, engine.NewOut(env, "test", se), pkgSource{entity: se})
	v, err := r.npmPackage(context.Background(), "kp-tool")
	if err != nil {
		t.Fatal(err)
	}
	if v.scope != "" {
		t.Errorf("collected as %q", v.scope)
	}
	acct := pkgEntity(t, env, KAccount, "npm", "kpark")
	if acct.Points != 0 {
		t.Errorf("account points = %v, want 0", acct.Points)
	}
	if got := matchPoints(t, env, pid, acct.ID, "package_email_is_personal_address"); got != 6 {
		t.Errorf("match = %v", got)
	}
}

// tiedNPMAccount makes an npm account tied to the company.
func tiedNPMAccount(t *testing.T, env *engine.Env, user string) store.Entity {
	t.Helper()
	id, _, err := env.Store.UpsertEntity(KAccount, "npm", user, user, map[string]any{"name": user}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Store.AddEvidence(store.Evidence{EntityID: id, Collector: "test", Feature: "registry_email_on_company_domain", Value: "x", Points: 8}); err != nil {
		t.Fatal(err)
	}
	e, _ := env.Store.Entity(id)
	return e
}

// TestNPMUserPackages: the account's own package is an employee package. A
// popular package whose company address is only in an old version is a lead.
// A co-maintained package the employee published with a work address is
// collected for those versions only (work_email_commits, allowAuthor).
func TestNPMUserPackages(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	acct := tiedNPMAccount(t, env, "jdoe")
	reg.set("/-/user/jdoe/package", map[string]string{"jdoe-tool": "write", "popular-lib": "write", "shared-lib": "write"})
	work := "jdoe <jane.doe@acme.com>"
	reg.set("/jdoe-tool", reg.packument("jdoe-tool", [][2]string{{"jdoe", "jane.doe@acme.com"}}, "", "", []npmVer{{v: "0.1.0", publisher: work}}))
	reg.set("/popular-lib", reg.packument("popular-lib", [][2]string{{"m1", "m1@example.org"}, {"m2", "m2@example.org"}}, "", "",
		[]npmVer{{v: "0.1.0", publisher: work, maint: [][2]string{{"jdoe", "jane.doe@acme.com"}}}, {v: "2.0.0", publisher: "m1 <m1@example.org>"}}))
	reg.set("/shared-lib", reg.packument("shared-lib", [][2]string{{"jdoe", "jane.doe@acme.com"}, {"other", "other@example.org"}}, "", "",
		[]npmVer{{v: "1.0.0", publisher: work}, {v: "1.1.0", publisher: "other <other@example.org>"}}))

	if err := runCollector(t, env, NPMUserPackages{}, acct); err != nil {
		t.Fatal(err)
	}
	if e := pkgEntity(t, env, KRepo, "npm", "jdoe-tool"); RepoScope(e) != ScopeEmployee {
		t.Errorf("jdoe-tool scope %q", RepoScope(e))
	}
	noEntity(t, env, KRepo, "npm", "popular-lib")
	if g := gapsOf(t, env); !strings.Contains(g, "npm:popular-lib (from account:npm:jdoe) | "+leadText[leadNameOnly]) {
		t.Errorf("popular-lib lead missing:\n%s", g)
	}
	sh := pkgEntity(t, env, KRepo, "npm", "shared-lib")
	if RepoScope(sh) != ScopeWorkEmail {
		t.Errorf("shared-lib scope %q", RepoScope(sh))
	}
	if got := evidencePoints(t, env, sh.ID, "artifact_published_by_employee"); got == -100 {
		t.Error("shared-lib: no allowed author")
	}
	allowed, _ := allowedAuthors(env.Store, sh.ID)
	if !allowed["jane.doe@acme.com"] || len(allowed) != 1 {
		t.Errorf("allowed authors = %v", allowed)
	}
}

// TestNPMVersionSelection: a 3,000-version packument stores only the chosen
// versions (newest MUNCHER_PKG_VERSIONS plus the first), oldest first.
func TestNPMVersionSelection(t *testing.T) {
	t.Setenv("MUNCHER_PKG_VERSIONS", "10")
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	acct := tiedNPMAccount(t, env, "jdoe")
	var vs []npmVer
	for i := 0; i < 3000; i++ {
		vs = append(vs, npmVer{v: fmt.Sprintf("1.%d.0", i), publisher: "jdoe <jane.doe@acme.com>"})
	}
	reg.set("/-/user/jdoe/package", map[string]string{"big": "write"})
	reg.set("/big", reg.packument("big", [][2]string{{"jdoe", "jane.doe@acme.com"}}, "", "", vs))
	if err := runCollector(t, env, NPMUserPackages{}, acct); err != nil {
		t.Fatal(err)
	}
	e := pkgEntity(t, env, KRepo, "npm", "big")
	got, _ := e.Data["versions"].([]any)
	if len(got) != 11 {
		t.Fatalf("stored %d versions, want 11", len(got))
	}
	first, _ := got[0].(map[string]any)
	last, _ := got[10].(map[string]any)
	if first["version"] != "1.0.0" || last["version"] != "1.2999.0" {
		t.Errorf("first %v last %v", first["version"], last["version"])
	}
	if n, _ := e.Data["versions_total"].(float64); n != 3000 {
		t.Errorf("versions_total = %v", e.Data["versions_total"])
	}
	files, _ := last["files"].([]any)
	f0, _ := files[0].(map[string]any)
	if !strings.HasPrefix(str(f0, "digest"), "sha512-") || !strings.HasPrefix(str(f0, "url"), reg.srv.URL+"/") {
		t.Errorf("file = %v", f0)
	}
}

// TestNPMTarballOffHost: a version whose tarball is not on the registry's
// tarball hosts is refused with a gap and not stored.
func TestNPMTarballOffHost(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	acct := tiedNPMAccount(t, env, "jdoe")
	reg.set("/-/user/jdoe/package", map[string]string{"odd": "write"})
	reg.set("/odd", reg.packument("odd", [][2]string{{"jdoe", "jane.doe@acme.com"}}, "", "", []npmVer{
		{v: "1.0.0"}, {v: "1.1.0", tarball: "https://cdn.attacker.example/odd-1.1.0.tgz"}}))
	if err := runCollector(t, env, NPMUserPackages{}, acct); err != nil {
		t.Fatal(err)
	}
	e := pkgEntity(t, env, KRepo, "npm", "odd")
	got, _ := e.Data["versions"].([]any)
	if len(got) != 1 {
		t.Errorf("versions = %v", got)
	}
	if sk, _ := e.Data["versions_skipped"].(map[string]any); sk["download URL refused"] != 1.0 {
		t.Errorf("versions_skipped = %v", e.Data["versions_skipped"])
	}
	if g := gapsOf(t, env); !strings.Contains(g, "version 1.1.0 not chosen") || !strings.Contains(g, "not an artifact host") {
		t.Errorf("gap missing:\n%s", g)
	}
}

// TestNPMScopeSquatting: a scope named like a company org but owned by
// strangers stays a lead with no package collected. A scope whose own
// package is maintained by company people becomes the company's, and then
// every package in it is collected, its maintainers counted as members.
func TestNPMScopeSquatting(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	out := engine.NewOut(env, "test", store.Entity{})
	for _, k := range []string{"acme", "acmecorp"} {
		oid, err := out.Entity(KOrg, "github", k, k, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := out.Evidence(oid, "verified_domain", "acme.com", 8, ""); err != nil {
			t.Fatal(err)
		}
		if err := runCollector(t, env, NPMScopeCandidates{}, pkgEntity(t, env, KOrg, "github", k)); err != nil {
			t.Fatal(err)
		}
	}
	// The squatter's repository field points at a real company repo, which
	// does not name the package: no tie.
	webID, _, err := env.Store.UpsertEntity(KRepo, "github", "acme/web", "acme/web",
		map[string]any{"scope": ScopeCompany, "package_names": map[string]any{"npm:acme-widgets": true}}, 1)
	if err != nil || webID == 0 {
		t.Fatal(err)
	}
	stranger := [][2]string{{"squat", "squat@example.org"}}
	reg.set("/-/org/acme/package", map[string]string{"@acme/foo": "write", "@acme/bar": "write"})
	reg.set(npmPath("@acme/foo"), reg.packument("@acme/foo", stranger, "git+https://github.com/acme/web.git", "", []npmVer{{v: "1.0.0"}}))
	reg.set(npmPath("@acme/bar"), reg.packument("@acme/bar", stranger, "", "ceo@acme.com", []npmVer{{v: "1.0.0"}}))

	sq := pkgEntity(t, env, KOrg, "npm", "acme")
	if sq.Points != 0 {
		t.Fatalf("candidate points = %v", sq.Points)
	}
	if err := runCollector(t, env, NPMScopes{}, sq); err != nil {
		t.Fatal(err)
	}
	noEntity(t, env, KRepo, "npm", "@acme/foo")
	noEntity(t, env, KRepo, "npm", "@acme/bar")
	noEntity(t, env, KEmail, "", "ceo@acme.com") // self-declared, unattributed: no identity
	if sq = pkgEntity(t, env, KOrg, "npm", "acme"); sq.Points != 0 {
		t.Errorf("squatted scope points = %v", sq.Points)
	}
	if g := gapsOf(t, env); !strings.Contains(g, "untied scope") {
		t.Errorf("no untied-scope gap:\n%s", g)
	}

	reg.set("/-/org/acmecorp/package", map[string]string{"@acmecorp/a": "write", "@acmecorp/b": "write"})
	reg.set(npmPath("@acmecorp/a"), reg.packument("@acmecorp/a", [][2]string{{"jdoe", "jane.doe@acme.com"}}, "", "", []npmVer{{v: "1.0.0"}}))
	reg.set(npmPath("@acmecorp/b"), reg.packument("@acmecorp/b", [][2]string{{"contractor", "c@example.org"}}, "", "", []npmVer{{v: "2.0.0"}}))
	if err := runCollector(t, env, NPMScopes{}, pkgEntity(t, env, KOrg, "npm", "acmecorp")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"@acmecorp/a", "@acmecorp/b"} {
		if e := pkgEntity(t, env, KRepo, "npm", n); RepoScope(e) != ScopeCompany {
			t.Errorf("%s scope %q", n, RepoScope(e))
		}
	}
	if sc := pkgEntity(t, env, KOrg, "npm", "acmecorp"); sc.Points < engine.Probable {
		t.Errorf("tied scope points = %v", sc.Points)
	}
	if c := pkgEntity(t, env, KAccount, "npm", "contractor"); c.Points != 5 {
		t.Errorf("scope member points = %v", c.Points)
	}
	// Judging again after the tie reuses the documents.
	if reg.hit(npmPath("@acmecorp/a")) != 1 {
		t.Errorf("@acmecorp/a fetched %d times", reg.hit(npmPath("@acmecorp/a")))
	}
}

// TestPyPISelfDeclaredOnly: a project whose only tie is a company address in
// its own metadata is a lead and creates no person or address.
func TestPyPISelfDeclaredOnly(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	reg.set("/pypi/acme-tools/json", reg.pypiProject("acme-tools", "https://github.com/elsewhere/acme-tools", "CEO <ceo@acme.com>", "", []string{"squatter"}, "1.0"))
	src := mirroredCompanyRepo(t, env, "acme/py", t.TempDir())
	r := newPkgRun(env, engine.NewOut(env, "test", src), pkgSource{entity: src, company: true})
	v, err := r.pypiPackage(context.Background(), "acme-tools")
	if err != nil {
		t.Fatal(err)
	}
	if v.scope != "" || v.lead != leadSelfDeclared {
		t.Errorf("verdict %+v", v)
	}
	noEntity(t, env, KRepo, "pypi", "acme-tools")
	noEntity(t, env, KEmail, "", "ceo@acme.com")
}

// TestPyPIUserPackagesRoles: the projects of a tied PyPI account come from
// XML-RPC. A project with a second, untied role user is a lead, one with only
// tied users is collected, and the metadata address match needs exactly one
// role user.
func TestPyPIUserPackagesRoles(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	out := engine.NewOut(env, "test", store.Entity{})
	aid, _ := out.Entity(KAccount, "pypi", "janed", "janed", map[string]any{"name": "janed"})
	_ = out.Evidence(aid, "test_tie", "x", 8, "")
	bid, _ := out.Entity(KAccount, "pypi", "kimp", "kimp", map[string]any{"name": "kimp"})
	_ = out.Evidence(bid, "test_tie", "x", 8, "")
	reg.rpc["janed"] = []string{"solo-proj", "duo-proj", "mixed-proj"}
	reg.set("/pypi/solo-proj/json", reg.pypiProject("solo-proj", "", "Jane Doe <jane.doe@acme.com>", "", []string{"janed"}, "1.0"))
	reg.set("/pypi/duo-proj/json", reg.pypiProject("duo-proj", "", "Jane Doe <jane.doe@acme.com>", "", []string{"janed", "kimp"}, "1.0"))
	reg.set("/pypi/mixed-proj/json", reg.pypiProject("mixed-proj", "", "", "", []string{"janed", "stranger"}, "1.0"))

	if err := runCollector(t, env, PyPIUserPackages{}, pkgEntity(t, env, KAccount, "pypi", "janed")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"solo-proj", "duo-proj"} {
		if e := pkgEntity(t, env, KRepo, "pypi", n); RepoScope(e) != ScopeEmployee {
			t.Errorf("%s scope %q", n, RepoScope(e))
		}
	}
	noEntity(t, env, KRepo, "pypi", "mixed-proj")
	p := pkgEntity(t, env, KPerson, "", "jane doe")
	if got := matchPoints(t, env, p.ID, aid, "package_metadata_email_is_work_email"); got != 4 {
		t.Errorf("one role user: match %v", got)
	}
	if got := matchPoints(t, env, p.ID, bid, "package_metadata_email_is_work_email"); got != -100 {
		t.Errorf("second role user got a match: %v", got)
	}
}

// TestRegistryBudget: a spent MUNCHER_REGISTRY_REQUESTS ends the job with an
// error the engine turns into a skip and a gap naming the variable, and the
// count survives in the meta table.
func TestRegistryBudget(t *testing.T) {
	t.Setenv("MUNCHER_REGISTRY_REQUESTS", "1")
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	acct := tiedNPMAccount(t, env, "jdoe")
	reg.set("/-/user/jdoe/package", map[string]string{"a": "write"})
	reg.set("/a", reg.packument("a", [][2]string{{"jdoe", "jane.doe@acme.com"}}, "", "", []npmVer{{v: "1.0.0"}}))
	err := runCollector(t, env, NPMUserPackages{}, acct)
	if !errors.Is(err, fetch.ErrBudgetExhausted) || !strings.Contains(err.Error(), "MUNCHER_REGISTRY_REQUESTS") {
		t.Fatalf("err = %v", err)
	}
	if n, _ := env.Store.MetaInt(registryBudgetKey); n != 1 {
		t.Errorf("meta count = %d", n)
	}
	if reg.hit("/a") != 0 {
		t.Error("request sent past the budget")
	}
}

// TestNPMManifestAccepts: only mirrored, non-fork company or employee repos
// that are not artifacts have their manifests read.
func TestNPMManifestAccepts(t *testing.T) {
	base := map[string]any{"scope": ScopeCompany, "mirror": "full", "mirror_path": "/x"}
	with := func(k string, v any) store.Entity {
		d := map[string]any{}
		for a, b := range base {
			d[a] = b
		}
		d[k] = v
		return store.Entity{Kind: KRepo, Platform: "github", Data: d}
	}
	for _, c := range []struct {
		e    store.Entity
		want bool
	}{
		{with("x", 1), true},
		{with("fork", true), false},
		{with("artifact", "npm"), false},
		{with("mirror", "authors"), false},
		{with("scope", ScopeWorkEmail), false},
		{with("scope", ScopeEmployee), true},
	} {
		if got := (NPMManifestNames{}).Accepts(nil, c.e); got != c.want {
			t.Errorf("%v: %v", c.e.Data, got)
		}
	}
}

func TestParseLsTree(t *testing.T) {
	oid := strings.Repeat("a", 40)
	in := "100644 blob " + oid + "     120\tpackage.json\x00" +
		"120000 blob " + oid + "      10\tlink/package.json\x00" +
		"160000 commit " + oid + "       -\tsub\x00" +
		"100755 blob " + oid + "       7\tdir/with\ttab/setup.py\x00" +
		"100644 blob XYZ 1\tbad\x00"
	got := pkgParseLsTree([]byte(in))
	if len(got) != 2 || got[0].path != "package.json" || got[0].size != 120 || got[1].path != "dir/with\ttab/setup.py" {
		t.Errorf("got %+v", got)
	}
}

func TestReadBatch(t *testing.T) {
	a, b, c := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	want := []pkgLsEntry{{path: "x", oid: a}, {path: "y", oid: b}, {path: "z", oid: c}}
	in := a + " blob 3\nabc\n" + b + " missing\n" + c + " blob 12\n0123456789AB\n"
	var got []string
	err := pkgReadBatch(bufio.NewReader(strings.NewReader(in)), want, 5, func(e pkgLsEntry, d []byte) {
		got = append(got, e.path+"="+string(d))
	})
	if err != nil || len(got) != 1 || got[0] != "x=abc" {
		t.Errorf("got %v, %v", got, err)
	}
	if err := pkgReadBatch(bufio.NewReader(strings.NewReader(b+" blob 1\nq\n")), want[:1], 5, func(pkgLsEntry, []byte) {}); err == nil {
		t.Error("out-of-step answer accepted")
	}
}

func FuzzPkgParseLsTree(f *testing.F) {
	oid := strings.Repeat("0", 40)
	f.Add([]byte("100644 blob " + oid + " 12\tpackage.json\x00"))
	f.Add([]byte("100644 blob " + oid + " -1\t\x00\t\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, e := range pkgParseLsTree(b) {
			if e.size < 0 || !isOID(e.oid) || e.path == "" {
				t.Fatalf("bad entry %+v", e)
			}
		}
	})
}

func FuzzReadBatch(f *testing.F) {
	oid := strings.Repeat("1", 40)
	f.Add([]byte(oid + " blob 3\nabc\n"))
	f.Add([]byte(oid + " blob 99999999999\n"))
	f.Add([]byte(oid + " missing\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		want := []pkgLsEntry{{path: "p", oid: oid}, {path: "q", oid: oid}}
		_ = pkgReadBatch(bufio.NewReader(bytes.NewReader(b)), want, 64, func(_ pkgLsEntry, d []byte) {
			if len(d) > 64 {
				t.Fatalf("blob of %d bytes over the cap", len(d))
			}
		})
	})
}

func TestResolveManifestsPrivateDefault(t *testing.T) {
	m := resolveManifests([]headFile{
		{"apps/.npmrc", []byte("registry=https://npm.corp.example.net/\n")},
		{"apps/web/package.json", []byte(`{"name":"web-app"}`)},
		{"libs/package.json", []byte(`{"name":"public-lib"}`)},
	})
	if len(m.npm) != 1 || m.npm[0].Name != "public-lib" || len(m.private) != 1 || m.private[0].name != "web-app" {
		t.Errorf("npm %+v private %+v", m.npm, m.private)
	}
}

// TestHeadFilesErrors: an empty mirror has no manifests, but a missing or
// broken mirror is an error (the engine turns it into a gap), never a silent
// "no manifests".
func TestHeadFilesErrors(t *testing.T) {
	ctx := context.Background()
	empty := filepath.Join(t.TempDir(), "empty.git")
	git(t, filepath.Dir(empty), nil, "init", "-q", "--bare", empty)
	if fs, gaps, err := headFiles(ctx, empty, func(string) bool { return true }); err != nil || len(fs) != 0 || len(gaps) != 0 {
		t.Errorf("empty mirror: %v %v %v", fs, gaps, err)
	}
	if _, _, err := headFiles(ctx, filepath.Join(t.TempDir(), "gone.git"), func(string) bool { return true }); err == nil {
		t.Error("missing mirror read as having no manifests")
	}
	if _, _, err := headFiles(ctx, t.TempDir(), func(string) bool { return true }); err == nil {
		t.Error("non-repository read as having no manifests")
	}
}

// TestNPMScopeNamedOtherThanOrg: a company manifest names a scoped package
// whose scope matches no company org. The package links back to the repo
// that names it, so it is collected, and that ties the scope (5, probable),
// which re-queues the scope's listing. Listing it then collects the scope's
// other packages as the company's.
func TestNPMScopeNamedOtherThanOrg(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	mirror := mirrorFixture(t, map[string][]byte{
		"package.json": []byte(`{"name":"@widgetco/button","repository":"github:acme/web"}`),
	})
	repo := mirroredCompanyRepo(t, env, "acme/web", mirror)
	stranger := [][2]string{{"dev1", "dev1@example.org"}}
	reg.set(npmPath("@widgetco/button"), reg.packument("@widgetco/button", stranger, "git+https://github.com/acme/web.git", "", []npmVer{{v: "1.0.0"}}))
	reg.set(npmPath("@widgetco/icons"), reg.packument("@widgetco/icons", stranger, "", "", []npmVer{{v: "0.1.0"}}))
	reg.set("/-/org/widgetco/package", map[string]string{"@widgetco/button": "write", "@widgetco/icons": "write"})

	// The scope was listed earlier as an untied candidate.
	scID, _, err := env.Store.UpsertEntity(KOrg, "npm", "widgetco", "widgetco", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Store.StartJob(NPMScopes{}.Name(), scID); err != nil {
		t.Fatal(err)
	}
	if err := env.Store.FinishJob(NPMScopes{}.Name(), scID, "done", ""); err != nil {
		t.Fatal(err)
	}
	if err := runCollector(t, env, NPMManifestNames{}, repo); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := env.Store.JobState(NPMScopes{}.Name(), scID); st != "" {
		t.Errorf("npm_scopes job not re-queued after the tie: state %q", st)
	}
	if e := pkgEntity(t, env, KRepo, "npm", "@widgetco/button"); RepoScope(e) != ScopeCompany {
		t.Errorf("button scope %q", RepoScope(e))
	}
	sc := pkgEntity(t, env, KOrg, "npm", "widgetco")
	if sc.Points != ptsScopeTiedLink || sc.Points < engine.Probable {
		t.Fatalf("scope points = %v", sc.Points)
	}
	if err := runCollector(t, env, NPMScopes{}, sc); err != nil {
		t.Fatal(err)
	}
	if e := pkgEntity(t, env, KRepo, "npm", "@widgetco/icons"); RepoScope(e) != ScopeCompany || str(e.Data, "attribution") != "package_in_company_scope" {
		t.Errorf("icons scope %q attribution %q", RepoScope(e), str(e.Data, "attribution"))
	}
	// Only repository links tie the scope, and anyone can register an
	// unclaimed scope and write that link. The maintainer stays a lead, so
	// npm_user_packages never runs on the account.
	dev := pkgEntity(t, env, KAccount, "npm", "dev1")
	if dev.Points != ptsPkgLinkScopeRole || dev.Points >= engine.Probable || (NPMUserPackages{}).Accepts(env, dev) {
		t.Fatalf("maintainer of a link-tied scope: points %v", dev.Points)
	}
	if !strings.Contains(gapsOf(t, env), "only by repository links") {
		t.Error("no gap for the maintainers kept as leads")
	}

	// A second package of the scope is maintained by a company person: the
	// scope is now tied by people, its listing runs again, and that pass
	// promotes the maintainers.
	if err := env.Store.StartJob(NPMScopes{}.Name(), sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := env.Store.FinishJob(NPMScopes{}.Name(), sc.ID, "done", ""); err != nil {
		t.Fatal(err)
	}
	r := newPkgRun(env, engine.NewOut(env, "test", repo), pkgSource{entity: repo, company: true})
	people := verdict{scope: ScopeCompany, feature: "package_maintained_by_company_people", value: "1"}
	if err := r.tieCompanyPackage("npm", "@widgetco/core", people); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := env.Store.JobState(NPMScopes{}.Name(), sc.ID); st != "" {
		t.Fatalf("npm_scopes not re-queued when the tie got stronger: state %q", st)
	}
	if err := runCollector(t, env, NPMScopes{}, pkgEntity(t, env, KOrg, "npm", "widgetco")); err != nil {
		t.Fatal(err)
	}
	if dev = pkgEntity(t, env, KAccount, "npm", "dev1"); dev.Points < engine.Probable {
		t.Errorf("maintainer of a people-tied scope: points %v", dev.Points)
	}
	// A third tie changes nothing: no further re-queue.
	if err := env.Store.StartJob(NPMScopes{}.Name(), sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := env.Store.FinishJob(NPMScopes{}.Name(), sc.ID, "done", ""); err != nil {
		t.Fatal(err)
	}
	if err := r.tieCompanyPackage("npm", "@widgetco/extra", people); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := env.Store.JobState(NPMScopes{}.Name(), sc.ID); st != "done" {
		t.Errorf("npm_scopes re-queued again: state %q", st)
	}
}

// TestPackageUpgradeToCompany: a package first collected as an employee's
// (found through the employee's account) becomes the company's once its
// scope is tied to the company. setScope alone would keep employee.
func TestPackageUpgradeToCompany(t *testing.T) {
	env := pkgEnv(t)
	reg := newFakeRegistry(t)
	acct := tiedNPMAccount(t, env, "jdoe")
	reg.set("/-/user/jdoe/package", map[string]string{"@acmecorp/a": "write"})
	reg.set(npmPath("@acmecorp/a"), reg.packument("@acmecorp/a", [][2]string{{"jdoe", "jdoe@gmail.example"}}, "", "", []npmVer{{v: "1.0.0"}}))
	if err := runCollector(t, env, NPMUserPackages{}, acct); err != nil {
		t.Fatal(err)
	}
	pkg := pkgEntity(t, env, KRepo, "npm", "@acmecorp/a")
	if RepoScope(pkg) != ScopeEmployee {
		t.Fatalf("first scope %q", RepoScope(pkg))
	}
	// artifact_mirror already built it as an employee package.
	if _, _, err := env.Store.UpsertEntity(KRepo, "npm", "@acmecorp/a", "", map[string]any{"mirrored_scope": ScopeEmployee, "mirror": "full"}, 1); err != nil {
		t.Fatal(err)
	}
	out := engine.NewOut(env, "test", store.Entity{})
	oid, err := out.Entity(KOrg, "npm", "acmecorp", "acmecorp", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Evidence(oid, "test_tie", "x", 8, ""); err != nil {
		t.Fatal(err)
	}
	reg.set("/-/org/acmecorp/package", map[string]string{"@acmecorp/a": "write"})
	if err := runCollector(t, env, NPMScopes{}, pkgEntity(t, env, KOrg, "npm", "acmecorp")); err != nil {
		t.Fatal(err)
	}
	pkg = pkgEntity(t, env, KRepo, "npm", "@acmecorp/a")
	if RepoScope(pkg) != ScopeCompany || str(pkg.Data, "mirror") != "stale" {
		t.Errorf("after the scope tie: scope %q mirror %q", RepoScope(pkg), str(pkg.Data, "mirror"))
	}
}
