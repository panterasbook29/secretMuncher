package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/registry"
)

type route struct {
	status int
	file   string
	body   string
	accept string // when set, only this Accept matches
	header map[string]string
}

// fake serves routes keyed by escaped path (plus query when the key has one).
type fake struct {
	t      *testing.T
	routes map[string][]route
	hits   atomic.Int64
	srv    *httptest.Server
}

func newFake(t *testing.T, routes map[string][]route) *fake {
	f := &fake{t: t, routes: routes}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	key := r.URL.EscapedPath()
	rs, ok := f.routes[key+"?"+r.URL.RawQuery]
	if !ok {
		rs = f.routes[key]
	}
	for _, rt := range rs {
		if rt.accept != "" && rt.accept != r.Header.Get("Accept") {
			continue
		}
		body := []byte(rt.body)
		if rt.file != "" {
			b, err := os.ReadFile(filepath.Join("testdata", rt.file))
			if err != nil {
				f.t.Fatal(err)
			}
			body = b
		}
		for k, v := range rt.header {
			w.Header().Set(k, v)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		if rt.status == 0 {
			rt.status = 200
		}
		w.WriteHeader(rt.status)
		_, _ = w.Write(body)
		return
	}
	w.WriteHeader(404)
	_, _ = w.Write([]byte(`{"error":"Not found"}`))
}

func client(f *fake) *Client {
	fc := fetch.New("")
	fc.MinInterval = 0
	fc.MaxRetries = 0
	return &Client{G: fc, Base: f.srv.URL}
}

func expressRoutes() map[string][]route {
	return map[string][]route{
		"/express": {
			{file: "npm_packument_abbrev_express_trimmed.json", accept: acceptAbbrev},
			{file: "npm_packument_full_express_trimmed.json", accept: acceptFull},
		},
		"/express/5.3.0": {{file: "npm_version_doc_express_5.3.0.json"}},
		"/express/9.9.9": {{status: 404, file: "npm_version_404.json"}},
		"/nope":          {{status: 404, file: "npm_packument_404.json"}},
	}
}

func TestPackumentFull(t *testing.T) {
	c := client(newFake(t, expressRoutes()))
	p, err := c.Packument(context.Background(), "express", false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "express" || p.Abbreviated || p.DistTags["latest"] != "5.3.0" || len(p.Maintainers) != 5 {
		t.Fatalf("top level: %+v", p)
	}
	if p.Author == nil || p.Author.Name != "TJ Holowaychuk" || p.Author.Email != "tj@vision-media.ca" {
		t.Fatalf("author: %+v", p.Author)
	}
	if ref, ok := p.Repository.Ref(); !ok || ref.Platform != "github" || ref.Key != "expressjs/express" {
		t.Fatalf("repository: %+v", ref)
	}
	if len(p.Versions) != 3 || p.BadVersions != 0 {
		t.Fatalf("versions: %d bad %d", len(p.Versions), p.BadVersions)
	}
	if !p.Time.Versions["5.3.0"].Equal(time.Date(2026, 10, 9, 12, 56, 54, 505e6, time.UTC)) || p.Time.Created.IsZero() || p.Time.Unpublished != nil {
		t.Fatalf("time: %+v", p.Time)
	}
	old := p.Versions["1.0.0"]
	if old.Maintainers != nil || old.NPMUser != nil || !old.Deprecated.Is || old.Deprecated.Message != "express 1.x series is deprecated" {
		t.Fatalf("1.0.0: %+v", old)
	}
	if p.Versions["5.1.0"].Deprecated.Is {
		t.Fatal("absent deprecated read as deprecated")
	}
	v := p.Versions["5.3.0"]
	if v.NPMUser == nil || v.NPMUser.Name != "GitHub Actions" || v.NPMUser.Approver == nil ||
		v.NPMUser.Approver.Name != "ulisesgascon" || v.NPMUser.TrustedPublisher == nil || v.NPMUser.TrustedPublisher.ID != "github" {
		t.Fatalf("trusted publisher: %+v", v.NPMUser)
	}
	if v.GitHead != "cf6722bf89a86905281d9160b6482e08166b5ef0" {
		t.Fatalf("gitHead: %q", v.GitHead)
	}
}

func TestPackumentAbbreviated(t *testing.T) {
	c := client(newFake(t, expressRoutes()))
	p, err := c.Packument(context.Background(), "express", true)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Abbreviated || p.Modified == "" || p.Maintainers != nil || p.Author != nil || len(p.Time.Versions) != 0 {
		t.Fatalf("abbreviated: %+v", p)
	}
	v := p.Versions["5.3.0"]
	if v.Dist.Tarball != "https://registry.npmjs.org/express/-/express-5.3.0.tgz" || v.Dist.UnpackedSize != 76638 || v.Dist.FileCount != 10 {
		t.Fatalf("dist: %+v", v.Dist)
	}
	if !p.Versions["1.0.0"].Deprecated.Is {
		t.Fatal("deprecated lost")
	}
	// No times: selection falls back to version order.
	got := registry.Select(p.Releases(), 1)
	if len(got) != 2 || got[0].Version != "5.3.0" || got[1].Version != "1.0.0" {
		t.Fatalf("select: %+v", got)
	}
}

func TestContacts(t *testing.T) {
	c := client(newFake(t, expressRoutes()))
	p, err := c.Packument(context.Background(), "express", false)
	if err != nil {
		t.Fatal(err)
	}
	cs := p.Contacts()
	find := func(role, name string) *Contact {
		for i := range cs {
			if cs[i].Role == role && cs[i].Name == name {
				return &cs[i]
			}
		}
		return nil
	}
	if a := find(RoleApprover, "ulisesgascon"); a == nil || !a.Verified || a.Bot || a.Version != "5.3.0" {
		t.Fatalf("approver: %+v", a)
	}
	if b := find(RolePublisher, "GitHub Actions"); b == nil || !b.Bot {
		t.Fatalf("OIDC publisher not a bot: %+v", b)
	}
	if a := find(RoleAuthor, "TJ Holowaychuk"); a == nil || a.Verified || a.Version != "" {
		t.Fatalf("author: %+v", a)
	}
	if m := find(RoleMaintainer, "wesleytodd"); m == nil || !m.Verified || m.Email != "wes@wesleytodd.com" {
		t.Fatalf("maintainer: %+v", m)
	}
	seen := map[string]bool{}
	for _, x := range cs {
		k := x.Role + x.Name + x.Email
		if seen[k] {
			t.Fatalf("duplicate %+v", x)
		}
		seen[k] = true
	}
	// Deterministic.
	if fmt.Sprint(cs) != fmt.Sprint(p.Contacts()) {
		t.Fatal("contacts order not stable")
	}
}

func TestVersionDocument(t *testing.T) {
	c := client(newFake(t, expressRoutes()))
	v, err := c.Version(context.Background(), "express", "5.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != "5.3.0" || len(v.Maintainers) != 5 || v.NPMUser.Approver == nil {
		t.Fatalf("%+v", v)
	}
	if len(v.Contacts()) == 0 {
		t.Fatal("no contacts")
	}
	_, err = c.Version(context.Background(), "express", "9.9.9")
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("bare string 404: %v", err)
	}
	if _, err := c.Packument(context.Background(), "nope", false); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("object 404: %v", err)
	}
}

func TestDownload(t *testing.T) {
	c := &Client{Base: DefaultBase}
	v := &Version{Name: "express", Version: "5.3.0", Dist: Dist{
		Tarball:      "https://registry.npmjs.org/express/-/express-5.3.0.tgz",
		Integrity:    "sha512-qCqy1xSoaugxOD4IVHb1ZWdkvCF2W3aE2okKouWj8VwJ+ztskSiXoBnCSJqfKT+cVPJhuJqe9YLbY425+Zh00g==",
		UnpackedSize: 76638,
	}}
	d, err := c.Download(v)
	if err != nil || d.Filename != "express-5.3.0.tgz" || d.Digest != v.Dist.Integrity || d.Size != 76638 {
		t.Fatalf("%+v %v", d, err)
	}
	for _, bad := range []string{
		"https://evil.example/express-5.3.0.tgz",
		"https://user:secretvalue@registry.npmjs.org/express/-/express-5.3.0.tgz",
		"http://registry.npmjs.org/express/-/express-5.3.0.tgz",
		"",
	} {
		w := *v
		w.Dist.Tarball = bad
		if _, err := c.Download(&w); !errors.Is(err, registry.ErrUnsafeURL) || strings.Contains(err.Error(), "secretvalue") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, in := range []struct {
		integrity string
		digest    string
		ok        bool
	}{
		{"", "", true},
		{"sha1-SIpNeKluuyPs9t8XeoFXTMXv5wk=", "", true},
		{"sha1-SIpNeKluuyPs9t8XeoFXTMXv5wk= " + v.Dist.Integrity, v.Dist.Integrity, true},
		{"sha512-short", "", false},
		{"md5-abc", "", false},
		{"garbage", "", false},
	} {
		w := *v
		w.Dist.Integrity = in.integrity
		d, err := c.Download(&w)
		if (err == nil) != in.ok || d.Digest != in.digest {
			t.Errorf("integrity %q: %+v %v", in.integrity, d, err)
		}
		if err != nil && !errors.Is(err, registry.ErrMalformed) {
			t.Errorf("integrity %q: %v", in.integrity, err)
		}
	}
	// A private registry base: its own tarballs are fine, even on http.
	p := &Client{Base: "http://127.0.0.1:4873"}
	w := *v
	w.Dist.Tarball = "http://127.0.0.1:4873/express/-/express-5.3.0.tgz"
	if _, err := p.Download(&w); err != nil {
		t.Fatal(err)
	}
}

func TestAccessLists(t *testing.T) {
	f := newFake(t, map[string][]route{
		"/-/user/gr2m/package":    {{file: "npm_user_packages_gr2m_trimmed.json"}},
		"/-/org/octokit/package":  {{file: "npm_org_packages_octokit_trimmed.json"}},
		"/-/org/nosuchx/package":  {{status: 404, file: "npm_scope_404.json"}},
		"/-/org/arrayish/package": {{body: `["a"]`}},
	})
	c := client(f)
	ctx := context.Background()
	u, err := c.UserPackages(ctx, "gr2m")
	if err != nil || len(u) != 12 || u["@octokit/fixtures"] != "write" {
		t.Fatalf("%v %v", u, err)
	}
	o, err := c.ScopePackages(ctx, "@octokit")
	if err != nil || len(o) != 10 {
		t.Fatalf("%v %v", o, err)
	}
	if _, err := c.ScopePackages(ctx, "nosuchx"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("scope 404: %v", err)
	}
	if _, err := c.ScopePackages(ctx, "arrayish"); !errors.Is(err, registry.ErrMalformed) {
		t.Fatalf("array: %v", err)
	}
}

func TestErrorsClassified(t *testing.T) {
	f := newFake(t, map[string][]route{
		"/limited": {{status: 429, header: map[string]string{"Retry-After": "7"}}},
		"/html":    {{body: "<!DOCTYPE html><title>Just a moment</title>", header: map[string]string{"Content-Type": "text/html"}}},
		"/broken":  {{body: `{"name":`}},
		"/empty":   {{body: `{}`}},
		"/huge":    {{body: `{"name":"huge","readme":"` + strings.Repeat("x", 4096) + `"}`}},
	})
	c := client(f)
	ctx := context.Background()
	if _, err := c.Packument(ctx, "limited", false); !errors.Is(err, registry.ErrRateLimited) {
		t.Errorf("429: %v", err)
	}
	for _, n := range []string{"html", "broken", "empty"} {
		if _, err := c.Packument(ctx, n, false); !errors.Is(err, registry.ErrMalformed) {
			t.Errorf("%s: %v", n, err)
		}
	}
	c.G.(*fetch.Client).MaxBody = 1024
	if _, err := c.Packument(ctx, "huge", false); !errors.Is(err, registry.ErrTooLarge) {
		t.Errorf("huge: %v", err)
	}
}

func TestValidName(t *testing.T) {
	good := []string{"express", "Express", "@octokit/core", "a", "lodash.merge", "x-y_z~1", strings.Repeat("a", 214)}
	bad := []string{
		"", "@", "@foo", "@/foo", "@foo/", "@foo/bar/baz", "foo/bar", "../etc", "a/../b", "/../",
		"%2f", "foo%2fbar", "@foo%2fbar", ".hidden", "_under", ".", "..", "a b", "ünï", "a\x00b",
		"a?b", "a#b", "a:b", strings.Repeat("a", 215), strings.Repeat("a", 300), "@" + strings.Repeat("s", 210) + "/abcd",
	}
	for _, n := range good {
		if err := ValidName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range bad {
		if err := ValidName(n); !errors.Is(err, registry.ErrInvalidName) {
			t.Errorf("%q accepted", n)
		}
	}
	if p, _ := PackagePath("@octokit/core"); p != "/@octokit%2fcore" {
		t.Fatalf("scoped path %q", p)
	}
	for _, v := range []string{"1.0.0", "1.0.0-rc.1+build.5", "latest", "next-4"} {
		if ValidVersion(v) != nil {
			t.Errorf("version %q refused", v)
		}
	}
	for _, v := range []string{"", "..", "1.0/..", "1%2f", "a b", strings.Repeat("1", 300)} {
		if ValidVersion(v) == nil {
			t.Errorf("version %q accepted", v)
		}
	}
}

func TestInvalidNamesSendNothing(t *testing.T) {
	f := newFake(t, nil)
	c := client(f)
	ctx := context.Background()
	_, e1 := c.Packument(ctx, "../admin", false)
	_, e2 := c.Version(ctx, "express", "../../-/user/x")
	_, e3 := c.UserPackages(ctx, "a/b")
	_, e4 := c.ScopePackages(ctx, "@")
	_, e5 := c.Search(ctx, strings.Repeat("q", 300), 0, 10)
	for i, err := range []error{e1, e2, e3, e4, e5} {
		if !errors.Is(err, registry.ErrInvalidName) {
			t.Errorf("%d: %v", i, err)
		}
	}
	if f.hits.Load() != 0 {
		t.Fatalf("%d requests sent", f.hits.Load())
	}
}

func TestScopedPathSent(t *testing.T) {
	f := newFake(t, map[string][]route{
		"/@octokit%2fcore": {{body: `{"name":"@octokit/core","versions":{}}`}},
	})
	p, err := client(f).Packument(context.Background(), "@octokit/core", false)
	if err != nil || p.Name != "@octokit/core" {
		t.Fatalf("%v %v", p, err)
	}
}

func TestLenientShapes(t *testing.T) {
	doc := `{
	  "name": "odd", "maintainers": null, "homepage": ["x"], "bugs": "https://example.invalid/b",
	  "author": "Jane Doe <jane@corp.example> (https://jane.example)",
	  "contributors": ["Bob <bob@corp.example>", {"name": "Eve", "email": "eve@corp.example"}, 7, null],
	  "repository": "gitlab:grp/sub/proj",
	  "time": {"created": "2020-01-01T00:00:00Z", "1.0.0": "2020-01-02T00:00:00Z", "2.0.0": "nonsense", "bad": 5},
	  "dist-tags": {"latest": "2.0.0", "weird": 3},
	  "versions": {
	    "1.0.0": {"version": "1.0.0", "deprecated": "", "maintainers": "solo <solo@corp.example>", "_npmUser": "pub <pub@corp.example>",
	              "repository": ["git://github.com/a/b.git"], "dist": {"tarball": "https://registry.npmjs.org/odd/-/odd-1.0.0.tgz", "unpackedSize": "12"}},
	    "2.0.0": {"deprecated": true, "dist": {"tarball": "https://registry.npmjs.org/odd/-/odd-2.0.0.tgz", "unpackedSize": "big"}},
	    "3.0.0": "not an object",
	    "4.0.0": null,
	    "5.0.0": {"deprecated": null, "dist": []}
	  }
	}`
	var p Packument
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	if p.Maintainers != nil || p.Homepage != "" || p.Bugs.URL == "" || p.DistTags["latest"] != "2.0.0" || len(p.DistTags) != 1 {
		t.Fatalf("top: %+v", p)
	}
	if p.Author.Name != "Jane Doe" || p.Author.Email != "jane@corp.example" || p.Author.URL != "https://jane.example" {
		t.Fatalf("author string form: %+v", p.Author)
	}
	if len(p.Contributors) != 2 || p.Contributors[0].Email != "bob@corp.example" || p.Contributors[1].Name != "Eve" {
		t.Fatalf("contributors: %+v", p.Contributors)
	}
	if ref, ok := p.Repository.Ref(); !ok || ref.Platform != "gitlab" || ref.Key != "grp/sub/proj" {
		t.Fatalf("repo: %+v", ref)
	}
	if len(p.Versions) != 3 || p.BadVersions != 2 {
		t.Fatalf("versions %d bad %d", len(p.Versions), p.BadVersions)
	}
	v1, v2, v5 := p.Versions["1.0.0"], p.Versions["2.0.0"], p.Versions["5.0.0"]
	if v1.Deprecated.Is || !v2.Deprecated.Is || v5.Deprecated.Is {
		t.Fatal("deprecated shapes")
	}
	if len(v1.Maintainers) != 1 || v1.Maintainers[0].Name != "solo" || v1.NPMUser.Email != "pub@corp.example" {
		t.Fatalf("string people: %+v %+v", v1.Maintainers, v1.NPMUser)
	}
	if ref, ok := v1.Repository.Ref(); !ok || ref.Key != "a/b" {
		t.Fatalf("array repository: %+v", ref)
	}
	if v1.Dist.UnpackedSize != 12 || v2.Dist.UnpackedSize != 0 || v2.Dist.Tarball == "" || v2.Version != "2.0.0" {
		t.Fatalf("dist: %+v %+v", v1.Dist, v2.Dist)
	}
	// 2.0.0 has a bad time, 5.0.0 no tarball.
	got := registry.Select(p.Releases(), 5)
	if len(got) != 2 || got[0].Version != "1.0.0" || got[1].Version != "2.0.0" {
		t.Fatalf("select: %+v", got)
	}
}

func TestTimeMissingAndUnpublished(t *testing.T) {
	var p Packument
	if err := json.Unmarshal([]byte(`{"name":"gone","time":{"created":"2020-01-01T00:00:00Z","1.0.0":"2020-01-01T00:00:00Z","unpublished":{"time":"2021-01-01T00:00:00Z","versions":["1.0.0"]}}}`), &p); err != nil {
		t.Fatal(err)
	}
	if p.Time.Unpublished == nil || len(p.Time.Unpublished.Versions) != 1 || p.Time.Unpublished.Time.Year() != 2021 {
		t.Fatalf("%+v", p.Time.Unpublished)
	}
	// Unknown unpublished shape still marks the package and skips everything.
	var q Packument
	_ = json.Unmarshal([]byte(`{"name":"gone2","time":{"unpublished":42},"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/x.tgz"}}}}`), &q)
	if q.Time.Unpublished == nil || registry.Select(q.Releases(), 3) != nil {
		t.Fatal("unpublished package selected")
	}
	var r Packument
	_ = json.Unmarshal([]byte(`{"name":"notime","versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/x.tgz"}}}}`), &r)
	if got := registry.Select(r.Releases(), 3); len(got) != 1 {
		t.Fatalf("no time: %+v", got)
	}
	// An explicit null is no unpublish at all.
	var n Packument
	_ = json.Unmarshal([]byte(`{"name":"live","time":{"unpublished":null,"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/x.tgz"}}}}`), &n)
	if n.Time.Unpublished != nil || len(registry.Select(n.Releases(), 3)) != 1 {
		t.Fatalf("null unpublished: %+v", n.Time)
	}
}

func TestManyVersions(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"name":"many","maintainers":[{"name":"m","email":"m@corp.example"}],"time":{`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"1.0.%d":"%s"`, i, time.Unix(int64(1e9+i*60), 0).UTC().Format(time.RFC3339))
	}
	b.WriteString(`},"versions":{`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"1.0.%d":{"version":"1.0.%d","maintainers":[{"name":"m","email":"m@corp.example"}],"dist":{"tarball":"https://registry.npmjs.org/many/-/many-1.0.%d.tgz"}}`, i, i, i)
	}
	b.WriteString(`}}`)
	var p Packument
	start := time.Now()
	if err := json.Unmarshal([]byte(b.String()), &p); err != nil {
		t.Fatal(err)
	}
	got := registry.Select(p.Releases(), 10)
	if len(got) != 11 || got[0].Version != "1.0.4999" || got[10].Version != "1.0.0" {
		t.Fatalf("select: %v", got)
	}
	if cs := p.Contacts(); len(cs) != 1 {
		t.Fatalf("contacts not deduplicated: %d", len(cs))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("too slow: %s", d)
	}
}

func TestSearchSample(t *testing.T) {
	f := newFake(t, map[string][]route{
		"/-/v1/search?from=0&size=2&text=maintainer%3Agr2m": {{file: "npm_search_maintainer_gr2m_size2.json"}},
		"/-/v1/search?from=0&size=250&text=scope%3Aoctokit": {{file: "npm_search_scope_without_at_empty.json"}},
		"/-/v1/search": {{status: 400, file: "npm_search_400_from.json"}},
	})
	c := client(f)
	ctx := context.Background()
	page, err := c.Search(ctx, "maintainer:gr2m", 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Objects) != 2 || page.Total == 0 {
		t.Fatalf("%+v", page)
	}
	o := page.Objects[0]
	if o.Name != "@octokit/types" || o.Dependents != 202 || !o.Publisher.Trusted || o.Publisher.Username != "GitHub Actions" {
		t.Fatalf("object: %+v", o)
	}
	if len(o.Maintainers) != 3 || o.Maintainers[1].Username != "gr2m" || o.Maintainers[1].Email != "gregor@martynus.net" {
		t.Fatalf("maintainers: %+v", o.Maintainers)
	}
	if ref, ok := registry.ParseRepo(o.Links.Repository); !ok || ref.Key != "octokit/types.ts" {
		t.Fatalf("links: %+v", ref)
	}
	empty, err := c.Search(ctx, "scope:octokit", 0, 0)
	if err != nil || len(empty.Objects) != 0 || empty.Total != 0 {
		t.Fatalf("empty: %+v %v", empty, err)
	}
	_, err = c.Search(ctx, "other", 5, 10)
	var se *registry.StatusError
	if !errors.As(err, &se) || se.Status != 400 || !strings.Contains(se.Msg, "must be an integer") {
		t.Fatalf("400: %v", err)
	}
}

// pagedSearch serves total synthetic hits honoring from and size.
func pagedSearch(t *testing.T, total int, calls *atomic.Int64) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var from, size int
		fmt.Sscan(r.URL.Query().Get("from"), &from)
		fmt.Sscan(r.URL.Query().Get("size"), &size)
		if size > MaxPageSize {
			t.Errorf("size %d over the cap", size)
		}
		var objs []string
		for i := from; i < from+size && i < total; i++ {
			objs = append(objs, fmt.Sprintf(`{"dependents":%d,"package":{"name":"pkg-%d","maintainers":[{"username":"u","email":"u@corp.example"}]}}`, i, i))
		}
		fmt.Fprintf(w, `{"objects":[%s],"total":%d}`, strings.Join(objs, ","), total)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSearchAll(t *testing.T) {
	cases := []struct {
		total, max, want int
		truncated        bool
		calls            int64
	}{
		{403, 1000, 403, false, 2},
		{600, 300, 300, true, 2},
		{0, 100, 0, false, 1},
		{250, 250, 250, false, 1},
		{10, 0, 10, false, 1},
	}
	for _, c := range cases {
		var calls atomic.Int64
		srv := pagedSearch(t, c.total, &calls)
		fc := fetch.New("")
		fc.MinInterval = 0
		cl := &Client{G: fc, Base: srv.URL}
		res, err := cl.SearchAll(context.Background(), "corp", c.max)
		if err != nil || len(res.Objects) != c.want || res.Truncated != c.truncated || calls.Load() != c.calls {
			t.Errorf("%+v: got %d truncated=%v calls=%d err=%v", c, len(res.Objects), res.Truncated, calls.Load(), err)
		}
	}
}

func TestSearchAllEndlessTotal(t *testing.T) {
	// A total that never stops and a page that repeats: bounded, marked truncated.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"objects":[{"package":{"name":"same"}}],"total":100000000}`)
	}))
	defer srv.Close()
	fc := fetch.New("")
	fc.MinInterval = 0
	res, err := (&Client{G: fc, Base: srv.URL}).SearchAll(context.Background(), "x", 5000)
	if err != nil || !res.Truncated || len(res.Objects) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestParsePerson(t *testing.T) {
	cases := []struct {
		in   string
		want Person
	}{
		{"Barney Rubble <b@rubble.com> (http://barnyrubble.tumblr.com/)", Person{"Barney Rubble", "b@rubble.com", "http://barnyrubble.tumblr.com/"}},
		{"Barney Rubble", Person{Name: "Barney Rubble"}},
		{"<b@rubble.com>", Person{Email: "b@rubble.com"}},
		{"b@rubble.com", Person{Email: "b@rubble.com"}},
		{"Barney (http://x.example)", Person{Name: "Barney", URL: "http://x.example"}},
		{"Barney <not an email>", Person{Name: "Barney"}},
		{"Barney <b@rubble.com", Person{Name: "Barney"}},
		{"  spaced   name  <  b@r.co  > ", Person{Name: "spaced name", Email: "b@r.co"}},
		{"", Person{}},
		{"<<<>>>", Person{}},
	}
	for _, c := range cases {
		if got := ParsePerson(c.in); got != c.want {
			t.Errorf("%q: got %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestIsBot(t *testing.T) {
	for _, c := range []struct {
		name, email string
		bot         bool
	}{
		{"GitHub Actions", "npm-oidc-no-reply@github.com", true},
		{"octokitbot", "security+octokitbot@github.com", true},
		{"renovate[bot]", "", true},
		{"someone", "no-reply@corp.example", true},
		// A GitHub noreply address names a real account: not a bot.
		{"someone", "1234+someone@users.noreply.github.com", false},
		{"wesleytodd", "wes@wesleytodd.com", false},
		{"abbott", "abbott@corp.example", false},
	} {
		if IsBot(c.name, c.email) != c.bot {
			t.Errorf("%+v", c)
		}
	}
}

func FuzzParsePerson(f *testing.F) {
	for _, s := range []string{"Name <a@b.c> (http://x)", "a@b.c", "<", "(", "N (u) <e@x.y>", "\xff<a@b.c>"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p := ParsePerson(s)
		if strings.ContainsAny(p.Name, "<>") || strings.ContainsAny(p.Email, "<>() ,") || strings.ContainsAny(p.URL, "<>() ") {
			t.Fatalf("%q -> %+v", s, p)
		}
		if p.Email != "" && !strings.Contains(p.Email, "@") {
			t.Fatalf("%q -> email %q", s, p.Email)
		}
		if len(p.Name)+len(p.Email)+len(p.URL) > 3*maxPersonLen {
			t.Fatalf("unbounded output")
		}
		if p.Name != strings.TrimSpace(p.Name) {
			t.Fatalf("untrimmed name %q", p.Name)
		}
	})
}

func FuzzPackument(f *testing.F) {
	for _, n := range []string{"npm_packument_full_express_trimmed.json", "npm_packument_abbrev_express_trimmed.json", "npm_version_doc_express_5.3.0.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"versions":{"1":{"maintainers":"x <y@z.w>","_npmUser":"q","deprecated":true}},"time":{"unpublished":{}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var p Packument
		if json.Unmarshal(b, &p) != nil {
			return
		}
		_ = p.Contacts()
		rs := p.Releases()
		_ = registry.Select(rs, 3)
		c := &Client{Base: DefaultBase}
		for _, v := range p.Versions {
			d, err := c.Download(v)
			if err != nil {
				continue
			}
			u, perr := url.Parse(d.URL)
			if perr != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || !strings.EqualFold(u.Host, "registry.npmjs.org") {
				t.Fatalf("unsafe URL passed: %q", d.URL)
			}
		}
	})
}

func TestSearchAllShortOfTotal(t *testing.T) {
	// The registry stops sending hits before its own total: the result must
	// say hits were left unread.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("from") == "0" {
			fmt.Fprint(w, `{"objects":[{"package":{"name":"a"}}],"total":50}`)
			return
		}
		fmt.Fprint(w, `{"objects":[],"total":50}`)
	}))
	defer srv.Close()
	fc := fetch.New("")
	fc.MinInterval = 0
	res, err := (&Client{G: fc, Base: srv.URL}).SearchAll(context.Background(), "x", 100)
	if err != nil || !res.Truncated || len(res.Objects) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestDownloadFilenameUnsafe(t *testing.T) {
	c := &Client{Base: DefaultBase}
	for _, tb := range []string{
		"https://registry.npmjs.org/..",
		"https://registry.npmjs.org/a/%2e%2e",
		"https://registry.npmjs.org/",
		"https://registry.npmjs.org",
	} {
		v := &Version{Name: "x", Version: "1.0.0", Dist: Dist{Tarball: tb}}
		if d, err := c.Download(v); !errors.Is(err, registry.ErrUnsafeURL) {
			t.Errorf("%q: %+v %v", tb, d, err)
		}
	}
}

func TestSRIUnknownAlgorithm(t *testing.T) {
	for _, s := range []string{"x-", "foo-", "sha3-AAAA"} {
		if d, err := SRIDigest(s); !errors.Is(err, registry.ErrMalformed) {
			t.Errorf("%q: %q %v", s, d, err)
		}
	}
}

func TestRepositoryNestedArraysLinear(t *testing.T) {
	// Deep arrays once took quadratic time. One level is still read.
	n := 9000
	raw := `{"name":"a","repository":` + strings.Repeat("[", n) + `"github:o/r"` + strings.Repeat("]", n) + `}`
	start := time.Now()
	var p Packument
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 200*time.Millisecond || p.Repository.URL != "" {
		t.Fatalf("%v %+v", d, p.Repository)
	}
	var r Repository
	if err := json.Unmarshal([]byte(`[{"type":"git","url":"github:o/r"}]`), &r); err != nil || r.URL != "github:o/r" {
		t.Fatalf("%+v %v", r, err)
	}
}
