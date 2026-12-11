package pypi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
	accept string
	header map[string]string
}

type fake struct {
	t      *testing.T
	routes map[string]route
	hits   atomic.Int64
	posts  []string
	srv    *httptest.Server
}

func newFake(t *testing.T, routes map[string]route) *fake {
	f := &fake{t: t, routes: routes}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	key := r.URL.EscapedPath()
	if r.Method == http.MethodPost {
		b, _ := io.ReadAll(r.Body)
		f.posts = append(f.posts, r.Header.Get("Content-Type")+" "+string(b))
		// Route XML-RPC by the argument in the body.
		for k := range f.routes {
			if strings.HasPrefix(k, "POST ") && strings.Contains(string(b), strings.TrimPrefix(k, "POST ")) {
				key = k
			}
		}
	}
	rt, ok := f.routes[key]
	if !ok || rt.accept != "" && rt.accept != r.Header.Get("Accept") {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"message": "Not Found"}`))
		return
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
	if rt.status == 0 {
		rt.status = 200
	}
	w.WriteHeader(rt.status)
	_, _ = w.Write(body)
}

func client(f *fake) *Client {
	fc := fetch.New("")
	fc.MinInterval = 0
	fc.MaxRetries = 0
	return &Client{G: fc, P: registry.FetchPoster{C: fc}, Base: f.srv.URL}
}

func TestProject(t *testing.T) {
	f := newFake(t, map[string]route{
		"/pypi/requests/json":   {file: "pypi_project_requests_trimmed.json"},
		"/pypi/virtualenv/json": {file: "pypi_project_virtualenv_org_ownership.json"},
		"/pypi/nope/json":       {status: 404, file: "pypi_404.json"},
	})
	c := client(f)
	ctx := context.Background()
	p, err := c.Project(ctx, "requests")
	if err != nil {
		t.Fatal(err)
	}
	if p.Info.Name != "requests" || p.Info.Version != "2.34.2" || p.LastSerial != 37059094 || p.Info.Yanked {
		t.Fatalf("info: %+v", p.Info)
	}
	if p.Ownership == nil || p.Ownership.Organization != "" || len(p.Ownership.Roles) != 3 || p.Ownership.Roles[0] != (Role{Role: "Owner", User: "Lukasa"}) {
		t.Fatalf("ownership: %+v", p.Ownership)
	}
	as := p.Info.Addresses()
	want := []Address{
		{"Kenneth Reitz", "me@kennethreitz.org", "author_email"},
		{"Ian Stapleton Cordasco", "graffatcolmingov@gmail.com", "maintainer_email"},
		{"Nate Prewitt", "nate.prewitt@gmail.com", "maintainer_email"},
	}
	if fmt.Sprint(as) != fmt.Sprint(want) {
		t.Fatalf("addresses: %+v", as)
	}
	if refs := p.Info.RepoRefs(); len(refs) != 1 || refs[0].Platform != "github" || refs[0].Key != "psf/requests" {
		t.Fatalf("repo refs: %+v", refs)
	}
	if fs := p.Releases["0.0.1"]; fs == nil || len(fs) != 0 {
		t.Fatalf("empty release: %#v", fs)
	}
	f21 := p.Releases["0.2.1"][0]
	if f21.PackageType != "sdist" || f21.Size != 12715 || f21.SHA256 != "d54eb33499f018fc6bd297613bf866f8d134629c8e02964aab6ef951f460e41e" ||
		!f21.UploadTime.Equal(time.Date(2011, 2, 14, 16, 38, 12, 392550000, time.UTC)) {
		t.Fatalf("file: %+v", f21)
	}
	for _, f := range p.Releases["2.32.0"] {
		if !f.Yanked || f.YankedReason == "" {
			t.Fatalf("2.32.0 not yanked: %+v", f)
		}
	}
	// 0.0.1 has no files, 2.32.0 is yanked: neither is selected.
	got := registry.Select(p.ReleaseList(), 5)
	if len(got) != 2 || got[0].Version != "2.34.2" || got[1].Version != "0.2.1" {
		t.Fatalf("select: %+v", got)
	}
	if len(p.URLs) != 2 {
		t.Fatalf("urls: %+v", p.URLs)
	}

	v, err := c.Project(ctx, "virtualenv")
	if err != nil {
		t.Fatal(err)
	}
	if v.Ownership.Organization != "pypa" || len(v.Ownership.Roles) != 2 {
		t.Fatalf("org: %+v", v.Ownership)
	}
	refs := v.Info.RepoRefs()
	if len(refs) != 1 || refs[0].Key != "pypa/virtualenv" {
		t.Fatalf("virtualenv refs (sponsors and other hosts must not count): %+v", refs)
	}
	if _, err := c.Project(ctx, "nope"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
}

func TestReleaseYanked(t *testing.T) {
	f := newFake(t, map[string]route{"/pypi/requests/2.32.0/json": {file: "pypi_release_requests_2.32.0_yanked.json"}})
	p, err := client(f).Release(context.Background(), "requests", "2.32.0")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Info.Yanked || !strings.Contains(p.Info.YankedReason, "CVE-2024-35195") || p.Releases != nil {
		t.Fatalf("%+v", p.Info)
	}
	// author "Kenneth Reitz" names the bare author_email.
	if as := p.Info.Addresses(); len(as) != 1 || as[0].Name != "Kenneth Reitz" || as[0].Email != "me@kennethreitz.org" {
		t.Fatalf("%+v", as)
	}
	if len(p.URLs) != 2 || !p.URLs[0].Yanked {
		t.Fatalf("urls: %+v", p.URLs)
	}
}

func TestSimple(t *testing.T) {
	f := newFake(t, map[string]route{
		"/simple/requests/":       {file: "pypi_simple_json_requests_trimmed.json", accept: acceptSimple, header: map[string]string{"Content-Type": acceptSimple}},
		"/simple/zope-interface/": {body: `{"name":"zope.interface","files":[],"versions":[]}`, accept: acceptSimple},
	})
	c := client(f)
	s, err := c.Simple(context.Background(), "Requests")
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "requests" || s.Status != "active" || len(s.Versions) != 3 || len(s.Files) != 2 {
		t.Fatalf("%+v", s)
	}
	w := s.Files[0]
	if w.Filename != "requests-2.34.2-py3-none-any.whl" || w.Size != 73075 || w.Yanked || len(w.SHA256) != 64 || w.UploadTime.IsZero() {
		t.Fatalf("file: %+v", w)
	}
	rs, unmatched := s.ReleaseList()
	got := registry.Select(rs, 10)
	if unmatched != 0 || len(got) != 1 || got[0].Version != "2.34.2" {
		t.Fatalf("releases: %+v unmatched %d", got, unmatched)
	}
	if fs := s.FilesOf("2.34.2"); len(fs) != 2 {
		t.Fatalf("files of: %+v", fs)
	}
	// The path is the normalized name, so no redirect is needed.
	if _, err := c.Simple(context.Background(), "Zope_Interface"); err != nil {
		t.Fatal(err)
	}
}

func TestSimpleYankedShapes(t *testing.T) {
	doc := `{"name":"demo","versions":["1.0","1.1","1.2","1.3","1.4"],"files":[
	 {"filename":"demo-1.0.tar.gz","url":"https://files.pythonhosted.org/a/demo-1.0.tar.gz","yanked":false,"upload-time":"2020-01-01T00:00:00Z"},
	 {"filename":"demo-1.1.tar.gz","url":"https://files.pythonhosted.org/a/demo-1.1.tar.gz","yanked":"broken build","upload-time":"2020-02-01T00:00:00Z"},
	 {"filename":"demo-1.2.tar.gz","url":"https://files.pythonhosted.org/a/demo-1.2.tar.gz","yanked":true,"upload-time":"2020-03-01T00:00:00Z"},
	 {"filename":"demo-1.3.tar.gz","url":"https://files.pythonhosted.org/a/demo-1.3.tar.gz","yanked":"","upload-time":"2020-04-01T00:00:00Z"},
	 {"filename":"demo-1.4.tar.gz","url":"https://files.pythonhosted.org/a/demo-1.4.tar.gz","yanked":1,"upload-time":"2020-05-01T00:00:00Z"},
	 {"filename":"unrelated-9.zip","url":"https://files.pythonhosted.org/a/u.zip"}
	]}`
	s, err := DecodeSimple([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"demo-1.0.tar.gz": false, "demo-1.1.tar.gz": true, "demo-1.2.tar.gz": true, "demo-1.3.tar.gz": true, "demo-1.4.tar.gz": true}
	for _, f := range s.Files {
		if w, ok := want[f.Filename]; ok && f.Yanked != w {
			t.Errorf("%s yanked=%v", f.Filename, f.Yanked)
		}
	}
	if s.Files[1].YankedReason != "broken build" {
		t.Errorf("reason: %q", s.Files[1].YankedReason)
	}
	rs, unmatched := s.ReleaseList()
	got := registry.Select(rs, 10)
	if unmatched != 1 || len(got) != 1 || got[0].Version != "1.0" {
		t.Fatalf("%+v unmatched %d", got, unmatched)
	}
}

func TestBadFileEntryYanksRelease(t *testing.T) {
	doc := `{"info":{"name":"demo"},"releases":{
	  "1.0":[{"filename":"demo-1.0.tar.gz","url":"https://files.pythonhosted.org/a","digests":{"sha256":"00"}},{"filename":7}],
	  "2.0":"not a list",
	  "3.0":[{"filename":"demo-3.0.tar.gz","url":"https://files.pythonhosted.org/b","yanked":{"odd":1}}]}}`
	p, err := DecodeProject([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := registry.Select(p.ReleaseList(), 5); len(got) != 0 {
		t.Fatalf("selected %+v", got)
	}
}

func TestDecodeProjectErrors(t *testing.T) {
	for _, doc := range []string{``, `[]`, `{}`, `{"info":null}`, `{"info":{"name":""}}`, `<html>`} {
		if _, err := DecodeProject([]byte(doc)); !errors.Is(err, registry.ErrMalformed) {
			t.Errorf("%q: %v", doc, err)
		}
	}
	// Odd field types do not lose the document.
	p, err := DecodeProject([]byte(`{"info":{"name":"x","author_email":5,"project_urls":["a"],"yanked":"yes"},"last_serial":"12","ownership":"weird","urls":{}}`))
	if err != nil || p.Info.ProjectURLs != nil || p.LastSerial != 12 || p.Ownership != nil || !p.Info.Yanked {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestChallengeAndHTML(t *testing.T) {
	f := newFake(t, map[string]route{
		"/pypi/requests/json": {file: "pypi_user_page_client_challenge.html", header: map[string]string{"Content-Type": "text/html"}},
		"/pypi/other/json":    {body: "<html><title>Maintenance</title></html>"},
		"/pypi/limited/json":  {status: 429, header: map[string]string{"Retry-After": "3"}},
	})
	c := client(f)
	_, err := c.Project(context.Background(), "requests")
	if !errors.Is(err, ErrChallenge) || !errors.Is(err, registry.ErrMalformed) {
		t.Fatalf("challenge: %v", err)
	}
	_, err = c.Project(context.Background(), "other")
	if errors.Is(err, ErrChallenge) || !errors.Is(err, registry.ErrMalformed) {
		t.Fatalf("html: %v", err)
	}
	if _, err := c.Project(context.Background(), "limited"); !errors.Is(err, registry.ErrRateLimited) {
		t.Fatalf("429: %v", err)
	}
	b, _ := os.ReadFile("testdata/pypi_user_page_client_challenge.html")
	if !IsClientChallenge(b) || IsClientChallenge([]byte("<title>Profile of PyPA · PyPI</title>")) {
		t.Fatal("challenge detection")
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"Foo.Bar_baz--qux":  "foo-bar-baz-qux",
		"zope_interface":    "zope-interface",
		"Zope.Interface":    "zope-interface",
		"Requests":          "requests",
		"a..b":              "a-b",
		"A-_-B":             "a-b",
		"friendly-bard":     "friendly-bard",
		"FrIeNdLy-._.-bArD": "friendly-bard",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestValidNames(t *testing.T) {
	for _, n := range []string{"requests", "Foo.Bar_baz--qux", "a", "zope.interface", "A1"} {
		if ValidName(n) != nil {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", "-a", "a-", ".a", "../x", "a/b", "a%2fb", "a b", "ünï", "a\x00", strings.Repeat("a", 215), strings.Repeat("a", 300)} {
		if !errors.Is(ValidName(n), registry.ErrInvalidName) {
			t.Errorf("%q accepted", n)
		}
	}
	for _, u := range []string{"<x>", "a b", "", "a&b", strings.Repeat("u", 101)} {
		if ValidUser(u) == nil {
			t.Errorf("user %q accepted", u)
		}
	}
	for _, v := range []string{"..", "1/2", "", "1.0%2f"} {
		if ValidVersion(v) == nil {
			t.Errorf("version %q accepted", v)
		}
	}
	f := newFake(t, nil)
	c := client(f)
	ctx := context.Background()
	_, e1 := c.Project(ctx, "../admin")
	_, e2 := c.Release(ctx, "requests", "../../x")
	_, e3 := c.Simple(ctx, "a/b")
	_, e4 := c.UserPackages(ctx, "</string><x>")
	_, e5 := c.PackageRoles(ctx, "%2f")
	for i, err := range []error{e1, e2, e3, e4, e5} {
		if !errors.Is(err, registry.ErrInvalidName) {
			t.Errorf("%d: %v", i, err)
		}
	}
	if f.hits.Load() != 0 {
		t.Fatalf("%d requests sent for invalid names", f.hits.Load())
	}
}

func TestFileVersion(t *testing.T) {
	cases := []struct{ project, file, want string }{
		{"requests", "requests-2.34.2-py3-none-any.whl", "2.34.2"},
		{"requests", "requests-2.34.2.tar.gz", "2.34.2"},
		{"zope.interface", "zope_interface-6.0-cp311-cp311-manylinux.whl", "6.0"},
		{"zope.interface", "zope.interface-6.0.tar.gz", "6.0"},
		{"my-pkg", "my-pkg-1.0.post1.zip", "1.0.post1"},
		{"my-pkg", "My_Pkg-1.0.tar.bz2", "1.0"},
		{"requests", "requests-0.2.1-py2.5.egg", "0.2.1"},
		{"requests", "other-1.0.tar.gz", ""},
		{"requests", "requests.exe", ""},
		{"requests", "other-1.0-py3-none-any.whl", ""},
	}
	for _, c := range cases {
		if got := FileVersion(c.project, c.file); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.project, c.file, got, c.want)
		}
	}
}

func TestDownload(t *testing.T) {
	c := &Client{Base: DefaultBase}
	f := File{
		Filename: "requests-2.34.2.tar.gz",
		URL:      "https://files.pythonhosted.org/packages/ac/c3/x/requests-2.34.2.tar.gz",
		SHA256:   "F288924CAE4E29463698D6D60BC6A4DA69C89185AD1E0BCC4104F584E960B9ED",
		Size:     142856,
	}
	d, err := c.Download(f)
	if err != nil || d.Digest != "sha256:f288924cae4e29463698d6d60bc6a4da69c89185ad1e0bcc4104f584e960b9ed" || d.Size != 142856 {
		t.Fatalf("%+v %v", d, err)
	}
	for _, u := range []string{"https://evil.example/x.tar.gz", "http://files.pythonhosted.org/x.tar.gz", "https://u:secretvalue@files.pythonhosted.org/x"} {
		g := f
		g.URL = u
		if _, err := c.Download(g); !errors.Is(err, registry.ErrUnsafeURL) || strings.Contains(err.Error(), "secretvalue") {
			t.Errorf("%q: %v", u, err)
		}
	}
	g := f
	g.SHA256 = "zz"
	if _, err := c.Download(g); !errors.Is(err, registry.ErrMalformed) {
		t.Fatalf("bad sha: %v", err)
	}
	g.SHA256 = ""
	if d, err := c.Download(g); err != nil || d.Digest != "" {
		t.Fatalf("no sha: %+v %v", d, err)
	}
}

func TestDownloadFilenameUnsafe(t *testing.T) {
	c := &Client{Base: DefaultBase}
	for _, name := range []string{"", ".", "..", "../../etc/cron.d/x", "a/b.tar.gz", `a\b.whl`, "a\nb.tar.gz"} {
		f := File{Filename: name, URL: "https://files.pythonhosted.org/packages/ac/c3/x/requests-2.34.2.tar.gz"}
		if d, err := c.Download(f); !errors.Is(err, registry.ErrUnsafeURL) {
			t.Errorf("%q: %+v %v", name, d, err)
		}
	}
}
