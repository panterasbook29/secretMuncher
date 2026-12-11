package report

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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/run"
	"github.com/panterasbook29/secretMuncher/internal/scan"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// artE2ETgz builds a gzipped tar from path -> content, in path order.
func artE2ETgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range artE2ESorted(files) {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, files[n]); err != nil {
			t.Fatal(err)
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

func artE2EZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range artE2ESorted(files) {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func artE2ESorted(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// TestArtifactEndToEnd follows npm and PyPI packages from a registry
// (httptest) through artifact_mirror and the scanners into report.Build:
// the secret's location names the version and links to it, the triage
// reads the package as a package, and a second pass adds no findings.
func TestArtifactEndToEnd(t *testing.T) {
	if _, err := scan.Find("gitleaks", "MUNCHER_GITLEAKS"); err != nil {
		t.Skip("gitleaks not installed")
	}
	d, err := run.Create(filepath.Join(t.TempDir(), "r"), run.Config{Company: "Acme Corp", Domains: []string{"acme.com"}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(d.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := fetch.New("")
	h.MinInterval, h.MaxRetries = 0, 0
	env := &engine.Env{Run: d, Store: st, HTTP: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	files := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	old := collectors.RegistryBases
	collectors.RegistryBases.NPM, collectors.RegistryBases.PyPI = srv.URL, srv.URL
	defer func() { collectors.RegistryBases = old }()

	t0 := time.Date(2023, 5, 1, 9, 0, 0, 0, time.UTC)
	config := "module.exports = {\n  region: \"eu\",\n  token: \"" + pathTestToken + "\",\n}\n"
	npmFile := func(v string, b []byte) map[string]any {
		p := "/acme-e2e/-/acme-e2e-" + v + ".tgz"
		files[p] = b
		sum := sha512.Sum512(b)
		return map[string]any{"url": srv.URL + p, "filename": "acme-e2e-" + v + ".tgz", "digest": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]), "kind": "tgz"}
	}
	npmVs := []any{
		map[string]any{"version": "1.0.0", "time": t0.Format(time.RFC3339), "publisher": "jdoe <jdoe@acme.com>",
			"files": []any{npmFile("1.0.0", artE2ETgz(t, map[string]string{"package/lib/config.js": config, "package/index.js": "1\n"}))}},
		map[string]any{"version": "1.1.0", "time": t0.Add(time.Hour).Format(time.RFC3339), "publisher": "jdoe <jdoe@acme.com>",
			"files": []any{npmFile("1.1.0", artE2ETgz(t, map[string]string{"package/lib/config.js": config, "package/index.js": "2\n"}))}},
	}
	pyFile := func(name, kind string, b []byte) map[string]any {
		p := "/packages/aa/bb/" + name
		files[p] = b
		sum := sha256.Sum256(b)
		return map[string]any{"url": srv.URL + p, "filename": name, "digest": "sha256:" + hex.EncodeToString(sum[:]), "kind": kind}
	}
	slack := "xoxb-" + "123456789012-1234567890123-Q7mZpL2xVb9KtR4nWc8YhJ3s"
	pyVs := []any{
		map[string]any{"version": "1.0", "time": t0.Format(time.RFC3339), "files": []any{pyFile("acme_e2e-1.0.tar.gz", "sdist", artE2ETgz(t, map[string]string{
			"acme_e2e-1.0/PKG-INFO":             "Metadata-Version: 2.1\nName: acme-e2e\nVersion: 1.0\nAuthor-email: Jane Doe <jane.doe@acme.com>\n",
			"acme_e2e-1.0/acme_e2e/__init__.py": "VERSION = '1.0'\n",
		}))}},
		map[string]any{"version": "1.1", "time": t0.Add(time.Hour).Format(time.RFC3339), "files": []any{pyFile("acme_e2e-1.1-py3-none-any.whl", "wheel", artE2EZip(t, map[string]string{
			"acme_e2e/__init__.py":            "VERSION = '1.1'\n",
			"acme_e2e/notify.py":              "import os\n\nSLACK_BOT_TOKEN = \"" + slack + "\"\n",
			"acme_e2e-1.1.dist-info/METADATA": "Metadata-Version: 2.1\nName: acme-e2e\nVersion: 1.1\nAuthor-email: Jane Doe <jane.doe@acme.com>\n",
		}))}},
	}
	up := func(platform, key string, vs []any, latest string) int64 {
		id, _, err := st.UpsertEntity("repo", platform, key, key, map[string]any{"artifact": platform, "scope": collectors.ScopeCompany,
			"name": key, "latest": latest, "versions": vs}, 2)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ids := []int64{up("npm", "acme-e2e", npmVs, "1.1.0"), up("pypi", "acme-e2e", pyVs, "1.1")}

	pass := func() int {
		n := 0
		for _, id := range ids {
			e, err := st.Entity(id)
			if err != nil {
				t.Fatal(err)
			}
			am := collectors.ArtifactMirror{}
			if err := am.Run(context.Background(), env, e, engine.NewOut(env, am.Name(), e)); err != nil {
				t.Fatal(err)
			}
			for _, tool := range []string{"gitleaks", "trufflehog"} {
				if _, err := scan.Find(tool, "MUNCHER_"+strings.ToUpper(tool)); err != nil {
					continue
				}
				e, _ = st.Entity(id)
				sc := collectors.Scanner{Tool: tool}
				if !sc.Accepts(env, e) {
					t.Fatalf("%s refuses %s:%s", tool, e.Platform, e.Key)
				}
				if err := sc.Run(context.Background(), env, e, engine.NewOut(env, sc.Name(), e)); err != nil {
					t.Fatal(err)
				}
			}
			fs, err := st.Findings(id)
			if err != nil {
				t.Fatal(err)
			}
			n += len(fs)
		}
		return n
	}
	first := pass()
	rep, err := Build(d, st)
	if err != nil {
		t.Fatal(err)
	}
	var npmLoc, pyLoc *Location
	var npmSecret *Secret
	for i := range rep.Secrets {
		for j := range rep.Secrets[i].Locations {
			l := &rep.Secrets[i].Locations[j]
			switch {
			case l.Repo == "npm:acme-e2e" && l.File == "lib/config.js" && npmLoc == nil:
				npmLoc, npmSecret = l, &rep.Secrets[i]
			case l.Repo == "pypi:acme-e2e" && l.File == "acme_e2e/notify.py" && pyLoc == nil:
				pyLoc = l
			}
		}
	}
	if npmLoc == nil || pyLoc == nil {
		t.Fatalf("secrets not reported (npm %v, pypi %v)", npmLoc != nil, pyLoc != nil)
	}
	if npmLoc.Version != "1.0.0" || npmLoc.URL != "https://www.npmjs.com/package/acme-e2e/v/1.0.0?activeTab=code" || npmLoc.Line != 3 || npmLoc.InHead != 1 || !npmLoc.Affiliated {
		t.Errorf("npm location: %+v", *npmLoc)
	}
	if npmSecret.Tier != TierHigh {
		t.Errorf("npm secret tier %s (%v)", npmSecret.Tier, npmSecret.Reasons)
	}
	if pyLoc.Version != "1.1" || pyLoc.URL != "https://pypi.org/project/acme-e2e/1.1/" || pyLoc.Email != "jane.doe@acme.com" || !pyLoc.Affiliated {
		t.Errorf("pypi location: %+v", *pyLoc)
	}
	if !artE2EContains(pyLoc.Reasons, "company author is self-declared package metadata") {
		t.Errorf("pypi reasons %v", pyLoc.Reasons)
	}
	if again := pass(); again != first {
		t.Errorf("second pass: %d findings, first %d", again, first)
	}
}

func artE2EContains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
