package report

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Synthetic values only.
const (
	pathTestGeneric = "Q7mZpL2xVb9KtR4n"
	pathTestJWT     = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.Zk3qP9vR2mXc7LtB4nWy8HsJ1dGfA6eK0uQoTiVbNpM"
	pathTestRepo    = "github:jdoe/notes"
	// pathTestReal: a 40-char mixed-case credential-looking value.
	pathTestReal = "Hq7Lz2Xv9KpR4mWc8YtJ3sDf6GaE1uNb0QoTiVbZ"
)

// pathTestGH builds a ghp_ token with a correct base62(CRC32) suffix.
func pathTestGH(body string) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	n := crc32.ChecksumIEEE([]byte(body))
	sum := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		sum[i] = alphabet[n%62]
		n /= 62
	}
	return "ghp_" + body + string(sum)
}

var pathTestToken = pathTestGH("Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE")

// pathTestMakeJWT builds an HS256 JWT with a synthetic 43-char signature.
func pathTestMakeJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(payload)) + ".Zk3qP9vR2mXc7LtB4nWy8HsJ1dGfA6eK0uQoTiVbNpM"
}

// pathTestPEM is a synthetic RSA private key block with a body.
var pathTestPEM = "-----BEGIN RSA PRIVATE KEY-----\n" +
	strings.Repeat(strings.Repeat("Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u", 2)+"\n", 3) +
	"-----END RSA PRIVATE KEY-----"

// pathTestReasons are every reason this family emits.
var pathTestReasons = map[string]bool{
	"test/example path": true, "template/example file": true, "data dump or encoded file": true,
	"upstream commit in fork": true, "upstream commit in fork (guessed)": true, "third-party upstream commit": true,
	"vendored third-party path": true, "generic hit in vendored third-party code": true,
	"CTF/writeup path": true, "training material": true,
}

// pathAdjsText renders adjs as "points reason" or "outcome: reason".
func pathAdjsText(adjs []Adj) []string {
	out := []string{}
	for _, a := range adjs {
		if a.Outcome != "" {
			out = append(out, fmt.Sprintf("%s: %s", a.Outcome, a.Reason))
			continue
		}
		out = append(out, fmt.Sprintf("%g %s", a.Points, a.Reason))
	}
	return out
}

type pathCase struct {
	name  string
	s     Signals
	class string
	want  []string
}

func pathRun(t *testing.T, cases []pathCase) {
	t.Helper()
	for _, c := range cases {
		if c.s.Repo == "" {
			c.s.Repo = pathTestRepo
		}
		got := pathAdjsText(pathAdjs(c.s, c.class))
		want := c.want
		if want == nil {
			want = []string{}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", c.name, got, want)
		}
	}
}

// pathTestAnyPlaceholder is the oracle for the placeholder arm of R24/R26:
// any non-path family emits a placeholder-family adjustment.
func pathTestAnyPlaceholder(s Signals, class string) bool {
	for _, fam := range []func(Signals, string) []Adj{constantAdjs, keywordAdjs, pemAdjs, jwtAdjs, genericAdjs, connAdjs} {
		for _, a := range fam(s, class) {
			if a.Placeholder {
				return true
			}
		}
	}
	return false
}

func TestPathTokenFixture(t *testing.T) {
	if len(pathTestToken) != 40 || !reStrongValue.MatchString(pathTestToken) {
		t.Fatalf("synthetic GitHub token %d chars, strong=%v", len(pathTestToken), reStrongValue.MatchString(pathTestToken))
	}
}

func TestPathR6DataFiles(t *testing.T) {
	bin := &locctx.Ctx{Kind: "binary"}
	const data = "-3 data dump or encoded file"
	pathRun(t, []pathCase{
		{"wasm", Signals{Secret: pathTestGeneric, File: "build/app.wasm"}, ClassGeneric, []string{data}},
		{"dex", Signals{Secret: pathTestGeneric, File: "build/classes.dex"}, ClassKeyword, []string{data}},
		{"upper-case media ext", Signals{Secret: pathTestGeneric, File: "media/clip.MP4"}, ClassGeneric, []string{data}},
		{"existing csv", Signals{Secret: pathTestGeneric, File: "exports/signins.csv"}, ClassGeneric, []string{data}},
		{"existing min.js", Signals{Secret: pathTestGeneric, File: "static/app.min.js"}, ClassGeneric, []string{data}},
		{"specific rule in a dump", Signals{Rule: "Slack", Secret: pathTestReal, File: "logs/app.log"}, ClassSpecific, []string{data}},
		{"apk with weak value", Signals{Secret: "Q7mZpL2xVb9KtR4nWc8YhJ", File: "release/app.apk"}, ClassKeyword, []string{data}},
		{"apk with live token", Signals{Secret: pathTestToken, File: "release/app.apk"}, ClassSpecific, nil},
		{"apk with live token, binary blob", Signals{Secret: pathTestToken, File: "release/app.apk", Ctx: bin}, ClassSpecific, nil},
		{"apk with padded live token", Signals{Secret: " " + pathTestToken + "\n", File: "release/app.apk", Ctx: bin}, ClassSpecific, nil},
		{"ipa with private key", Signals{Rule: "private-key", Secret: pathTestPEM, File: "build/App.ipa", Ctx: bin}, ClassSpecific, nil},
		{"whl with weak value", Signals{Secret: pathTestGeneric, File: "dist/pkg-1.0-py3-none-any.whl", Ctx: bin}, ClassGeneric, []string{data}},
		{"office doc, no ctx", Signals{Secret: pathTestGeneric, File: "notes.docx"}, ClassGeneric, nil},
		{"office doc, binary", Signals{Secret: pathTestGeneric, File: "notes.docx", Ctx: bin}, ClassGeneric, nil},
		{"spreadsheet, binary", Signals{Secret: pathTestReal, File: "it/creds.xlsx", Ctx: bin}, ClassSpecific, nil},
		{"keepass, binary", Signals{Secret: pathTestReal, File: "vault.kdbx", Ctx: bin}, ClassGeneric, nil},
		{"sqlite, binary", Signals{Secret: pathTestGeneric, File: "app/data.sqlite3", Ctx: bin}, ClassGeneric, nil},
		{"pcapng, binary", Signals{Secret: pathTestGeneric, File: "caps/run.pcapng", Ctx: bin}, ClassGeneric, nil},
		{"binary blob without ext", Signals{Secret: pathTestGeneric, File: "bin/tool", Ctx: bin}, ClassGeneric, []string{data}},
		{"utf16 text", Signals{Secret: pathTestGeneric, File: "notes/list.txt", Ctx: &locctx.Ctx{Kind: "utf16"}}, ClassGeneric, nil},
		{"too big text", Signals{Secret: pathTestGeneric, File: "dump/big.sql", Ctx: &locctx.Ctx{Kind: "too_big"}}, ClassGeneric, nil},
		{"plain source", Signals{Secret: pathTestGeneric, File: "src/app.py", Ctx: &locctx.Ctx{Kind: "text"}}, ClassGeneric, nil},
	})
	for f, want := range map[string]bool{
		"a.tar": true, "img/logo.jpeg": true, "fonts/x.woff2": true, "lib/x.dylib": true, "x.o": true,
		"a/b.bz2": true, "disk.iso": true, "clip.mov": true, "old.swf": true, "x.pyo": true, "drv.sys": true,
		"release/app.apk": false, "notes.docx": false, "src/main.go": false, "db.sqlite": false,
		"src/a.tar/main.go": false, "Makefile": false,
	} {
		if IsDataFile(f) != want {
			t.Errorf("IsDataFile(%q) = %v", f, !want)
		}
	}
}

func TestPathR24Upstream(t *testing.T) {
	const up, guessed, third = "-4 upstream commit in fork", "-4 upstream commit in fork (guessed)", "noise: third-party upstream commit"
	pathRun(t, []pathCase{
		{"proven generic, parent out of scope", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamProven}, ClassGeneric, []string{up, third}},
		{"proven specific", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamProven}, ClassSpecific, []string{up}},
		{"proven keyword", Signals{Rule: "Box", Secret: pathTestReal, File: "src/app.py", Upstream: UpstreamProven}, ClassKeyword, []string{up}},
		{"proven specific in test path", Signals{Secret: pathTestGeneric, File: "tests/app_test.py", Upstream: UpstreamProven}, ClassSpecific, []string{"-3 test/example path", up, third}},
		{"proven specific in CamelCase test", Signals{Secret: pathTestGeneric, File: "src/LoginTest.java", Upstream: UpstreamProven}, ClassSpecific, []string{"-3 test/example path", up, third}},
		{"proven specific placeholder", Signals{Secret: "YOUR_API_KEY", File: "src/app.py", Upstream: UpstreamProven}, ClassSpecific, []string{up, third}},
		{"proven placeholder host", Signals{Rule: "Postgres", Secret: "postgres://svc:Q7mZpL2xVb@db.example.com/app", File: "src/db.py", Upstream: UpstreamProven}, ClassSpecific, []string{up, third}},
		{"proven generic, parent in scope without the secret", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamProven, ParentInScope: true}, ClassGeneric, []string{up}},
		{"proven generic, parent in scope with the secret", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamProven, ParentInScope: true, ParentHasHash: true}, ClassGeneric, []string{up, third}},
		{"guessed generic", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamGuessed}, ClassGeneric, []string{guessed}},
		{"guessed placeholder is never noise", Signals{Secret: "YOUR_API_KEY", File: "src/app.py", Upstream: UpstreamGuessed}, ClassGeneric, []string{guessed}},
		{"guessed in test path", Signals{Secret: pathTestGeneric, File: "tests/a.py", Upstream: UpstreamGuessed}, ClassSpecific, []string{"-3 test/example path", guessed}},
		{"affiliated author", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamProven, Affiliated: true}, ClassGeneric, nil},
		{"affiliated author, guessed", Signals{Secret: pathTestGeneric, File: "src/app.py", Upstream: UpstreamGuessed, Affiliated: true}, ClassGeneric, nil},
		{"not upstream", Signals{Secret: pathTestGeneric, File: "src/app.py"}, ClassGeneric, nil},
	})

	fork := func(scope string) store.Entity {
		return store.Entity{Kind: collectors.KRepo, Platform: "github", Data: map[string]any{"fork": true, "scope": scope}}
	}
	yes, no := true, false
	for _, c := range []struct {
		name       string
		repo       store.Entity
		affiliated bool
		ctx        *locctx.Ctx
		want       string
	}{
		{"commit in parent", fork(collectors.ScopeCompany), false, &locctx.Ctx{InParent: &yes}, UpstreamProven},
		{"commit not in parent", fork(collectors.ScopeCompany), false, &locctx.Ctx{InParent: &no}, ""},
		{"parent not mirrored", fork(collectors.ScopeEmployee), false, nil, UpstreamGuessed},
		{"parent not mirrored, ctx without InParent", fork(collectors.ScopeCompany), false, &locctx.Ctx{Kind: "text"}, UpstreamGuessed},
		{"affiliated author", fork(collectors.ScopeCompany), true, &locctx.Ctx{InParent: &yes}, ""},
		{"gist scope", fork(collectors.ScopeGist), false, nil, ""},
		{"not a fork", store.Entity{Kind: collectors.KRepo, Platform: "github", Data: map[string]any{"scope": collectors.ScopeCompany}}, false, nil, ""},
	} {
		if got := upstreamCommit(c.repo, c.affiliated, c.ctx); got != c.want {
			t.Errorf("upstreamCommit %s = %q, want %q", c.name, got, c.want)
		}
	}

	// Through Rank: the location is hidden as noise.
	r := Rank(Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestGeneric, File: "src/app.py",
		Scope: collectors.ScopeCompany, Repo: pathTestRepo, Upstream: UpstreamProven})
	if r.Outcome != OutcomeNoise {
		t.Errorf("Rank proven third-party generic: outcome %q (%v), want noise", r.Outcome, r.Reasons)
	}
}

func TestPathR25Vendored(t *testing.T) {
	const vend, noise = "-3 vendored third-party path", "noise: generic hit in vendored third-party code"
	lic := &locctx.Ctx{Kind: "text", VendorDir: true}
	pathRun(t, []pathCase{
		{"versioned dir with license, generic", Signals{Secret: pathTestGeneric, File: "lib/openssl-1.1.1w/crypto/x.c", Ctx: lic}, ClassGeneric, []string{vend, noise}},
		{"versioned dir with license, affiliated", Signals{Secret: pathTestGeneric, File: "lib/openssl-1.1.1w/crypto/x.c", Ctx: lic, Affiliated: true}, ClassGeneric, []string{vend}},
		{"versioned dir with license, specific", Signals{Secret: pathTestGeneric, File: "lib/openssl-1.1.1w/crypto/x.c", Ctx: lic}, ClassSpecific, []string{vend}},
		{"versioned dir, no license", Signals{Secret: pathTestGeneric, File: "release-v2/x.c", Ctx: &locctx.Ctx{Kind: "text"}}, ClassGeneric, nil},
		{"versioned dir, no ctx", Signals{Secret: pathTestGeneric, File: "lib/openssl-1.1.1w/crypto/x.c"}, ClassGeneric, nil},
		{"node_modules", Signals{Secret: pathTestGeneric, File: "node_modules/pkg/index.js"}, ClassSpecific, []string{vend}},
		{"nested vendor dir, generic", Signals{Secret: pathTestGeneric, File: "web/vendor/jquery/jquery.js"}, ClassGeneric, []string{vend, noise}},
		{"Pods", Signals{Secret: pathTestGeneric, File: "ios/Pods/Lib/x.m"}, ClassKeyword, []string{vend}},
		{"lowercase pods is not CocoaPods", Signals{Secret: pathTestGeneric, File: "k8s/pods/api.yaml"}, ClassGeneric, nil},
		{"ThirdParty any case", Signals{Secret: pathTestGeneric, File: "Source/ThirdParty/zlib/x.c"}, ClassSpecific, []string{vend}},
		{"third_party", Signals{Secret: pathTestGeneric, File: "third_party/zlib/x.c"}, ClassSpecific, []string{vend}},
		{"Vendor capitalised", Signals{Secret: pathTestGeneric, File: "Vendor/lib/x.m"}, ClassSpecific, []string{vend}},
		{"venv site-packages", Signals{Secret: pathTestGeneric, File: ".venv/lib/python3.12/site-packages/x/y.py"}, ClassSpecific, []string{vend}},
		{"vendor as a file name", Signals{Secret: pathTestGeneric, File: "src/vendors.go"}, ClassGeneric, nil},
		{"vendor as a word suffix", Signals{Secret: pathTestGeneric, File: "src/myvendor/x.go"}, ClassGeneric, nil},
		{"master/main dirs are not vendored", Signals{Secret: pathTestGeneric, File: "main/master/app.py"}, ClassGeneric, nil},
		{"zip extract -main is not vendored", Signals{Secret: pathTestGeneric, File: "tools/project-main/app.py"}, ClassGeneric, nil},
		{".bundle is not vendored", Signals{Secret: pathTestGeneric, File: ".bundle/config"}, ClassGeneric, nil},
	})
}

func TestPathR26TestAndTemplate(t *testing.T) {
	const test, tmpl = "-3 test/example path", "-3 template/example file"
	pathRun(t, []pathCase{
		{"CamelCase Java test", Signals{Secret: pathTestGeneric, File: "src/main/FooTest.java"}, ClassSpecific, []string{test}},
		{"CamelCase Kotlin spec", Signals{Secret: pathTestGeneric, File: "app/src/LoginSpec.kt"}, ClassSpecific, []string{test}},
		{"lowercase test word is not a test class", Signals{Secret: pathTestGeneric, File: "src/main/footest.java"}, ClassSpecific, nil},
		{"C tests file", Signals{Secret: pathTestGeneric, File: "src/crypto/crypto_module_tests.c"}, ClassKeyword, []string{test}},
		{"dot tests file", Signals{Secret: pathTestGeneric, File: "src/app.tests.ts"}, ClassSpecific, []string{test}},
		{"documentation dir", Signals{Secret: pathTestGeneric, File: "documentation/how-to-start.md"}, ClassSpecific, []string{test}},
		{"existing tests dir", Signals{Secret: pathTestGeneric, File: "tests/a.js"}, ClassSpecific, []string{test}},
		{"plain source", Signals{Secret: pathTestGeneric, File: "src/config.go"}, ClassSpecific, nil},
		{"contest is not a test dir", Signals{Secret: pathTestGeneric, File: "contest/main.go"}, ClassSpecific, nil},
		{"template, generic", Signals{Secret: pathTestGeneric, File: "config.yml.example"}, ClassGeneric, []string{tmpl}},
		{"template, specific real-looking", Signals{Secret: pathTestGeneric, File: "config.yml.example"}, ClassSpecific, nil},
		{"template, live token", Signals{Rule: "github-pat", Secret: pathTestToken, File: ".env.example"}, ClassSpecific, nil},
		{"template, specific placeholder", Signals{Secret: "YOUR_TOKEN_HERE", File: "config.yml.example"}, ClassSpecific, []string{tmpl}},
		{"template, angle-bracket placeholder", Signals{Secret: "<api-token>", File: ".env.template"}, ClassKeyword, []string{tmpl}},
		{"template, env interpolation", Signals{Secret: "${API_TOKEN}", File: "values.yaml.tmpl"}, ClassSpecific, []string{tmpl}},
		{"template, placeholder host", Signals{Rule: "Postgres", Secret: "postgres://svc:Q7mZpL2xVb@db.example.com/app", File: "config/database.yml.dist"}, ClassSpecific, []string{tmpl}},
		{"template, fake inside a word", Signals{Secret: "makefakeQ7mZpL2x", File: ".env.template"}, ClassSpecific, nil},
		{"template, not sequential", Signals{Secret: "Xk29pQ7mZ1vR", File: "settings.py.dist"}, ClassSpecific, nil},
		{"examples dir suffix, generic", Signals{Secret: pathTestGeneric, File: "integration-examples/prod.env"}, ClassGeneric, []string{tmpl}},
		{"examples dir suffix, specific", Signals{Secret: pathTestGeneric, File: "integration-examples/prod.env"}, ClassSpecific, nil},
		{"test and template count once", Signals{Secret: pathTestGeneric, File: "tests/.env.example"}, ClassGeneric, []string{test}},
	})
	for p, want := range map[string]bool{
		"src/main/FooTest.java": true, "src/FooTests.cs": true, "src/Test.java": false, "src/LATEST.java": false,
		"pkg/x_tests.py": true, "documentation/a.md": true, "mydocumentation/a.md": false, "config.yml.example": false,
		"src/testing/x.go": false, "src/latest/config.py": false, "app/attestation/keys.py": false,
		// CI workflows: deployment secrets, even when the workflow runs tests.
		".github/workflows/run_tests.yml": false, ".github/workflows/unit_test.yml": false, ".github/workflows/ci.yml": false,
		"tests/fixtures/repo/.github/workflows/ci.yml": true, "svc/.github/workflows/e2e.tests.yaml": false,
		".github/workflow_tests.yml": true, ".github/workflows/sub/x_test.yml": true,
	} {
		if IsTestPath(p) != want {
			t.Errorf("IsTestPath(%q) = %v", p, !want)
		}
	}
	for p, want := range map[string]bool{
		".env.example": true, "config.php.dist": true, "app.properties.template": true, "x/prod.env.sample": true,
		"code-samples/a.py": true, ".env": false, ".env.production": false, "src/exampleservice.go": false,
	} {
		if pathReTemplate.MatchString(p) != want {
			t.Errorf("template %q = %v", p, !want)
		}
	}
}

// TestPathPlaceholderWiring: the "placeholder" arm of R24 and R26 follows
// whatever the placeholder families (R11f, R12, R13) decide, so these cases
// hold before and after the families are merged.
func TestPathPlaceholderWiring(t *testing.T) {
	values := []struct{ rule, value string }{
		{"", "fake_token_Q7mZpL2x"},
		{"", "abcd1234efgh5678"},
		{"", "Q7mZpL2xVb..."},
		{"", "secret_key_here_99"},
		{"", pathTestReal},
		{"jwt", pathTestMakeJWT(`{"sub":"1234567890","name":"Jane Doe"}`)},
		{"jwt", pathTestMakeJWT(`{"sub":"svc-billing","exp":4102444800}`)},
		{"Postgres", "postgres://svc:Q7mZpL2xVb@db.example.com/app"},
		{"Postgres", "postgres://svc:Q7mZpL2xVb@10.20.30.40/app"},
	}
	for _, v := range values {
		for _, class := range []string{ClassSpecific, ClassKeyword} {
			s := Signals{Rule: v.rule, Secret: v.value, Repo: pathTestRepo, RunCreated: time.Date(2026, 12, 8, 13, 9, 48, 0, time.UTC)}
			ph := pathTestAnyPlaceholder(s, class)
			if got := pathPlaceholder(s, class); got != ph {
				t.Errorf("pathPlaceholder(%q, %s) = %v, families say %v", v.value, class, got, ph)
			}

			tpl := s
			tpl.File = "config/app.env.example"
			hasTmpl := false
			for _, a := range pathAdjs(tpl, class) {
				hasTmpl = hasTmpl || a.Reason == "template/example file"
			}
			if hasTmpl != ph {
				t.Errorf("template %q (%s): -3 %v, placeholder %v", v.value, class, hasTmpl, ph)
			}

			upst := s
			upst.File, upst.Upstream = "src/app.py", UpstreamProven
			noise := false
			for _, a := range pathAdjs(upst, class) {
				noise = noise || a.Outcome == OutcomeNoise
			}
			if noise != ph {
				t.Errorf("upstream %q (%s): noise %v, placeholder %v", v.value, class, noise, ph)
			}
		}
	}
}

func TestPathR28CTF(t *testing.T) {
	const ctf = "-3 CTF/writeup path"
	pathRun(t, []pathCase{
		{"jwt in write-up", Signals{Rule: "jwt", Secret: pathTestJWT, File: "ctf-writeups/web/solve.md"}, ClassSpecific, []string{ctf}},
		{"live GitHub token in write-up", Signals{Rule: "github-pat", Secret: pathTestToken, File: "ctf-writeups/web/solve.md"}, ClassSpecific, nil},
		{"live token under another rule", Signals{Rule: "Github", Secret: pathTestToken, File: "ctf-writeups/web/solve.md"}, ClassSpecific, nil},
		{"live token, generic rule, padded", Signals{Rule: "generic-api-key", Secret: " " + pathTestToken + " ", File: "ctf-writeups/web/solve.md"}, ClassGeneric, nil},
		{"live rule", Signals{Rule: "private-key", Secret: "-----BEGIN PRIVATE KEY-----", File: "ctf-writeups/web/key.md"}, ClassSpecific, nil},
		{"AWS key rule", Signals{Rule: "aws-access-token", Secret: "AKIA" + "Q7MZPL2XVB9KTR4N", File: "ctfs/cloud/notes.md"}, ClassSpecific, nil},
		{"repo name carries ctfs", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/team_ctfs", File: "web/a.md"}, ClassSpecific, []string{ctf}},
		{"repo name carries writeups", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/htb-writeups", File: "a.md"}, ClassSpecific, []string{ctf}},
		{"ctfchallenge dir", Signals{Rule: "generic-api-key", Secret: pathTestGeneric, File: "ctfchallenge/a.txt"}, ClassGeneric, []string{ctf}},
		{"ctf_challenges dir", Signals{Rule: "jwt", Secret: pathTestJWT, File: "ctf_challenges/web1/app.py"}, ClassSpecific, []string{ctf}},
		{"writeup file", Signals{Rule: "jwt", Secret: pathTestJWT, File: "notes/writeup.md"}, ClassSpecific, []string{ctf}},
		{"ctf inside a word", Signals{Rule: "jwt", Secret: pathTestJWT, File: "abstractfactory/notes.md"}, ClassSpecific, nil},
		{"ctfd platform repo", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:acme/ctfd-deploy", File: "app/config.py"}, ClassSpecific, nil},
		{"plain repo", Signals{Rule: "jwt", Secret: pathTestJWT, File: "web/notes.md"}, ClassSpecific, nil},
		{"owner is not the repo name", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:ctf-team/site", File: "web/notes.md"}, ClassSpecific, nil},
	})
}

func TestPathR29Training(t *testing.T) {
	const train = "-4 training material"
	lab := Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/acme-introlabs", File: "lab3/readme.md", Scope: collectors.ScopeEmployee}
	withProfile := func(s Signals, p string) Signals { s.Profile = p; return s }
	withFile := func(s Signals, f string) Signals { s.File = f; return s }
	live := lab
	live.Rule, live.Secret = "github-pat", pathTestToken
	pathRun(t, []pathCase{
		{"profile off", lab, ClassSpecific, nil},
		{"training profile", withProfile(lab, ProfileTraining), ClassSpecific, []string{train}},
		{"other profile", withProfile(lab, "default"), ClassSpecific, nil},
		{"source file", withProfile(withFile(lab, "lab3/solve.py"), ProfileTraining), ClassSpecific, nil},
		{"upper-case doc ext", withProfile(withFile(lab, "lab3/README.MD"), ProfileTraining), ClassSpecific, []string{train}},
		{"live format", withProfile(live, ProfileTraining), ClassSpecific, nil},
		{"CTF path and training", withProfile(Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/decks", File: "PE/ctfs/ATM_easy-1.md"}, ProfileTraining), ClassSpecific, []string{"-3 CTF/writeup path", train}},
	})

	for _, c := range []struct {
		name string
		s    Signals
		want bool
	}{
		{"lab repo, profile off", lab, true},
		{"lab repo, source file", withFile(lab, "lab3/solve.py"), false},
		{"live format", live, false},
		{"camelCase repo name", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/Revamped_IntroLabs", File: "README.md"}, true},
		{"description token", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: pathTestRepo, RepoDesc: "A deliberately vulnerable web app", File: "README.md"}, true},
		{"numbered lab dir", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: pathTestRepo, File: "Lab07/steps.txt"}, true},
		{"numbered ctf file", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: pathTestRepo, File: "notes/ctf12.md"}, true},
		{"lab inside a word", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: pathTestRepo, RepoDesc: "collaborative label tool", File: "README.md"}, false},
		{"GitLab masked", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/docker-gitlab", RepoDesc: "GitLab community edition", File: "README.md"}, false},
		{"JupyterLab masked", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: pathTestRepo, RepoDesc: "JupyterLab and Colab notebooks", File: "README.md"}, false},
		{"plain repo", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: pathTestRepo, RepoDesc: "my notes", File: "README.md"}, false},
		{"company name token, company repo", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:AcmeLabs/AcmeLabs-site", File: "README.md", Scope: collectors.ScopeCompany}, false},
		{"company name token, employee repo", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:jdoe/AcmeLabs-site", File: "README.md", Scope: collectors.ScopeEmployee}, true},
		{"company repo, other lab token", Signals{Rule: "jwt", Secret: pathTestJWT, Repo: "github:AcmeLabs/site", File: "ctf/README.md", Scope: collectors.ScopeCompany}, true},
	} {
		if got := TrainingMaterial(c.s); got != c.want {
			t.Errorf("TrainingMaterial %s = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestPathTruePositives: realistic (synthetic) live secrets in ordinary
// places get nothing from this family, directly or through Rank.
func TestPathTruePositives(t *testing.T) {
	future := pathTestMakeJWT(`{"sub":"svc-billing","exp":4102444800}`)
	bin := &locctx.Ctx{Kind: "binary"}
	text := &locctx.Ctx{Kind: "text", Line: `API_KEY = "` + pathTestReal + `"`}
	cases := []pathCase{
		{"generic API_KEY in app config", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, Match: `API_KEY = "` + pathTestReal + `"`, File: "app/config.py", Ctx: text}, ClassGeneric, nil},
		{"generic secret in settings", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: "s3cr3tV4lue9Q7mZ", Match: `SECRET_KEY = "s3cr3tV4lue9Q7mZ"`, File: "app/settings.py"}, ClassGeneric, nil},
		{"postgres URI with real host", Signals{Rule: "Postgres", Scanner: "trufflehog", Secret: "postgres://svc_app:Hq7Lz2Xv9KpR4mWc@10.20.30.40:5432/billing", File: "deploy/docker-compose.yml"}, ClassSpecific, nil},
		{"PEM private key with body", Signals{Rule: "private-key", Scanner: "gitleaks", Secret: pathTestPEM, File: "deploy/keys/server.pem"}, ClassSpecific, nil},
		{"PEM key in a .key file", Signals{Rule: "PrivateKey", Scanner: "trufflehog", Secret: pathTestPEM, File: "ssl/prod.key"}, ClassSpecific, nil},
		{"JWT with future exp", Signals{Rule: "jwt", Scanner: "gitleaks", Secret: future, File: "src/auth/session.ts"}, ClassSpecific, nil},
		{"GitHub token in CI script", Signals{Rule: "github-pat", Scanner: "gitleaks", Secret: pathTestToken, File: ".github/workflows/release.yml"}, ClassSpecific, nil},
		{"generic secret in a test workflow", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, File: ".github/workflows/integration_tests.yml"}, ClassGeneric, nil},
		{"GitHub token in .env.example", Signals{Rule: "github-pat", Scanner: "gitleaks", Secret: pathTestToken, File: ".env.example"}, ClassSpecific, nil},
		{"GitHub token in a CTF write-up", Signals{Rule: "github-pat", Scanner: "gitleaks", Secret: pathTestToken, File: "ctf-writeups/web/solve.md"}, ClassSpecific, nil},
		{"GitHub token baked into an apk", Signals{Rule: "Github", Scanner: "trufflehog", Secret: pathTestToken, File: "release/app-release.apk", Ctx: bin}, ClassSpecific, nil},
		{"credentials spreadsheet", Signals{Rule: "Slack", Scanner: "trufflehog", Secret: pathTestReal, File: "it/accounts.xlsx", Ctx: bin}, ClassSpecific, nil},
		{"generic secret in k8s pods manifest", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, File: "k8s/pods/api-secret.yaml"}, ClassGeneric, nil},
		{"terraform", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, File: "terraform/main.tf"}, ClassGeneric, nil},
		{"dotenv production", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, File: ".env.production"}, ClassGeneric, nil},
		{"lab profile, live token in a lab doc", Signals{Rule: "github-pat", Scanner: "gitleaks", Secret: pathTestToken, Repo: "github:jdoe/acme-introlabs", File: "lab3/readme.md", Profile: ProfileTraining}, ClassSpecific, nil},
		{"lab profile, source file", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, Repo: "github:jdoe/acme-introlabs", File: "lab3/app.py", Profile: ProfileTraining}, ClassGeneric, nil},
		{"fork commit not in parent", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: pathTestReal, File: "app/config.py"}, ClassGeneric, nil},
	}
	pathRun(t, cases)

	// Specific detectors in vendored or upstream code keep their score
	// minus the demotion, never noise.
	pathRun(t, []pathCase{
		{"specific in vendor dir", Signals{Rule: "Slack", Secret: pathTestReal, File: "vendor/acme/client/config.php"}, ClassSpecific, []string{"-3 vendored third-party path"}},
		{"specific, proven upstream", Signals{Rule: "Slack", Secret: pathTestReal, File: "app/config.py", Upstream: UpstreamProven}, ClassSpecific, []string{"-4 upstream commit in fork"}},
	})

	for _, c := range cases {
		s := c.s
		if s.Repo == "" {
			s.Repo = pathTestRepo
		}
		s.Scope, s.Affiliated, s.InHead = collectors.ScopeCompany, true, true
		s.RunCreated = time.Date(2026, 12, 8, 13, 9, 48, 0, time.UTC)
		s.SeedDomain = func(string) bool { return false }
		r := Rank(s)
		for _, why := range r.Reasons {
			if pathTestReasons[why] {
				t.Errorf("Rank %s: path reason %q in %v", c.name, why, r.Reasons)
			}
		}
		if pathTestReasons[r.Why] {
			t.Errorf("Rank %s: outcome %s from path rule %q", c.name, r.Outcome, r.Why)
		}
	}
}

// TestPathRobust: odd inputs never panic.
func TestPathRobust(t *testing.T) {
	odd := []string{
		"", " ", "\x00\xff\xfe", "пароль🔑…", "eyJ!!!.eyJ{.", "eyJhbGciOi", "eyJhbGciOiJIUzI1NiJ9..", `{"a":`,
		"%%%", "-----BEGIN", "-----BEGIN PRIVATE KEY-----\n@@@\n-----END", "postgres://", "postgres://:@/", "a...b",
		strings.Repeat("a1", 5000),
	}
	files := []string{"", "/", "a", ".", "..", "докс/тест/файл.md", "lab\x00/x.md", "a/b/c.example", "tests/", "x.apk", ".tar",
		strings.Repeat("dir/", 300) + "f.md"}
	ctxs := []*locctx.Ctx{nil, {}, {Kind: "binary"}, {Kind: "binary", VendorDir: true}, {Kind: "text", Line: "\xff", Prev: []string{""}}}
	repos := []string{"", ":", "github:", "github:/", "github:jdoe/лаб-ctf", "gist:x"}
	classes := []string{ClassGeneric, ClassKeyword, ClassSpecific, ""}
	rules := []string{"jwt", "generic-api-key", "Postgres", "private-key", "SQLServer", "github-pat", "Box", ""}
	n := 0
	for _, v := range odd {
		for _, f := range files {
			for _, ctx := range ctxs {
				s := Signals{Rule: rules[n%len(rules)], Scanner: "gitleaks", Secret: v, File: f, Ctx: ctx, Repo: repos[n%len(repos)], RepoDesc: "日本語 lab 🔑\x00",
					Profile: ProfileTraining, Upstream: []string{"", UpstreamProven, UpstreamGuessed, "other"}[n%4],
					Scope:      []string{collectors.ScopeCompany, collectors.ScopeWiki, collectors.ScopeEmployee, ""}[n%4],
					SeedDomain: func(string) bool { return false }}
				n++
				for _, class := range classes {
					_ = pathAdjs(s, class)
				}
				_ = TrainingMaterial(s)
				_ = pathDataFile(s)
				_ = Rank(s)
			}
		}
	}

	// A 256 KiB value on every rule path, including the placeholder families.
	huge := strings.Repeat("Q7mZpL2xVb9KtR4n", 1<<14) // 256 KiB
	for _, s := range []Signals{
		{Secret: huge, File: "config/app.env.example"},
		{Secret: huge, File: "src/app.py", Upstream: UpstreamProven},
		{Secret: huge, File: "ctf-writeups/a.md", Repo: "github:jdoe/introlabs", Profile: ProfileTraining},
		{Secret: huge, File: "release/app.apk", Ctx: &locctx.Ctx{Kind: "binary"}},
		{Secret: "-----BEGIN PRIVATE KEY-----\n" + huge, File: "vendor/x/key.pem"},
	} {
		for _, class := range classes {
			_ = pathAdjs(s, class)
		}
		_ = TrainingMaterial(s)
	}
	if got := pathAdjs(Signals{}, ClassGeneric); len(got) != 0 {
		t.Errorf("zero signals: %v", pathAdjsText(got))
	}
	if TrainingMaterial(Signals{}) {
		t.Error("zero signals are not training material")
	}
}

func TestPathHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"github:Owner/Name": "Name", "gist:jdoe/abc123": "abc123", "github:Owner/Name#wiki": "Name#wiki", "bare": "bare",
		"": "", "github:": "", "github:Owner/": "",
	} {
		if got := pathRepoName(in); got != want {
			t.Errorf("pathRepoName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"github:Owner/Name": "Owner", "bare": "", "": ""} {
		if got := pathRepoOwner(in); got != want {
			t.Errorf("pathRepoOwner(%q) = %q, want %q", in, got, want)
		}
	}
	if got := pathLabTokenize("Revamped_IntroLabs GitLab lab3 matlab-x"); !reflect.DeepEqual(got, []string{"revamped", "intro", "labs", "lab3", "x"}) {
		t.Errorf("pathLabTokenize = %q", got)
	}
}
