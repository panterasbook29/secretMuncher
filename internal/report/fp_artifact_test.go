package report

import (
	"slices"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// Synthetic values only (see fp_paths_test.go).

const artData = "-3 data dump or encoded file"

// TestArtifactRA1Bundles: a live-format value in a minified bundle or a
// source map is not a data-dump hit (any source). Other values still are.
func TestArtifactRA1Bundles(t *testing.T) {
	pathRun(t, []pathCase{
		{"live token in min.js (npm)", Signals{Source: SourceNPM, Rule: "github-pat", Secret: pathTestToken, File: "dist/app.min.js"}, ClassSpecific, nil},
		{"live token in min.js (git)", Signals{Rule: "Github", Secret: pathTestToken, File: "static/app.min.js"}, ClassSpecific, nil},
		{"padded live token in a source map", Signals{Source: SourceNPM, Secret: " " + pathTestToken + "\n", File: "dist/app.js.map"}, ClassSpecific, nil},
		{"private key in a source map", Signals{Source: SourceNPM, Rule: "private-key", Secret: pathTestPEM, File: "lib/index.js.map"}, ClassSpecific, nil},
		{"generic value in min.js", Signals{Source: SourceNPM, Rule: "generic-api-key", Secret: pathTestGeneric, File: "dist/app.min.js"}, ClassGeneric, []string{artData}},
		{"keyword value in a source map", Signals{Rule: "Mailgun", Secret: pathTestReal, File: "dist/app.js.map"}, ClassKeyword, []string{artData}},
		{"live token in a csv dump stays a dump", Signals{Rule: "github-pat", Secret: pathTestToken, File: "exports/tokens.csv"}, ClassSpecific, []string{artData}},
	})
	// The prototype's case: a Stripe-shaped live key in a shipped bundle keeps
	// its full score (no -3).
	s := Signals{Source: SourceNPM, Rule: "stripe-access-token", Scanner: "gitleaks", Secret: "sk_live_" + "Q7mZpL2xVb9KtR4nWc8YhJ3s", File: "dist/app.min.js",
		Scope: collectors.ScopeEmployee, Affiliated: true, InHead: true, Scanners: 2}
	if r := Rank(s); slices.Contains(r.Reasons, "data dump or encoded file") || r.Score < 9 {
		t.Errorf("live key in a bundle: %v %v", r.Score, r.Reasons)
	}
}

// TestArtifactRA2RecordHash: the hash column of a wheel RECORD (and a
// metadata digest line) is noise. A token in the same files is not.
func TestArtifactRA2RecordHash(t *testing.T) {
	const h = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE"
	rec := &locctx.Ctx{Kind: "text", Line: "demo/__init__.py,sha256=" + h + ",1234"}
	noise := []string{"noise: package file hash"}
	pathRun(t, []pathCase{
		{"RECORD hash", Signals{Source: SourcePyPI, Rule: "generic-api-key", Secret: h, File: "demo.dist-info/RECORD", Ctx: rec}, ClassGeneric, noise},
		{"RECORD hash in a vendored site-packages of a git repo", Signals{Rule: "generic-api-key", Secret: h, File: "venv/lib/site-packages/demo-1.0.dist-info/RECORD", Ctx: rec}, ClassGeneric,
			[]string{"noise: package file hash", "-3 vendored third-party path", "noise: generic hit in vendored third-party code"}},
		{"RECORD hash from the match only", Signals{Source: SourcePyPI, Secret: h, Match: "sha256=" + h, File: "demo.dist-info/RECORD"}, ClassGeneric, noise},
		{"token in PKG-INFO", Signals{Source: SourcePyPI, Rule: "pypi-upload-token", Secret: "pypi-" + pathTestReal + pathTestReal, File: "PKG-INFO",
			Ctx: &locctx.Ctx{Kind: "text", Line: "Description: token pypi-" + pathTestReal + pathTestReal}}, ClassSpecific, nil},
		{"same hash outside a metadata file", Signals{Source: SourcePyPI, Secret: h, File: "acme_tools/hashes.txt", Ctx: rec}, ClassGeneric, nil},
		{"value not in a sha256= column", Signals{Source: SourcePyPI, Secret: h, File: "demo.dist-info/RECORD", Ctx: &locctx.Ctx{Kind: "text", Line: "API_KEY=" + h}}, ClassGeneric, nil},
	})
}

// TestArtifactRA3PyPIAuthor: a PyPI commit author comes from self-declared
// metadata (company author +2), npm's authenticated publisher keeps +3.
func TestArtifactRA3PyPIAuthor(t *testing.T) {
	pathRun(t, []pathCase{
		{"pypi, company address", Signals{Source: SourcePyPI, Rule: "Slack", Secret: pathTestReal, File: "acme_tools/settings.py", Affiliated: true}, ClassSpecific,
			[]string{"-1 company author is self-declared package metadata"}},
		{"npm, company address", Signals{Source: SourceNPM, Rule: "Slack", Secret: pathTestReal, File: "lib/settings.js", Affiliated: true}, ClassSpecific, nil},
		{"pypi, other address", Signals{Source: SourcePyPI, Rule: "Slack", Secret: pathTestReal, File: "acme_tools/settings.py"}, ClassSpecific, nil},
		{"git, company address", Signals{Source: SourceGit, Rule: "Slack", Secret: pathTestReal, File: "acme_tools/settings.py", Affiliated: true}, ClassSpecific, nil},
	})
	base := Signals{Rule: "Slack", Scanner: "trufflehog", Secret: pathTestReal, File: "acme_tools/settings.py", Affiliated: true, Scope: collectors.ScopeCompany}
	py, np := base, base
	py.Source, np.Source = SourcePyPI, SourceNPM
	if d := Rank(np).Score - Rank(py).Score; d != 1 {
		t.Errorf("npm minus pypi = %v, want 1", d)
	}
}

// TestArtifactRA4Wording: the in_head reason in the words of each source.
func TestArtifactRA4Wording(t *testing.T) {
	for src, want := range map[string]string{SourceNPM: "still in latest version", SourcePyPI: "still in latest version",
		SourceDocker: "still in latest version", SourceGHA: "still in latest run", SourceGit: "still in HEAD", "": "still in HEAD"} {
		if got := artHeadReason(src); got != want {
			t.Errorf("%q: %q", src, got)
		}
	}
}

// TestArtifactRL1CILogs: step and job names are not repository paths.
func TestArtifactRL1CILogs(t *testing.T) {
	pathRun(t, []pathCase{
		{"secret in a test step log", Signals{Source: SourceGHA, Rule: "Slack", Secret: pathTestReal, File: "deploy.yml/build/3_Run_tests.txt"}, ClassSpecific, nil},
		{"same path in git", Signals{Source: SourceGit, Rule: "Slack", Secret: pathTestReal, File: "deploy.yml/build/3_Run_tests.txt"}, ClassSpecific, []string{"-3 test/example path"}},
		{"vendor and ctf words in a log", Signals{Source: SourceGHA, Rule: "generic-api-key", Secret: pathTestGeneric, Repo: "gha:acme/ctf-site", File: "ci.yml/vendor/1_ctf.log"}, ClassGeneric, nil},
	})
}

// TestArtifactBundledAndBuildOutput: bundled third-party code inside a
// package is demoted like vendored code. Build output that repeats a value
// of the source repo is demoted, and a real secret found only in dist/ (not
// in the source repo) keeps its score.
func TestArtifactBundledAndBuildOutput(t *testing.T) {
	pathRun(t, []pathCase{
		{"pip _vendor", Signals{Source: SourcePyPI, Rule: "Slack", Secret: pathTestReal, File: "pip/_vendor/requests/auth.py"}, ClassSpecific,
			[]string{"-3 bundled third-party code in package"}},
		{"generic in vendored/, outside author", Signals{Source: SourcePyPI, Rule: "generic-api-key", Secret: pathTestGeneric, File: "botocore/vendored/six.py"}, ClassGeneric,
			[]string{"-3 bundled third-party code in package", "noise: generic hit in bundled third-party code"}},
		{"_vendor in a git repo is left to R25", Signals{Rule: "Slack", Secret: pathTestReal, File: "pip/_vendor/requests/auth.py"}, ClassSpecific, nil},
		{"dist copy of a source-repo value", Signals{Source: SourceNPM, Rule: "Slack", Secret: pathTestReal, File: "dist/index.js", ParentInScope: true, ParentHasHash: true}, ClassSpecific,
			[]string{"-2 build output copy of a value in the source repo"}},
		{"real secret only in dist (true positive)", Signals{Source: SourceNPM, Rule: "Slack", Secret: pathTestReal, File: "dist/index.js", ParentInScope: true}, ClassSpecific, nil},
		{"real secret in dist, source repo not mirrored", Signals{Source: SourceNPM, Rule: "Slack", Secret: pathTestReal, File: "dist/index.js"}, ClassSpecific, nil},
		{"source copy outside build output", Signals{Source: SourceNPM, Rule: "Slack", Secret: pathTestReal, File: "src/index.js", ParentInScope: true, ParentHasHash: true}, ClassSpecific, nil},
	})
	// The true positive keeps a high rank end to end.
	s := Signals{Source: SourceNPM, Rule: "github-pat", Scanner: "gitleaks", Secret: pathTestToken, File: "dist/config.js",
		Scope: collectors.ScopeCompany, Affiliated: true, InHead: true, ParentInScope: true}
	if r := Rank(s); TierOf(r.Score) != TierHigh || r.Outcome != "" {
		t.Errorf("secret only in the shipped build: %v %v %s", r.Score, r.Reasons, r.Outcome)
	}
}
