package report

import (
	"regexp"
	"strings"
)

// Artifact family (artifacts SPEC 3.2): findings in synthetic repos built
// from published packages (npm, PyPI) and CI logs (gha). Signals.Source names
// the kind, so these rules never touch a real git repo except where a rule
// says it applies everywhere (R-A2, and R-A1 in pathDataFile).

// Signals.Source values of synthetic repos (data.artifact).
const (
	SourceNPM    = "npm"
	SourcePyPI   = "pypi"
	SourceGHA    = "gha"
	SourceDocker = "docker"
)

var (
	// artReHashFile: wheel RECORD files and core metadata (R-A2).
	artReHashFile = regexp.MustCompile(`(^|/)([^/]+\.dist-info/RECORD|PKG-INFO|METADATA)$`)

	// artReBundled: copies of third-party packages that Python distributions
	// ship inside their own tree (pip/_vendor, botocore/vendored). npm's
	// bundled dependencies live under node_modules/, which R25 covers.
	artReBundled = regexp.MustCompile(`(^|/)(_vendor|_vendored|vendored)/`)

	// artReBuildOut: generated build output inside a package. A secret
	// there that is also in the source repo is a copy of that finding.
	artReBuildOut = regexp.MustCompile(`(^|/)(dist|build|out|bundles?|umd|esm|cjs|fesm\d*)/|\.min\.js$|\.map$`)
)

// artPackageSource reports a synthetic repo built from published packages.
func artPackageSource(src string) bool {
	return src == SourceNPM || src == SourcePyPI || src == SourceDocker
}

// artifactAdjs are the artifact rules. pathAdjs runs them first, so the CI
// log exemption (R-L1) still leaves them in force.
func artifactAdjs(s Signals, class string) []Adj {
	var out []Adj
	// R-A2: the hash column of a wheel RECORD or a metadata digest line is a
	// file hash, never a credential. The format is the same in a vendored
	// site-packages tree of a git repo, so this applies to every source.
	if artPackageHash(s) {
		out = append(out, Adj{Reason: "package file hash", Outcome: OutcomeNoise})
	}
	if !artPackageSource(s.Source) {
		return out
	}
	// R-A3: PyPI does not say who uploaded a file. The commit author of a
	// PyPI version is the address its own metadata declares, which anyone
	// can write, so "company author" is worth 2 here instead of 3. npm
	// authenticates its publishers and keeps the full 3.
	if s.Source == SourcePyPI && s.Affiliated {
		out = append(out, Adj{Points: -1, Reason: "company author is self-declared package metadata"})
	}
	// Bundled third-party code (R25's rule for the directories packages use).
	if artReBundled.MatchString(s.File) && !pathReVendor.MatchString(s.File) {
		out = append(out, Adj{Points: -3, Reason: "bundled third-party code in package"})
		if class == ClassGeneric && !s.Affiliated {
			out = append(out, Adj{Reason: "generic hit in bundled third-party code", Outcome: OutcomeNoise})
		}
	}
	// Build output that repeats a value of the package's source repo: the
	// source repo's location is the one to look at. A value found only in
	// the shipped build (config inlined at build time) is not demoted.
	if artReBuildOut.MatchString(s.File) && artInSourceRepo(s) {
		out = append(out, Adj{Points: -2, Reason: "build output copy of a value in the source repo"})
	}
	return out
}

// artPackageHash: R-A2's test. The line must hold "sha256=<value>", so a
// token pasted into the same file is not hidden.
func artPackageHash(s Signals) bool {
	if !artReHashFile.MatchString(s.File) {
		return false
	}
	v := strings.TrimSpace(s.Secret)
	if v == "" {
		return false
	}
	line := s.Match
	if s.Ctx != nil && s.Ctx.Line != "" {
		line = s.Ctx.Line
	}
	return strings.Contains(line, "sha256="+v)
}

// artInSourceRepo reports that the package's linked source repo is mirrored
// and holds the same value. For a synthetic package repo, ParentInScope and
// ParentHasHash describe that source repo (a package has no fork parent).
// buildSecrets sets them from the repo's "source" edge, which packages.go
// writes from a package to the repo it links.
func artInSourceRepo(s Signals) bool { return s.ParentInScope && s.ParentHasHash }

// artHeadReason is R-A4's wording of Rank's in_head reason: for a package
// it means the latest version still ships the value, for CI logs that the
// workflow's latest run still prints it. The points do not change.
func artHeadReason(source string) string {
	switch {
	case artPackageSource(source):
		return "still in latest version"
	case source == SourceGHA:
		return "still in latest run"
	}
	return "still in HEAD"
}
