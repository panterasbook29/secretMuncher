package report

import (
	"path"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
)

// Paths family: data and binary files (R6a), upstream commits in forks (R24),
// vendored third-party code (R25), test and template paths (R26), CTF
// write-ups (R28) and training material (R29, opt-in profile).

var (
	// pathReCamelTest: JVM/.NET/Swift/PHP test classes (FooTest.java,
	// BarSpec.kt). Case-sensitive, used by IsTestPath.
	pathReCamelTest = regexp.MustCompile(`[a-z0-9](Test|Tests|Spec)\.(java|kt|cs|scala|swift|groovy|php)$`)

	// pathReWorkflow: a GitHub Actions workflow file. Used by IsTestPath:
	// literal secrets in workflows are real even in run_tests.yml.
	pathReWorkflow = regexp.MustCompile(`(^|/)\.github/workflows/[^/]+$`)

	// pathReTemplate: config templates and example directories (R26). Real
	// files are often copied to these names, so only generic or placeholder
	// values are demoted.
	pathReTemplate = regexp.MustCompile(`(?i)\.(example|sample|template|tmpl|dist)$|(^|/)[^/]*[-_.](example|sample)s?(/|$)`)

	// pathAppPackages count as data files only for values without a live
	// format: a real token baked into a shipped app is worth a look (R6a).
	pathAppPackages = map[string]bool{".apk": true, ".aab": true, ".ipa": true, ".whl": true, ".egg": true,
		".nupkg": true, ".msi": true, ".deb": true, ".rpm": true, ".ear": true}

	// pathOfficeDB: binary formats that regularly hold real credentials, so a
	// binary blob with these extensions is not a data file (R6a).
	pathOfficeDB = map[string]bool{".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".xlsm": true,
		".ppt": true, ".pptx": true, ".odt": true, ".ods": true, ".odp": true, ".db": true, ".sqlite": true,
		".sqlite3": true, ".mdb": true, ".kdbx": true, ".pcapng": true}

	// pathReVendor: package-manager and vendoring directories (R25). The
	// CocoaPods, Carthage and Godeps names are case-sensitive: a lowercase
	// pods/ directory is usually Kubernetes manifests, not vendored code.
	pathReVendor = regexp.MustCompile(`(^|/)((?i:node_modules|bower_components|jspm_packages|vendor|vendors|third[_-]?party|3rd[_-]?party|site-packages|dist-packages|\.?venv|virtualenv|__pypackages__)|Pods|Carthage|Godeps)/`)

	// pathReCTF: CTF and write-up paths, matched on "repo name/file" (R28).
	pathReCTF = regexp.MustCompile(`(?i)(^|[/_-])(ctfs?|writeups?)([/_.-]|$)|ctf[_-]?challenges?`)

	// Training material tokens (R29). The mask removes product names that
	// the camelCase split would otherwise turn into "lab".
	pathReLabMask   = regexp.MustCompile(`(?i)(git|jupyter|mat|co|data|gen|proto)lab|labview`)
	pathReCamel     = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	pathReNonAlnums = regexp.MustCompile(`[^A-Za-z0-9]+`)
	pathReLabNum    = regexp.MustCompile(`^(lab|ctf)[0-9]+$`)
	pathLabTokens   = map[string]bool{"lab": true, "labs": true, "ctf": true, "ctfs": true, "ctfchallenges": true,
		"honeypot": true, "honeypots": true, "vulnerable": true, "dvwa": true, "webgoat": true, "juiceshop": true,
		"diva": true, "introlabs": true, "introclass": true, "introclassfiles": true, "coursefiles": true}
	pathDocExts = map[string]bool{".md": true, ".markdown": true, ".rst": true, ".txt": true, ".ipynb": true,
		".html": true, ".htm": true, ".adoc": true, ".org": true}
)

// pathAdjs: data and binary files, upstream commits in forks, vendored code,
// test/template paths, CTF write-ups, training material (profile only), and
// the artifact rules (fp_artifact.go).
func pathAdjs(s Signals, class string) []Adj {
	out := artifactAdjs(s, class)
	// R-L1: in CI logs the "path" is a workflow, job and step name. A step
	// named "Run tests" is not a test file, and its secrets are the
	// pipeline's real ones, so no path rule applies.
	if s.Source == SourceGHA {
		return out
	}
	generic := class == ClassGeneric
	test := IsTestPath(s.File)
	// The placeholder verdict reruns the sibling families: only when needed.
	phKnown, ph := false, false
	placeholder := func() bool {
		if s.placeholder != nil {
			return *s.placeholder
		}
		if !phKnown {
			ph, phKnown = pathPlaceholder(s, class), true
		}
		return ph
	}

	// R26: test paths for all rules; templates only for generic or placeholder values.
	switch {
	case test:
		out = append(out, Adj{Points: -3, Reason: "test/example path"})
	case pathReTemplate.MatchString(s.File) && (generic || placeholder()):
		out = append(out, Adj{Points: -3, Reason: "template/example file"})
	}

	// R6(a): dumps, archives, compiled and media files, binary blobs.
	if pathDataFile(s) {
		out = append(out, Adj{Points: -3, Reason: "data dump or encoded file"})
	}

	// R24: commits the fork inherited from its parent. Affiliated authors are
	// never upstream (upstreamCommit already returns "" for them).
	if s.Upstream != "" && !s.Affiliated {
		reason := "upstream commit in fork"
		if s.Upstream == UpstreamGuessed {
			reason += " (guessed)"
		}
		out = append(out, Adj{Points: -4, Reason: reason})
		if s.Upstream == UpstreamProven && (!s.ParentInScope || s.ParentHasHash) && (generic || test || placeholder()) {
			out = append(out, Adj{Reason: "third-party upstream commit", Outcome: OutcomeNoise})
		}
	}

	// R25: vendored third-party code.
	if pathVendored(s) {
		out = append(out, Adj{Points: -3, Reason: "vendored third-party path"})
		if generic && !s.Affiliated {
			out = append(out, Adj{Reason: "generic hit in vendored third-party code", Outcome: OutcomeNoise})
		}
	}

	// R28: CTF challenges and write-ups; live formats are exempt.
	if pathReCTF.MatchString(pathRepoName(s.Repo)+"/"+s.File) && !pathLive(s) {
		out = append(out, Adj{Points: -3, Reason: "CTF/writeup path"})
	}

	// R29: lab and course material, only under the training profile.
	if s.Profile == ProfileTraining && TrainingMaterial(s) {
		out = append(out, Adj{Points: -4, Reason: "training material"})
	}
	return out
}

// TrainingMaterial reports a location in lab/CTF/course material, ignoring
// the run profile (the report uses it to suggest the training profile): a
// lab token in the repo name, description or path, a document file, and a
// value that is not a live credential format.
func TrainingMaterial(s Signals) bool {
	if !pathDocExts[strings.ToLower(path.Ext(s.File))] || pathLive(s) {
		return false
	}
	company := map[string]bool{}
	for _, t := range pathCompanyTokens(s) {
		company[t] = true
	}
	for _, t := range pathLabTokenize(pathRepoName(s.Repo) + " " + s.RepoDesc + " " + s.File) {
		if company[t] {
			continue
		}
		if pathLabTokens[t] || pathReLabNum.MatchString(t) {
			return true
		}
	}
	return false
}

// pathDataFile is the full R6(a) test: IsDataFile's extensions, app packages,
// minified bundles and source maps unless the value has a live format, and
// binary blobs (NUL bytes, not UTF-16) unless they are office documents,
// databases or pcapng captures.
// App packages are always binary, so their live-format exemption also
// overrides the binary-blob arm.
func pathDataFile(s Signals) bool {
	ext := strings.ToLower(path.Ext(s.File))
	// R-A1: a minified bundle or a source map is code, shipped in packages
	// and committed builds. A live-format value there is a key baked into
	// the build, worth the same look as anywhere else. Other values stay
	// data-file hits.
	if strings.HasSuffix(strings.ToLower(s.File), ".min.js") || ext == ".map" {
		return !reStrongValue.MatchString(strings.TrimSpace(s.Secret))
	}
	if IsDataFile(s.File) {
		return true
	}
	if pathAppPackages[ext] {
		return !reStrongValue.MatchString(strings.TrimSpace(s.Secret))
	}
	return s.Ctx != nil && s.Ctx.Kind == "binary" && !pathOfficeDB[ext]
}

// pathVendored: a package-manager/vendoring directory, or a versioned
// third-party directory holding a license file (locctx VendorDir).
func pathVendored(s Signals) bool {
	return pathReVendor.MatchString(s.File) || (s.Ctx != nil && s.Ctx.VendorDir)
}

// pathLive is isLive on the trimmed value (scanners may keep surrounding
// whitespace, which would defeat the anchored formats).
func pathLive(s Signals) bool {
	if isLive(s) {
		return true
	}
	t := strings.TrimSpace(s.Secret)
	if t == s.Secret {
		return false
	}
	s.Secret = t
	return isLive(s)
}

// pathFamilies are the families that may flag a placeholder (R11f, R12,
// R13): every family Rank runs except this one. None of them may call
// pathAdjs.
func pathFamilies() []func(Signals, string) []Adj {
	return []func(Signals, string) []Adj{constantAdjs, keywordAdjs, pemAdjs, jwtAdjs, genericAdjs, connAdjs}
}

// pathPlaceholder is the "placeholder" of R24 and R26: another family flagged
// the location with a placeholder-family adjustment (placeholder value,
// sequential, self-describing or elided value, placeholder JWT claims,
// placeholder host or credentials). It is exactly what Rank caps, so the
// path rules and the placeholder rules can never disagree.
func pathPlaceholder(s Signals, class string) bool {
	for _, fam := range pathFamilies() {
		for _, a := range fam(s, class) {
			if a.Placeholder {
				return true
			}
		}
	}
	return false
}

// pathRepoName is the repository name of "platform:Owner/Name".
func pathRepoName(repo string) string {
	if i := strings.Index(repo, ":"); i >= 0 {
		repo = repo[i+1:]
	}
	if i := strings.LastIndex(repo, "/"); i >= 0 {
		return repo[i+1:]
	}
	return repo
}

// pathRepoOwner is the owner of "platform:Owner/Name".
func pathRepoOwner(repo string) string {
	if i := strings.Index(repo, ":"); i >= 0 {
		repo = repo[i+1:]
	}
	if i := strings.Index(repo, "/"); i >= 0 {
		return repo[:i]
	}
	return ""
}

// pathCompanyTokens are tokens of the company's own name, which never mark
// training material ("Acme Labs" is not a lab): the run's company tokens,
// plus the owner of a company or wiki repo (the company account).
func pathCompanyTokens(s Signals) []string {
	var out []string
	for _, t := range s.CompanyTokens {
		out = append(out, pathLabTokenize(t)...)
	}
	if s.Scope == collectors.ScopeCompany || s.Scope == collectors.ScopeWiki {
		out = append(out, pathLabTokenize(pathRepoOwner(s.Repo))...)
	}
	return out
}

// pathLabTokenize masks product names containing "lab", splits camelCase and
// non-alphanumerics, and lowercases.
func pathLabTokenize(text string) []string {
	text = pathReLabMask.ReplaceAllString(text, " ")
	text = pathReCamel.ReplaceAllString(text, "${1} ${2}")
	var out []string
	for _, t := range pathReNonAlnums.Split(text, -1) {
		if t != "" {
			out = append(out, strings.ToLower(t))
		}
	}
	return out
}
