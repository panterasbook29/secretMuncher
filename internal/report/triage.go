package report

import (
	"path"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Priority tiers.
const (
	TierHigh   = "high"
	TierMedium = "medium"
	TierLow    = "low"
)

var (
	reTestPath = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|test-data|examples?|samples?|mocks?|demo|docs?|documentation)(/|$)|(_tests?|\.tests?|\.spec|_spec)\.[a-z0-9]+$|(^|/)(example|sample)[^/]*$`)
	reGUID     = regexp.MustCompile(`(?i)^[{(]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[)}]?$`)
	reHexHash  = regexp.MustCompile(`(?i)^(0x)?[0-9a-f]{32}$|^(0x)?[0-9a-f]{40}$|^(0x)?[0-9a-f]{64}$`)
	dataExts   = map[string]bool{".csv": true, ".tsv": true, ".log": true, ".evtx": true, ".jsonl": true, ".ndjson": true, ".har": true, ".pcap": true, ".eml": true,
		".b64": true, ".base64": true, ".hex": true, ".map": true,
		".zip": true, ".gz": true, ".tgz": true, ".7z": true, ".rar": true, ".jar": true, ".war": true, ".exe": true, ".dll": true,
		".so": true, ".bin": true, ".pyc": true, ".class": true, ".png": true, ".jpg": true, ".gif": true, ".pdf": true, ".woff": true, ".ttf": true,
		// R6(a): more archives, disk images, compiled objects, media and fonts.
		".wasm": true, ".tar": true, ".bz2": true, ".xz": true, ".zst": true, ".iso": true, ".img": true, ".dmg": true,
		".dylib": true, ".o": true, ".a": true, ".lib": true, ".pyo": true, ".pdb": true, ".sys": true, ".dex": true,
		".jpeg": true, ".bmp": true, ".ico": true, ".woff2": true, ".otf": true, ".eot": true,
		".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".swf": true}
	// rePlaceholder: template words and syntax, and "fake" at a word start.
	rePlaceholder = regexp.MustCompile(`(?i)your[_-]?|example|changeme|change[_-]me|placeholder|dummy|redacted|xxxx|<[^>]*>|\$\{|\{\{|%[a-z_]+%|(?:^|[^A-Za-z0-9])fake`)
)

// IsDataFile reports dumps and encoded blobs, where detectors match by chance.
// It judges the path only; pathDataFile adds app packages and binary blobs.
func IsDataFile(file string) bool {
	f := strings.ToLower(file)
	return dataExts[path.Ext(f)] || strings.HasSuffix(f, ".min.js")
}

// IsPlaceholder reports values that are templates, not credentials (never
// PEM material or long encoded blobs, where the words occur by chance).
func IsPlaceholder(secret string) bool { return genPlaceholderValue(secret) }

// generic rules fire on any key=value with entropy; everything else is a
// detector for a specific credential format.
func genericRule(rule string) bool {
	r := strings.ToLower(rule)
	return strings.HasPrefix(r, "generic")
}

// IsTestPath reports whether a file path looks like tests, fixtures, examples
// or docs, including CamelCase test classes (pathReCamelTest, case-sensitive).
// A GitHub Actions workflow is a test path only below a test directory: its
// secrets are deployment secrets even when it runs tests (run_tests.yml).
func IsTestPath(p string) bool {
	if pathReWorkflow.MatchString(p) {
		return reTestPath.MatchString(path.Dir(p))
	}
	return reTestPath.MatchString(p) || pathReCamelTest.MatchString(p)
}

// TierOf buckets a rank score.
func TierOf(score float64) string {
	switch {
	case score >= 6:
		return TierHigh
	case score >= 3:
		return TierMedium
	}
	return TierLow
}

// affiliation answers "is this commit author one of the company's people?".
type affiliation struct {
	emails   map[string]bool // company-domain and known-employee addresses
	accounts map[string]bool // employee GitHub logins (for noreply addresses)
	// registry holds "npm:<user>" and "pypi:<user>" for registry accounts
	// tied to the company (probable or better). In an artifact repo the
	// commit author is a version's publisher, named by that account.
	registry map[string]bool
	// companyArtifacts are artifact repos owned by a company npm scope or
	// PyPI organization: only members can publish there, so every
	// publisher is the company's.
	companyArtifacts map[int64]bool
	seed             func(host string) bool
}

func loadAffiliation(st *store.Store, seed func(string) bool) affiliation {
	a := affiliation{emails: map[string]bool{}, accounts: map[string]bool{}, registry: map[string]bool{},
		companyArtifacts: map[int64]bool{}, seed: seed}
	ps, _ := st.Entities("person")
	for _, p := range ps {
		if p.Points < engine.Possible {
			continue
		}
		ids, _ := st.Neighbors(p.ID, "has_email")
		for _, id := range ids {
			if e, err := st.Entity(id); err == nil {
				if g, _ := e.Data["generated"].(bool); !g {
					a.emails[e.Key] = true
				}
			}
		}
	}
	accts, _ := st.Entities("account")
	for _, ac := range accts {
		if ac.Points < engine.Probable {
			continue
		}
		switch ac.Platform {
		case "github":
			a.accounts[ac.Key] = true
		case "npm", "pypi":
			// R-A5: a tied registry account's own address (often personal)
			// marks its publishes as the company's.
			a.registry[ac.Platform+":"+ac.Key] = true
			regs, _ := ac.Data["registry_emails"].(map[string]any)
			for addr := range regs {
				a.emails[strings.ToLower(addr)] = true
			}
		}
	}
	repos, _ := st.Entities("repo")
	for _, r := range repos {
		if art, _ := r.Data["artifact"].(string); art == "" {
			continue
		}
		owners, _ := st.Sources(r.ID, "owns")
		for _, id := range owners {
			if o, err := st.Entity(id); err == nil && o.Kind == "org" && o.Points >= engine.Probable {
				a.companyArtifacts[r.ID] = true
			}
		}
	}
	return a
}

// isFor judges the author of a finding in repo. Outside artifact repos it is
// is(email). In an artifact repo the author is the publisher of a version, so
// the package's owner decides too: a package owned by a company scope or
// organization, or a publisher whose registry account (named by author) is
// tied to the company, counts whatever address was used.
func (a affiliation) isFor(repo store.Entity, author, email string) bool {
	if a.is(email) {
		return true
	}
	if art, _ := repo.Data["artifact"].(string); art == "" {
		return false
	}
	if a.companyArtifacts[repo.ID] {
		return true
	}
	login := strings.ToLower(strings.TrimSpace(author))
	return login != "" && a.registry[repo.Platform+":"+login]
}

func (a affiliation) is(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	if a.emails[email] || (a.seed != nil && a.seed(names.Host(email))) {
		return true
	}
	if login, ok := people.NoreplyLogin(email); ok {
		return a.accounts[login]
	}
	return false
}

// upstreamCommit classifies a finding in a fork (company or employee owned):
// UpstreamProven when the commit is in the mirrored parent, UpstreamGuessed
// when the parent is not mirrored and the author has no tie to the company.
// Commits by the company's people are never upstream: if they committed
// upstream, the secret is still theirs.
func upstreamCommit(repo store.Entity, affiliated bool, ctx *locctx.Ctx) string {
	if fork, _ := repo.Data["fork"].(bool); !fork || affiliated {
		return ""
	}
	if sc := collectors.RepoScope(repo); sc != collectors.ScopeCompany && sc != collectors.ScopeEmployee {
		return ""
	}
	if ctx != nil && ctx.InParent != nil {
		if *ctx.InParent {
			return UpstreamProven
		}
		return ""
	}
	return UpstreamGuessed
}

// dateBefore compares the date part of two timestamps in different formats
// (gitleaks RFC 3339, TruffleHog "2006-01-02 15:04:05 -0700").
func dateBefore(a, b string) bool {
	if len(a) < 10 || len(b) < 10 {
		return false
	}
	return a[:10] < b[:10]
}
