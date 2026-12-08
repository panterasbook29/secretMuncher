package report

import (
	"path"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Signals describe one secret location for ranking. They are all derived from
// the run database, so ranking is deterministic and re-runs on old runs.
type Signals struct {
	Rule       string
	Secret     string
	File       string
	Scope      string
	Affiliated bool // author is a company address, a known employee's address, or an employee account
	InHead     bool
	Upstream   bool // commit in a company-owned fork that came from the upstream project
	Scanners   int  // how many scanners reported this value
}

// Priority tiers.
const (
	TierHigh   = "high"
	TierMedium = "medium"
	TierLow    = "low"
)

var (
	reTestPath = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|test-data|examples?|samples?|mocks?|demo|docs?)(/|$)|(_test|\.test|\.spec|_spec)\.[a-z0-9]+$|(^|/)(example|sample)[^/]*$`)
	reGUID     = regexp.MustCompile(`(?i)^[{(]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[)}]?$`)
	reHexHash  = regexp.MustCompile(`(?i)^(0x)?[0-9a-f]{32}$|^(0x)?[0-9a-f]{40}$|^(0x)?[0-9a-f]{64}$`)
	dataExts   = map[string]bool{".csv": true, ".tsv": true, ".log": true, ".evtx": true, ".jsonl": true, ".ndjson": true, ".har": true, ".pcap": true, ".eml": true,
		".b64": true, ".base64": true, ".hex": true, ".map": true,
		".zip": true, ".gz": true, ".tgz": true, ".7z": true, ".rar": true, ".jar": true, ".war": true, ".exe": true, ".dll": true,
		".so": true, ".bin": true, ".pyc": true, ".class": true, ".png": true, ".jpg": true, ".gif": true, ".pdf": true, ".woff": true, ".ttf": true}
	rePlaceholder = regexp.MustCompile(`(?i)your[_-]?|example|changeme|change[_-]me|placeholder|dummy|redacted|xxxx|<[^>]*>|\$\{|\{\{|%[a-z_]+%`)
)

// IsDataFile reports dumps and encoded blobs, where detectors match by chance.
func IsDataFile(file string) bool {
	f := strings.ToLower(file)
	return dataExts[path.Ext(f)] || strings.HasSuffix(f, ".min.js")
}

// IsPlaceholder reports values that are templates, not credentials.
func IsPlaceholder(secret string) bool { return rePlaceholder.MatchString(secret) }

// generic rules fire on any key=value with entropy; everything else is a
// detector for a specific credential format.
func genericRule(rule string) bool {
	r := strings.ToLower(rule)
	return strings.HasPrefix(r, "generic")
}

// IsTestPath reports whether a file path looks like tests, fixtures, examples or docs.
func IsTestPath(p string) bool { return reTestPath.MatchString(p) }

// IsGenericNoise reports values a generic rule flags that are almost never
// credentials: GUIDs, bare hashes, or any generic hit inside a data/log dump.
func IsGenericNoise(rule, secret, file string) bool {
	if !genericRule(rule) {
		return false
	}
	v := strings.TrimSpace(secret)
	return reGUID.MatchString(v) || reHexHash.MatchString(v)
}

// Rank scores one location. Higher is more worth a human's time.
func Rank(s Signals) (float64, []string) {
	score := 0.0
	var why []string
	add := func(p float64, reason string) {
		score += p
		why = append(why, reason)
	}
	if genericRule(s.Rule) {
		add(0, "generic rule")
	} else {
		add(3, "specific detector")
	}
	if s.Scanners > 1 {
		add(1, "both scanners")
	}
	if s.Affiliated {
		add(3, "company author")
	}
	switch s.Scope {
	case collectors.ScopeCompany, collectors.ScopeWiki:
		add(2, "company repo")
	case collectors.ScopeEmployee, collectors.ScopeGist:
		add(1, "employee repo")
	}
	if s.InHead {
		add(1, "still in HEAD")
	}
	if IsTestPath(s.File) {
		add(-3, "test/example path")
	}
	if IsGenericNoise(s.Rule, s.Secret, s.File) {
		add(-5, "GUID or hash")
	}
	if IsDataFile(s.File) {
		add(-3, "data dump or encoded file")
	}
	if IsPlaceholder(s.Secret) {
		add(-4, "placeholder value")
	}
	if s.Upstream {
		add(-4, "upstream commit in fork")
	}
	return score, why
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
	seed     func(host string) bool
}

func loadAffiliation(st *store.Store, seed func(string) bool) affiliation {
	a := affiliation{emails: map[string]bool{}, accounts: map[string]bool{}, seed: seed}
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
		if ac.Platform == "github" && ac.Points >= engine.Probable {
			a.accounts[ac.Key] = true
		}
	}
	return a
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

// upstreamCommit reports whether a finding in a fork (company or employee
// owned) most likely came from the upstream project: authored before the fork
// was created, or by someone with no tie to the company.
func upstreamCommit(repo store.Entity, f store.Finding, affiliated bool) bool {
	if fork, _ := repo.Data["fork"].(bool); !fork {
		return false
	}
	if sc := collectors.RepoScope(repo); sc != collectors.ScopeCompany && sc != collectors.ScopeEmployee {
		return false
	}
	if created, _ := repo.Data["created_at"].(string); created != "" && f.Date != "" && dateBefore(f.Date, created) {
		return true
	}
	return !affiliated
}

// dateBefore compares the date part of two timestamps in different formats
// (gitleaks RFC 3339, TruffleHog "2006-01-02 15:04:05 -0700").
func dateBefore(a, b string) bool {
	if len(a) < 10 || len(b) < 10 {
		return false
	}
	return a[:10] < b[:10]
}
