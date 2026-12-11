package report

import (
	"regexp"
	"sort"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// Signals describe one secret location for ranking. They are all derived from
// the run database, so ranking is deterministic and re-runs on old runs.
type Signals struct {
	Rule     string // scanner rule or TruffleHog detector name
	Scanner  string // "gitleaks", "trufflehog" or "kingfisher"
	Source   string // SourceGit ("" counts as git too), else the artifact kind of a synthetic repo (npm, pypi, gha, ...)
	Secret   string // the raw value (never printed)
	Match    string // gitleaks match text, "" for TruffleHog
	File     string // repo-relative path
	Commit   string
	Scope    string // collectors.Scope*
	Repo     string // "platform:Owner/Name"
	RepoDesc string // repository description
	Decoder  string // TruffleHog decoder (PLAIN, BASE64, ...), "" if unknown
	RawV2    string // TruffleHog RawV2, "" if unknown

	Affiliated bool   // author is a company address, a known employee's address, or an employee account
	InHead     bool   // still in the file at HEAD
	Upstream   string // "", UpstreamProven or UpstreamGuessed (see upstreamCommit)
	// ParentInScope: the fork's parent repo is itself in scope and mirrored.
	ParentInScope bool
	// ParentHasHash: the parent repo has a finding with this secret.
	ParentHasHash bool
	// Scanners: how many scanner families reported this secret (per group
	// key, see ScannerFamily).
	Scanners int
	// CommitHas40: another finding in the same repo and commit has a 40-char
	// [A-Za-z0-9/+] value or a TruffleHog AWS detector (AWS secret key nearby).
	CommitHas40 bool

	Ctx        *locctx.Ctx // nil when not computed
	RunCreated time.Time   // run.json created time (JWT expiry is judged at this time)
	Profile    string      // run profile, e.g. ProfileTraining
	SeedDomain func(host string) bool
	// CompanyTokens are lowercase words of the company's name, seed domains
	// and org logins ("Acme Labs" is not lab material).
	CompanyTokens []string

	// placeholder is set by Rank before the path family runs: whether an
	// earlier family flagged a placeholder (nil when Rank did not set it).
	placeholder *bool
}

// Upstream classifications.
const (
	UpstreamProven  = "proven"
	UpstreamGuessed = "guessed"
)

// ProfileTraining marks targets that publish training, lab and CTF material.
const ProfileTraining = "training"

// Detector classes.
const (
	ClassGeneric  = "generic"  // gitleaks generic-* rules: any key=value with entropy
	ClassKeyword  = "keyword"  // TruffleHog detectors that are a keyword near a bare character class
	ClassSpecific = "specific" // a credential format with a fixed prefix or structure
)

// Outcomes beyond the score.
const (
	OutcomeNoise = "noise" // not a usable secret: hidden from report.md, kept in findings.csv and report.json
	OutcomeDrop  = "drop"  // certainly not a secret (public key, published constant): same, counted separately
)

// Tiers for secrets whose locations are all noise or drop.
const (
	TierNoise = OutcomeNoise
	TierDrop  = OutcomeDrop
)

// Adj is one rule's effect on a location.
type Adj struct {
	Points  float64
	Reason  string
	Outcome string // "", OutcomeNoise or OutcomeDrop
	// Placeholder marks the placeholder family (placeholder value, sequential,
	// self-describing, elided, placeholder claims, placeholder host/creds):
	// only the most negative one counts per location.
	Placeholder bool
}

// Ranked is the triage result for one location.
type Ranked struct {
	Score   float64
	Reasons []string
	Class   string
	Outcome string // "", OutcomeNoise or OutcomeDrop
	Why     string // reason of the outcome
}

// reStrongValue matches values whose format alone identifies a live
// credential type (fixed prefixes, PEM private keys).
var reStrongValue = regexp.MustCompile(`^(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|gl(dt|ft|cbt|rt|rtr|ptt|soat|imt|agent|oas|ffct)-[A-Za-z0-9_-]{16,}|(A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|APKA)[A-Z0-9]{16}|xox[abposre]-[A-Za-z0-9-]{10,}|(sk|rk)_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj-)?[A-Za-z0-9_-]{32,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|hf_[A-Za-z0-9]{30,}|do[opr]_v1_[a-f0-9]{64}|shp(at|ss|ca|pa)_[a-fA-F0-9]{32}|cf[ua]t_[A-Za-z0-9]{40}|ATATT3[A-Za-z0-9_=-]{180,}|dckr_pat_[A-Za-z0-9_-]{27}|hv[sb]\.[A-Za-z0-9_-]{90,})|-----BEGIN[ A-Z0-9_-]*PRIVATE KEY`)

// liveRules are rules whose hits are treated as live formats regardless of path.
var liveRules = map[string]bool{
	"aws-access-token": true, "AWS": true, "Github": true, "github-pat": true, "github-fine-grained-pat": true,
	"gitlab-pat": true, "Gitlab": false, "gcp-api-key": true, "GoogleGeminiAPIKey": true, "private-key": true, "PrivateKey": true,
}

// isLive reports a credential in a format that is live by construction: path
// heuristics (CTF write-ups, training material) never demote these.
func isLive(s Signals) bool {
	return liveRules[s.Rule] || reStrongValue.MatchString(s.Secret)
}

// Rank scores one location. Higher is more worth a human's time.
func Rank(s Signals) Ranked {
	s.Rule = CanonRule(s.Rule)
	r := Ranked{Class: DetectorClass(s.Rule, s.Scanner, s.Secret)}
	add := func(p float64, reason string) {
		r.Score += p
		r.Reasons = append(r.Reasons, reason)
	}
	switch r.Class {
	case ClassGeneric:
		add(0, "generic rule")
	case ClassKeyword:
		add(2, "keyword detector")
		if keywordAssigned(s) {
			add(1, "keyword assigned")
		}
	default:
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
		add(1, artHeadReason(s.Source))
	}

	var adjs []Adj
	ph := false
	for _, fam := range pathFamilies() {
		for _, a := range fam(s, r.Class) {
			ph = ph || a.Placeholder
			adjs = append(adjs, a)
		}
	}
	// The path family's template and upstream rules depend on whether a
	// placeholder fired: hand it the answer instead of re-running the families.
	s.placeholder = &ph
	adjs = append(adjs, pathAdjs(s, r.Class)...)
	// Placeholder family: keep only the most negative one.
	worst := -1
	for i, a := range adjs {
		if a.Placeholder && (worst < 0 || a.Points < adjs[worst].Points) {
			worst = i
		}
	}
	for i, a := range adjs {
		if a.Placeholder && i != worst {
			continue
		}
		switch {
		case a.Outcome == OutcomeDrop:
			if r.Outcome != OutcomeDrop {
				r.Outcome, r.Why = OutcomeDrop, a.Reason
			}
		case a.Outcome == OutcomeNoise:
			if r.Outcome == "" {
				r.Outcome, r.Why = OutcomeNoise, a.Reason
			}
		}
		if a.Points != 0 || a.Outcome == "" {
			add(a.Points, a.Reason)
		}
	}
	return r
}

// excluded reports whether a location is hidden from the report table.
func excluded(outcome string) bool { return outcome == OutcomeNoise || outcome == OutcomeDrop }

// sortedKeys returns map keys in order (deterministic report output).
func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
