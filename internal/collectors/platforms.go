package collectors

import (
	"sort"
	"strings"
)

// Traits describe how muncher handles the repos of one platform. Code looks a
// platform up here instead of comparing platform strings, so a new forge is
// one table row.
type Traits struct {
	// PRRefspec fetches pull or merge request heads ("" when the forge
	// advertises none). Only company repos fetch them.
	PRRefspec string
	// PRRefPrefix is where PRRefspec stores the heads. Scanners that clone the
	// mirror see these refs only through aliasRefs.
	PRRefPrefix string
	// CloneURL builds the anonymous clone URL from the entity key when the
	// entity carries no clone_url. nil means the repo has no remote.
	CloneURL func(key string) string
	// WikiURL derives the wiki's clone URL from the repo's clone URL. nil
	// when the platform has no git wiki or its URL is unknown.
	WikiURL func(cloneURL string) string
	// CaseSensitiveKey keeps the key's case (npm: Express and express are
	// different packages). Other keys are stored lower case.
	CaseSensitiveKey bool
	// Synthetic platforms have no remote: muncher builds their git object
	// store from downloaded artifacts and never fetches into it.
	Synthetic bool
	// SelfHosted platforms run on hosts of the assessed company. Their clones
	// need the gitx transport options, and an authentication refusal there
	// means the repo is not public rather than gone.
	SelfHosted bool
}

// wikiDotGit is the GitHub, GitLab and Gitea convention: <repo>.wiki.git.
func wikiDotGit(u string) string { return strings.TrimSuffix(u, ".git") + ".wiki.git" }

func prefixed(base string) func(string) string {
	return func(key string) string { return base + key + ".git" }
}

const (
	pullRefspec   = "+refs/pull/*/head:refs/pull/*/head"
	mrRefspec     = "+refs/merge-requests/*/head:refs/merge-requests/*/head"
	hfPRRefspec   = "+refs/pr/*:refs/pr/*"
	selfhostedPfx = "selfhosted:"
)

// platformTraits is the one table of platforms (CONVENTIONS "Names").
var platformTraits = map[string]Traits{
	"github": {
		PRRefspec: pullRefspec, PRRefPrefix: "refs/pull/",
		// CloneBase, read at call time: tests point it at local fixtures.
		CloneURL: func(key string) string { return CloneBase + key + ".git" },
		WikiURL:  wikiDotGit,
	},
	"gist":   {CloneURL: prefixed("https://gist.github.com/")},
	"gitlab": {PRRefspec: mrRefspec, PRRefPrefix: "refs/merge-requests/", CloneURL: prefixed("https://gitlab.com/"), WikiURL: wikiDotGit},
	"codeberg": {
		PRRefspec: pullRefspec, PRRefPrefix: "refs/pull/",
		CloneURL: prefixed("https://codeberg.org/"), WikiURL: wikiDotGit,
	},
	// Bitbucket Cloud advertises no PR refs (forges 3.7). Its wiki URL is
	// unverified, so no wiki is derived.
	"bitbucket":   {CloneURL: prefixed("https://bitbucket.org/")},
	"huggingface": {PRRefspec: hfPRRefspec, PRRefPrefix: "refs/pr/", CloneURL: hfCloneURL},
	"npm":         {CaseSensitiveKey: true, Synthetic: true},
	"pypi":        {Synthetic: true},
	"gha":         {Synthetic: true},
	"dotgit":      {Synthetic: true, SelfHosted: true},

	selfhostedPfx + "gitlab":  {PRRefspec: mrRefspec, PRRefPrefix: "refs/merge-requests/", CloneURL: prefixed("https://"), SelfHosted: true},
	selfhostedPfx + "gitea":   {PRRefspec: pullRefspec, PRRefPrefix: "refs/pull/", CloneURL: prefixed("https://"), SelfHosted: true},
	selfhostedPfx + "forgejo": {PRRefspec: pullRefspec, PRRefPrefix: "refs/pull/", CloneURL: prefixed("https://"), SelfHosted: true},
	selfhostedPfx + "gogs":    {CloneURL: prefixed("https://"), SelfHosted: true},
	// Listing for these is out of scope in this build (fingerprint only), so
	// they have no clone template yet.
	selfhostedPfx + "bitbucket-dc": {SelfHosted: true},
	selfhostedPfx + "gerrit":       {SelfHosted: true},
	selfhostedPfx + "jenkins":      {CaseSensitiveKey: true, Synthetic: true, SelfHosted: true},
	selfhostedPfx + "sonarqube":    {CaseSensitiveKey: true, Synthetic: true, SelfHosted: true},
	selfhostedPfx + "nexus":        {CaseSensitiveKey: true, Synthetic: true, SelfHosted: true},
	selfhostedPfx + "artifactory":  {CaseSensitiveKey: true, Synthetic: true, SelfHosted: true},
}

// hfCloneURL maps models/<id>, datasets/<id> and spaces/<id> to the Hub's
// clone URLs (models have no prefix there).
func hfCloneURL(key string) string {
	if id, ok := strings.CutPrefix(key, "models/"); ok {
		return "https://huggingface.co/" + id
	}
	return "https://huggingface.co/" + key
}

// PlatformTraits returns the traits of a platform. ok is false for a platform
// muncher does not know, whose zero traits mean: no PR refs, no clone
// template, lower-case key.
func PlatformTraits(platform string) (Traits, bool) {
	t, ok := platformTraits[platform]
	return t, ok
}

// RepoKey normalizes a repo key for storage: lower case unless the platform's
// keys are case-sensitive.
func RepoKey(platform, key string) string {
	if t, _ := PlatformTraits(platform); t.CaseSensitiveKey {
		return key
	}
	return strings.ToLower(key)
}

// prRefPrefixes lists every platform's PR ref prefix plus muncher's own
// recovered-commit refs. aliasRefs uses all of them whatever the repo's
// platform: a prefix a mirror does not hold costs nothing.
func prRefPrefixes() []string {
	set := map[string]bool{recoveredRefPrefix: true}
	for _, t := range platformTraits {
		if t.PRRefPrefix != "" {
			set[t.PRRefPrefix] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
