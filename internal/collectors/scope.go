package collectors

import (
	"sort"
	"strings"
	"sync"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Repo scopes: why a repository is collected. Only company repos carry
// affiliation points; the others are in scope because of who wrote them.
const (
	ScopeCompany   = "company"            // owned by a company org or account
	ScopeEmployee  = "employee"           // owned by an employee's personal account
	ScopeWorkEmail = "work_email_commits" // someone committed to it with a company address
	ScopeGist      = "gist"               // an employee's gist
	ScopeWiki      = "wiki"               // wiki of a company repo
	ScopeMention   = "mentions_domain"    // code search hit only, not cloned
)

// RepoScope returns the collection scope of a repo entity ("" = out of scope).
func RepoScope(e store.Entity) string {
	if e.Kind != KRepo {
		return ""
	}
	if s := str(e.Data, "scope"); s != "" && s != ScopeCompany {
		return s
	}
	if e.Platform == "github" && e.Points >= engine.Probable {
		return ScopeCompany
	}
	return str(e.Data, "scope")
}

// setScope records why a repo is collected, never overriding a stronger scope
// (a company repo stays company even if an employee also committed to it).
func setScope(env *engine.Env, out *engine.Out, id int64, scope string) error {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	cur, err := env.Store.Entity(id)
	if err != nil {
		return err
	}
	if have := RepoScope(cur); have != "" && have != ScopeMention && have != ScopeWorkEmail {
		return nil
	}
	if RepoScope(cur) == ScopeWorkEmail && scope == ScopeMention {
		return nil
	}
	if _, err = out.Entity(KRepo, cur.Platform, cur.Key, "", map[string]any{"scope": scope}); err != nil {
		return err
	}
	return rescope(env, out, cur, scope)
}

// scopeMu makes the read-compare-write in setScope and upgradeToCompany atomic.
var scopeMu sync.Mutex

// mirrorJobsFor returns the jobs that depend on how a repo was scoped when
// mirrored, and that must run again when its mirror changes. A synthetic
// artifact repo is built by artifact_mirror, and its commits are not people's
// commits, so git_identities never reads it.
func mirrorJobsFor(e store.Entity) []string {
	if str(e.Data, "artifact") != "" {
		return []string{"artifact_mirror", "scan_gitleaks", "scan_trufflehog", "scan_kingfisher"}
	}
	// forcepush_recover fetched commits into the mirror directory. A rebuilt
	// mirror has lost them.
	return []string{"code_mirror", "scan_gitleaks", "scan_trufflehog", "scan_kingfisher", "git_identities", "forcepush_recover"}
}

// upgradeToCompany is called when a repo turns out to be company owned. If it
// was already mirrored under a weaker scope (found first by commit search or
// as an employee repo), it is mirrored and scanned again: company repos also
// get PR heads, recovered history, the wiki and TruffleHog.
func upgradeToCompany(env *engine.Env, out *engine.Out, id int64) error {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	cur, err := env.Store.Entity(id)
	if err != nil {
		return err
	}
	return rescope(env, out, cur, ScopeCompany)
}

// rescope re-queues the mirror and scans of a repo that was already mirrored
// (or skipped) under a different scope. A mirror still running notices the
// change itself when it saves (see CodeMirror). The caller holds scopeMu.
func rescope(env *engine.Env, out *engine.Out, cur store.Entity, scope string) error {
	if ms := str(cur.Data, "mirrored_scope"); ms == "" || ms == scope {
		return nil
	}
	if _, err := out.Entity(KRepo, cur.Platform, cur.Key, "", map[string]any{"mirror": "stale"}); err != nil {
		return err
	}
	return env.Store.ResetJobs(cur.ID, mirrorJobsFor(cur)...)
}

// workCopyOf returns the repos that make mirroring e (a work_email repo)
// redundant: for every company-address commit commit search found in e (data
// work_shas), another repo that commit search also found it in and that is
// already mirrored: in full, or as an authors mirror that no cap cut short
// (it holds and scanned every commit by the addresses behind its work_shas).
// "" when a commit is in no mirrored repo, when the
// recorded commits were capped (work_shas_capped), or when none were recorded
// (older runs). Only finished mirrors count: one that is pending may still
// fail, and then nothing would hold the commit.
func workCopyOf(st *store.Store, e store.Entity) (string, error) {
	shas, _ := e.Data["work_shas"].(map[string]any)
	if len(shas) == 0 || boolean(e.Data, "work_shas_capped") {
		return "", nil
	}
	repos, err := st.Entities(KRepo)
	if err != nil {
		return "", err
	}
	var full []store.Entity
	for _, r := range repos {
		if r.ID != e.ID && holdsAllWork(r.Data) && !boolean(r.Data, "private") && r.Data["exists"] != false {
			if rs, _ := r.Data["work_shas"].(map[string]any); len(rs) > 0 {
				full = append(full, r)
			}
		}
	}
	sort.Slice(full, func(a, b int) bool { return full[a].ID < full[b].ID })
	by := map[string]bool{}
	for sha := range shas {
		found := ""
		for _, r := range full {
			if rs, _ := r.Data["work_shas"].(map[string]any); rs[sha] != nil {
				found = r.Key
				break
			}
		}
		if found == "" {
			return "", nil // a commit no mirrored repo holds
		}
		by[found] = true
	}
	return strings.Join(sortedSet(by), ", "), nil
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// requeueCopies re-queues the mirror jobs of repos skipped as copies of key,
// once key itself is no longer mirrored (e.g. a re-mirror after a scope change
// was skipped).
func requeueCopies(st *store.Store, key string) error {
	repos, err := st.Entities(KRepo)
	if err != nil {
		return err
	}
	for _, r := range repos {
		for _, k := range strings.Split(str(r.Data, "copy_of"), ", ") {
			if k == key && str(r.Data, "mirror") == "skipped" {
				if err := st.ResetJobs(r.ID, mirrorJobsFor(r)...); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}
