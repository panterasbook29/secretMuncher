package collectors

import (
	"fmt"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// authorFeatures are the evidence features that make a company address an
// allowed author of a third-party repo, with the points each puts on the
// repo. Only these authors' commits are scanned there.
var authorFeatures = map[string]float64{
	"employee_commit_with_company_email": PtsEmployeeCommitRepo,
	"artifact_published_by_employee":     0,
}

// authorResetHook, when set by a test, sees every job reset allowAuthor makes.
var authorResetHook func(repoID int64, jobs []string)

// normOrLower normalizes an address, keeping a value NormAddr rejects in
// lower case so it still compares equal to itself.
func normOrLower(s string) string {
	if a, ok := people.NormAddr(s); ok {
		return a
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// allowedAuthors is the set of addresses whose commits are in scope in a
// third-party repo: every value of an authorFeatures evidence row.
func allowedAuthors(st *store.Store, repoID int64) (map[string]bool, error) {
	ev, err := st.Evidence(repoID)
	if err != nil {
		return nil, fmt.Errorf("allowed authors of repo %d: %w", repoID, err)
	}
	allowed := map[string]bool{}
	for _, x := range ev {
		if _, ok := authorFeatures[x.Feature]; ok {
			allowed[normOrLower(x.Value)] = true
		}
	}
	return allowed, nil
}

// allowAuthor is the only way a company address becomes an allowed author of
// a third-party repo. It records the evidence (feature must be one of
// authorFeatures) and the commits (work_shas, at most maxWorkSHAs per call
// with work_shas_capped set above that), then re-queues what the new author
// invalidates:
//   - an authors (G10) mirror built without addr: every mirror job, so the
//     view is rebuilt and rescanned;
//   - a full mirror of a work-email repo: scan_gitleaks, the one scan that
//     filters by author (TruffleHog skips these repos);
//   - a repo skipped as a copy: its mirror jobs, since the new commits may be
//     in no mirrored repo.
//
// No scan is re-queued for an address that was already allowed. It holds scopeMu, as
// CodeMirror does when it decides that a repo is a copy. src (optional) is the
// evidence URL.
func allowAuthor(env *engine.Env, out *engine.Out, repoID int64, addr string, shas []string, feature string, src ...string) error {
	pts, ok := authorFeatures[feature]
	if !ok {
		return fmt.Errorf("allowAuthor: %q is not an author feature", feature)
	}
	a, ok := people.NormAddr(addr)
	if !ok {
		return fmt.Errorf("allowAuthor: %q is not an address", clipKey(addr))
	}
	scopeMu.Lock()
	defer scopeMu.Unlock()
	cur, err := env.Store.Entity(repoID)
	if err != nil {
		return fmt.Errorf("allowAuthor: repo %d: %w", repoID, err)
	}
	if cur.Kind != KRepo {
		return fmt.Errorf("allowAuthor: entity %d is a %s, not a repo", repoID, cur.Kind)
	}
	allowed, err := allowedAuthors(env.Store, repoID)
	if err != nil {
		return err
	}
	url := ""
	if len(src) > 0 {
		url = src[0]
	}
	if err := out.Evidence(repoID, feature, a, pts, url); err != nil {
		return err
	}
	added, err := addWorkSHAs(out, cur, shas)
	if err != nil {
		return err
	}
	var jobs []string
	switch {
	case str(cur.Data, "mirror") == "authors" && !allowed[a] && !inList(cur.Data["mirror_authors"], a):
		// An address already allowed but missing from the view was reset by
		// the call that allowed it. The mirror job has not caught up yet.
		jobs = mirrorJobsFor(cur)
	case str(cur.Data, "mirror") == "full" && !allowed[a] && RepoScope(cur) == ScopeWorkEmail:
		jobs = []string{"scan_gitleaks"}
	case str(cur.Data, "copy_of") != "" && str(cur.Data, "mirror") == "skipped" && added > 0:
		jobs = mirrorJobsFor(cur)
	}
	if len(jobs) == 0 {
		return nil
	}
	if authorResetHook != nil {
		authorResetHook(repoID, jobs)
	}
	return env.Store.ResetJobs(repoID, jobs...)
}

// addWorkSHAs merges new commit SHAs into work_shas, up to maxWorkSHAs per
// call (one address), as commit search always recorded them. Commits past the
// cap set work_shas_capped: the list is incomplete, so CodeMirror never skips
// the repo as a copy. It returns how many were new.
func addWorkSHAs(out *engine.Out, cur store.Entity, shas []string) (int, error) {
	have, _ := cur.Data["work_shas"].(map[string]any)
	add := map[string]any{}
	capped := false
	for _, s := range shas {
		if s == "" || have[s] != nil || add[s] != nil {
			continue
		}
		if len(add) >= maxWorkSHAs {
			capped = true
			continue
		}
		add[s] = true
	}
	if len(add) == 0 && !capped {
		return 0, nil
	}
	data := map[string]any{}
	if len(add) > 0 {
		data["work_shas"] = add
	}
	if capped {
		data["work_shas_capped"] = true
	}
	_, err := out.Entity(KRepo, cur.Platform, cur.Key, "", data)
	return len(add), err
}

// inList reports whether a JSON list of strings holds s.
func inList(v any, s string) bool {
	l, _ := v.([]any)
	for _, x := range l {
		if x, _ := x.(string); normOrLower(x) == s {
			return true
		}
	}
	return false
}
