package collectors

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Match features from shared repositories. They tie a name-matched account to
// a person through code, not names: the account works in the same company
// repos as the person's work address, or owns repos the work address
// committed to. Worth 6, so with a rare name (name_exact 2) one of them
// reaches same_as. When name search marked the name common, each is worth 5,
// so one of them gives only maybe_same_as and both are needed for same_as.
const (
	MSharedRepos         = 6
	sharedReposCollector = "shared_repo_links"
	featContributesWhere = "contributes_where_work_email_committed"
	featOwnsWorkRepo     = "owns_repo_with_work_email_commits"
)

// SharedRepoLinks is a finalizer that runs before ResolveIdentities. For every
// person/account pair with a name_exact match it adds:
//   - contributes_where_work_email_committed: the account contributes to 2 or
//     more company repos where one of the person's real company addresses
//     committed;
//   - owns_repo_with_work_email_commits: a non-fork repo owned by the account
//     has commits from one of the person's real company addresses.
func SharedRepoLinks(_ context.Context, env *engine.Env) (int, error) {
	s := env.Store
	ms, err := s.Matches(0, 0)
	if err != nil {
		return 0, err
	}
	type pair struct{ p, a int64 }
	have := map[pair]map[string]bool{}
	var named []pair
	for _, m := range ms {
		k := pair{m.PersonID, m.AccountID}
		if have[k] == nil {
			have[k] = map[string]bool{}
		}
		if m.Feature == "name_exact" && !have[k]["name_exact"] {
			named = append(named, k)
		}
		have[k][m.Feature] = true
		if m.Feature == "name_exact" && m.Collector == "gh_name_search" && m.Points == MNameCommon {
			have[k]["common_name"] = true
		}
	}
	var idx workRepoIndex
	copies := &copyChecker{st: s}
	changed := 0
	for _, k := range named {
		acct, err := s.Entity(k.a)
		if err != nil {
			return changed, err
		}
		if acct.Platform != "github" || !boolean(acct.Data, "exists") || str(acct.Data, "gh_type") != "User" {
			continue
		}
		emails, err := workEmails(env, k.p)
		if err != nil || len(emails) == 0 {
			continue
		}
		evs, err := s.Evidence(k.a)
		if err != nil {
			return changed, err
		}
		// (a) company repos where both the account and a work address committed.
		var both []string
		for _, ev := range evs {
			if ev.Feature != "contributor_to_company_repo" {
				continue
			}
			for _, em := range emails {
				if commitsTo(em, ev.Value) > 0 {
					both = append(both, ev.Value)
					break
				}
			}
		}
		both = uniq(both)
		pts := float64(MSharedRepos)
		if have[k]["common_name"] {
			pts--
		}
		if len(both) >= 2 && !have[k][featContributesWhere] {
			if err := addShared(s, k.p, k.a, featContributesWhere, strings.Join(both, ","), pts); err != nil {
				return changed, err
			}
			changed++
			_ = s.AddGap(sharedReposCollector, "account:github:"+acct.Key, "linked by shared repos, not by a verified address")
		}
		// (b) repos owned by the account with commits from a work address.
		if have[k][featOwnsWorkRepo] {
			continue
		}
		if idx == nil {
			if idx, err = loadWorkRepos(env); err != nil {
				return changed, err
			}
		}
		owned, err := ownedWorkRepos(env, idx, copies, acct.Key, emails)
		if err != nil {
			return changed, err
		}
		if len(owned) > 0 {
			if err := addShared(s, k.p, k.a, featOwnsWorkRepo, owned[0], pts); err != nil {
				return changed, err
			}
			changed++
			_ = s.AddGap(sharedReposCollector, "account:github:"+acct.Key, "linked by shared repos, not by a verified address")
		}
	}
	return changed, nil
}

func addShared(s *store.Store, p, a int64, feature, value string, pts float64) error {
	return s.AddMatch(store.Match{PersonID: p, AccountID: a, Collector: sharedReposCollector, Feature: feature, Value: value, Points: pts})
}

// workRepoIndex maps a company address to the GitHub repos where it is an
// allowed author (an authorFeatures evidence row from any collector: commit
// search, git_identities, GH Archive, package artifacts), each loaded once.
type workRepoIndex map[string][]store.Entity

func loadWorkRepos(env *engine.Env) (workRepoIndex, error) {
	repos, err := env.Store.Entities(KRepo)
	if err != nil {
		return nil, fmt.Errorf("work repos: %w", err)
	}
	idx := workRepoIndex{}
	for _, r := range repos {
		if r.Platform != "github" {
			continue
		}
		evs, err := env.Store.Evidence(r.ID)
		if err != nil {
			return nil, fmt.Errorf("work repos: evidence of %s: %w", r.Key, err)
		}
		seen := map[string]bool{}
		for _, ev := range evs {
			if _, ok := authorFeatures[ev.Feature]; !ok {
				continue
			}
			addr := normOrLower(ev.Value)
			if !seen[addr] {
				seen[addr] = true
				idx[addr] = append(idx[addr], r)
			}
		}
	}
	return idx, nil
}

// isCopyRepo reports a repo that holds another owner's work: every
// company-address commit recorded for it (work_shas, even a capped list) is
// also in a repo of another owner that outranks it (company over employee
// over everything else). Two repos of the same rank never make each other
// copies. Without recorded commits, CodeMirror's copy_of is used under the
// same rule.
func isCopyRepo(st *store.Store, r store.Entity) (bool, error) {
	c := copyChecker{st: st}
	return c.isCopy(r)
}

// copyChecker answers isCopyRepo for many repos from one index of the
// commits of company and employee repos, built on first use.
type copyChecker struct {
	st  *store.Store
	idx map[string][]copyOrigin // platform NUL sha -> original-scope repos
}

type copyOrigin struct {
	owner, created string
	rank           int
}

func repoRank(e store.Entity) int {
	switch RepoScope(e) {
	case ScopeCompany:
		return 2
	case ScopeEmployee:
		return 1
	}
	return 0
}

func repoOwner(key string) string {
	o, _, _ := strings.Cut(strings.ToLower(key), "/")
	return o
}

func (c *copyChecker) isCopy(r store.Entity) (bool, error) {
	owner, rank, created := repoOwner(r.Key), repoRank(r), str(r.Data, "created_at")
	// Another owner's repo outranks r, or has r's rank and was created
	// earlier on GitHub (an import or re-upload is always newer).
	original := func(o copyOrigin) bool {
		return o.owner != owner && (o.rank > rank || (o.rank == rank && created != "" && o.created != "" && o.created < created))
	}
	shas, _ := r.Data["work_shas"].(map[string]any)
	if len(shas) == 0 {
		for _, k := range strings.Split(str(r.Data, "copy_of"), ", ") {
			if k == "" {
				continue
			}
			id, err := c.st.Lookup(KRepo, r.Platform, strings.ToLower(k))
			if err != nil {
				return false, err
			}
			if id == 0 {
				continue
			}
			o, err := c.st.Entity(id)
			if err != nil {
				return false, err
			}
			if !boolean(o.Data, "fork") && original(copyOrigin{repoOwner(o.Key), str(o.Data, "created_at"), repoRank(o)}) {
				return true, nil
			}
		}
		return false, nil
	}
	if c.idx == nil {
		repos, err := c.st.Entities(KRepo)
		if err != nil {
			return false, err
		}
		c.idx = map[string][]copyOrigin{}
		for _, o := range repos {
			rk, cr := repoRank(o), str(o.Data, "created_at")
			if (rk == 0 && cr == "") || boolean(o.Data, "fork") {
				continue // a fork is never the original of its parent
			}
			os, _ := o.Data["work_shas"].(map[string]any)
			for sha := range os {
				k := o.Platform + "\x00" + sha
				c.idx[k] = append(c.idx[k], copyOrigin{repoOwner(o.Key), cr, rk})
			}
		}
	}
	for sha := range shas {
		found := false
		for _, o := range c.idx[r.Platform+"\x00"+sha] {
			if original(o) {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

// workEmails are the person's real (not guessed) company addresses.
func workEmails(env *engine.Env, person int64) ([]store.Entity, error) {
	ids, err := env.Store.Neighbors(person, "has_email")
	if err != nil {
		return nil, err
	}
	var out []store.Entity
	for _, id := range ids {
		e, err := env.Store.Entity(id)
		if err != nil {
			return nil, err
		}
		if boolean(e.Data, "generated") || boolean(e.Data, "role_address") || !env.Run.Config.IsSeedDomain(hostOf(e.Key)) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// commitsTo is how many commits an address has in a repo (git_authors data).
func commitsTo(email store.Entity, repo string) float64 {
	c, _ := email.Data["commits"].(map[string]any)
	n, _ := c[strings.ToLower(repo)].(float64)
	return n
}

// ownedWorkRepos lists GitHub repos owned by login that have commits from one
// of the addresses (commit search evidence) and are neither forks nor copies:
// a namesake could have forked or re-uploaded the employee's work.
func ownedWorkRepos(env *engine.Env, idx workRepoIndex, copies *copyChecker, login string, emails []store.Entity) ([]string, error) {
	prefix := strings.ToLower(login) + "/"
	var out []string
	for _, e := range emails {
		for _, r := range idx[e.Key] {
			if !strings.HasPrefix(strings.ToLower(r.Key), prefix) {
				continue
			}
			if fork, ok := r.Data["fork"].(bool); !ok || fork {
				continue
			}
			if c, err := copies.isCopy(r); err != nil || c {
				if err != nil {
					return nil, err
				}
				continue
			}
			out = append(out, r.Key)
		}
	}
	return uniq(out), nil
}

func hostOf(addr string) string {
	_, h, _ := strings.Cut(addr, "@")
	return strings.ToLower(h)
}

func uniq(xs []string) []string {
	sort.Strings(xs)
	out := xs[:0]
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}
