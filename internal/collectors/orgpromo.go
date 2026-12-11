package collectors

import (
	"context"
	"fmt"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Org promotion: an org that the company-name search found (search_hit, worth
// nothing on its own) and that owns a repo, neither a fork nor a copy, where a
// real company address committed is the company's (a team or department org, e.g. a SOC
// team's org). Worth Probable, so its public repos become company repos.
//
// An org known only because confirmed employees are public members of it
// (employee_public_member, from gh_account_orgs) is a candidate too, but its
// name says nothing about the company. Employees join community, conference
// and CTF orgs and commit there with their work address, so the same repo
// evidence is worth only PtsOrgWorkCommitsMember for such an org. It reaches
// Probable only together with public_members_confirmed_employees (3 or more
// confirmed employees are public members), and never when its profile scores
// below zero (verified for another domain).
const (
	PtsOrgWorkCommits       = engine.Probable
	PtsOrgWorkCommitsMember = 3
	PtsOrgEmployeeMembers   = 3 // public_members_confirmed_employees
	minOrgEmployeeMembers   = 3
	orgPromoCollector       = "org_promotion"
	featOrgWorkCommits      = "owns_repo_with_company_email_commits"
	featOrgEmployeeMembers  = "public_members_confirmed_employees"
	featEmployeeMember      = "employee_public_member"
	orgPromoEvidenceVal     = "company-address commits"
)

// orgCandidate is an org OrgPromotion may promote.
type orgCandidate struct {
	org      store.Entity
	searched bool // search_hit: the company-name search found it
}

// OrgPromotion is a finalizer: it promotes search-hit orgs that own repos
// with company-address commits (see PtsOrgWorkCommits), and scores orgs whose
// public members include confirmed employees.
func OrgPromotion(_ context.Context, env *engine.Env) (int, error) {
	s := env.Store
	orgs, err := s.Entities(KOrg)
	if err != nil {
		return 0, err
	}
	changed := 0
	candidates := map[string]orgCandidate{}
	for _, o := range orgs {
		if o.Platform != "github" || str(o.Data, "gh_type") != "Organization" {
			continue
		}
		evs, err := s.Evidence(o.ID)
		if err != nil {
			return changed, err
		}
		hit, member, done, counted := false, false, false, false
		var members []string
		for _, ev := range evs {
			switch ev.Feature {
			case "search_hit":
				hit = true
			case featEmployeeMember:
				member = true
				members = append(members, ev.Value)
			case featOrgWorkCommits:
				done = true
			case featOrgEmployeeMembers:
				counted = true
			}
		}
		// profile is the org's score without the member hint, so the hint
		// never lifts an org verified for another domain back to zero.
		profile := o.Points
		if counted {
			profile -= PtsOrgEmployeeMembers
		}
		if member && !counted {
			added, err := addEmployeeMembers(env, o, members)
			if err != nil {
				return changed, err
			}
			if added {
				changed++
				o.Points += PtsOrgEmployeeMembers
			}
		}
		if (hit || member) && !done && o.Points < engine.Probable && (hit || profile >= 0) {
			candidates[strings.ToLower(o.Key)] = orgCandidate{org: o, searched: hit}
		}
	}
	if len(candidates) == 0 {
		return changed, nil
	}
	repos, err := s.Entities(KRepo)
	if err != nil {
		return changed, err
	}
	copies := &copyChecker{st: s}
	for _, r := range repos {
		owner, _, ok := strings.Cut(strings.ToLower(r.Key), "/")
		c, cand := candidates[owner]
		if !ok || !cand || r.Platform != "github" || boolean(r.Data, "fork") {
			continue
		}
		// A re-upload carries the original's employee commits: it says
		// nothing about who owns the org.
		if isCopy, err := copies.isCopy(r); err != nil || isCopy {
			if err != nil {
				return changed, err
			}
			continue
		}
		evs, err := s.Evidence(r.ID)
		if err != nil {
			return changed, err
		}
		for _, ev := range evs {
			if ev.Feature != "employee_commit_with_company_email" || !realCompanyAddress(env, ev.Value) {
				continue
			}
			pts := float64(PtsOrgWorkCommits)
			if !c.searched {
				pts = PtsOrgWorkCommitsMember
			}
			if err := s.AddEvidence(store.Evidence{EntityID: c.org.ID, Collector: orgPromoCollector, Feature: featOrgWorkCommits,
				Value: orgPromoEvidenceVal, Points: pts, URL: "https://github.com/" + r.Label}); err != nil {
				return changed, err
			}
			delete(candidates, owner)
			changed++
			break
		}
	}
	return changed, nil
}

// addEmployeeMembers adds public_members_confirmed_employees to an org when
// enough of its public members (employee_public_member values, one login
// each) are accounts confirmed as an employee's (a same_as link). It reports
// whether it added the evidence.
func addEmployeeMembers(env *engine.Env, o store.Entity, logins []string) (bool, error) {
	confirmed := map[string]bool{}
	for _, l := range logins {
		l = orgKey(l)
		if confirmed[l] {
			continue
		}
		id, err := env.Store.Lookup(KAccount, "github", l)
		if err != nil {
			return false, fmt.Errorf("org %s member %s: %w", o.Key, l, err)
		}
		if id == 0 {
			continue
		}
		ps, err := env.Store.Sources(id, "same_as")
		if err != nil {
			return false, fmt.Errorf("org %s member %s: %w", o.Key, l, err)
		}
		if len(ps) > 0 {
			confirmed[l] = true
		}
	}
	if len(confirmed) < minOrgEmployeeMembers {
		return false, nil
	}
	return true, env.Store.AddEvidence(store.Evidence{EntityID: o.ID, Collector: orgPromoCollector, Feature: featOrgEmployeeMembers,
		Value: fmt.Sprintf("%d or more confirmed employees", minOrgEmployeeMembers), Points: PtsOrgEmployeeMembers})
}

// realCompanyAddress: a seed-domain address that is neither generated from the
// email format nor a role mailbox.
func realCompanyAddress(env *engine.Env, addr string) bool {
	if !env.Run.Config.IsSeedDomain(hostOf(addr)) {
		return false
	}
	id, err := env.Store.Lookup(KEmail, "", strings.ToLower(addr))
	if err != nil || id == 0 {
		return false
	}
	e, err := env.Store.Entity(id)
	return err == nil && !boolean(e.Data, "generated") && !boolean(e.Data, "role_address")
}
