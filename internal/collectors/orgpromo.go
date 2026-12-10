package collectors

import (
	"context"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Org promotion: an org that the company-name search found (search_hit, worth
// nothing on its own) and that owns a repo, neither a fork nor a copy, where a
// real company address committed is the company's (a team or department org, e.g. a SOC
// team's org). Worth Probable, so its public repos become company repos.
const (
	PtsOrgWorkCommits   = engine.Probable
	orgPromoCollector   = "org_promotion"
	featOrgWorkCommits  = "owns_repo_with_company_email_commits"
	orgPromoEvidenceVal = "company-address commits"
)

// OrgPromotion is a finalizer: it promotes search-hit orgs that own repos
// with company-address commits (see PtsOrgWorkCommits).
func OrgPromotion(_ context.Context, env *engine.Env) (int, error) {
	s := env.Store
	orgs, err := s.Entities(KOrg)
	if err != nil {
		return 0, err
	}
	candidates := map[string]store.Entity{}
	for _, o := range orgs {
		if o.Platform != "github" || str(o.Data, "gh_type") != "Organization" || o.Points >= engine.Probable {
			continue
		}
		evs, err := s.Evidence(o.ID)
		if err != nil {
			return 0, err
		}
		hit, done := false, false
		for _, ev := range evs {
			hit = hit || ev.Feature == "search_hit"
			done = done || ev.Feature == featOrgWorkCommits
		}
		if hit && !done {
			candidates[strings.ToLower(o.Key)] = o
		}
	}
	if len(candidates) == 0 {
		return 0, nil
	}
	repos, err := s.Entities(KRepo)
	if err != nil {
		return 0, err
	}
	changed := 0
	copies := &copyChecker{st: s}
	for _, r := range repos {
		owner, _, ok := strings.Cut(strings.ToLower(r.Key), "/")
		o, cand := candidates[owner]
		if !ok || !cand || r.Platform != "github" || boolean(r.Data, "fork") {
			continue
		}
		// A re-upload carries the original's employee commits: it says
		// nothing about who owns the org.
		if c, err := copies.isCopy(r); err != nil || c {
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
			if err := s.AddEvidence(store.Evidence{EntityID: o.ID, Collector: orgPromoCollector, Feature: featOrgWorkCommits,
				Value: orgPromoEvidenceVal, Points: PtsOrgWorkCommits, URL: "https://github.com/" + r.Label}); err != nil {
				return changed, err
			}
			delete(candidates, owner)
			changed++
			break
		}
	}
	return changed, nil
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
