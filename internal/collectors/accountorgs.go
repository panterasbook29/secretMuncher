package collectors

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func init() { register(GHAccountOrgs{}) }

// Request budget of gh_account_orgs: one request per confirmed employee
// account, counted in the meta table so a rerun continues where the last
// stopped.
const (
	accountOrgsBudgetVar = "MUNCHER_ACCOUNT_ORGS_REQUESTS"
	accountOrgsBudgetKey = "gh_account_orgs_requests"
	accountOrgsDefault   = 500
	accountOrgsPage      = 100
)

// reGitHubLogin is the shape of a GitHub user or org login.
var reGitHubLogin = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9]|-[a-z0-9]){0,38}$`)

// GHAccountOrgs lists the public org memberships of every GitHub account
// confirmed as an employee's (a same_as link from a person). Each org becomes
// a candidate with employee_public_member (0 points): gh_owner_profile scores
// it as usual, and OrgPromotion decides whether it is the company's. Only
// public memberships are visible without the member's own token.
type GHAccountOrgs struct{}

func (GHAccountOrgs) Name() string { return "gh_account_orgs" }

func (GHAccountOrgs) Source() string { return SrcGitHub }

func (GHAccountOrgs) Accepts(env *engine.Env, e store.Entity) bool {
	if e.Kind != KAccount || e.Platform != "github" || !boolean(e.Data, "exists") || str(e.Data, "gh_type") != "User" {
		return false
	}
	ps, err := env.Store.Sources(e.ID, "same_as")
	return err == nil && len(ps) > 0
}

func (GHAccountOrgs) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	budget := fetch.NewBudget(env.Store, accountOrgsBudgetKey, int64(envInt(accountOrgsBudgetVar, accountOrgsDefault)), accountOrgsBudgetVar)
	if err := budget.Take(1); err != nil {
		return err
	}
	var orgs []struct {
		Login string `json:"login"`
	}
	path := "/users/" + url.PathEscape(e.Key) + "/orgs?per_page=" + fmt.Sprint(accountOrgsPage)
	r, err := env.GitHub.GetJSON(ctx, path, &orgs)
	if errors.Is(err, github.ErrNotFound) {
		out.Gap("account:github:"+e.Key, "org memberships not read: the account no longer exists")
		return nil
	}
	if err != nil {
		return fmt.Errorf("org memberships of %s: %w", e.Key, err)
	}
	src := ""
	if r != nil {
		src = r.URL
	}
	if len(orgs) >= accountOrgsPage {
		out.Gap("account:github:"+e.Key, fmt.Sprintf("org memberships: read the first %d public orgs only", accountOrgsPage))
	}
	for _, o := range orgs {
		login := orgKey(o.Login)
		if !reGitHubLogin.MatchString(login) {
			continue
		}
		id, err := out.Entity(KOrg, "github", login, o.Login, map[string]any{"gh_type": "Organization"})
		if err != nil {
			return err
		}
		if err := out.Evidence(id, featEmployeeMember, e.Key, 0, src); err != nil {
			return err
		}
		if err := out.Edge(e.ID, id, "member_of"); err != nil {
			return err
		}
	}
	return nil
}
