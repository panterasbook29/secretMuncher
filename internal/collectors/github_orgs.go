package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/names"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// GHOrgSearch finds candidate GitHub owners for each name variant: org search plus a
// direct probe of the variant as a login. Candidates get no points here; the
// profile collector decides whether they belong to the company.
type GHOrgSearch struct{}

func (GHOrgSearch) Name() string { return "gh_org_search" }

func (GHOrgSearch) Accepts(_ *engine.Env, e store.Entity) bool { return e.Kind == KVariant }

func (GHOrgSearch) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	q := e.Key
	if strings.Contains(q, " ") {
		q = `"` + q + `"`
	}
	pages := 2
	if boolean(e.Data, "weak") {
		pages = 1
	}
	path := "/search/users?per_page=100&q=" + github.Q(q+" type:org")
	seen := 0
	total := 0
	truncated, err := env.GitHub.Paginate(ctx, path, pages, func(p github.Page) error {
		total = p.Total
		if p.Incomplete {
			out.Gap("variant:"+e.Key, "GitHub search returned incomplete_results (timeout)")
		}
		for _, raw := range p.Items {
			var it struct {
				Login string `json:"login"`
				Type  string `json:"type"`
			}
			if err := json.Unmarshal(raw, &it); err != nil {
				return err
			}
			seen++
			id, err := out.Entity(KOrg, "github", orgKey(it.Login), it.Login, map[string]any{"gh_type": it.Type})
			if err != nil {
				return err
			}
			if err := out.Evidence(id, "search_hit", e.Key, 0, p.URL); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if truncated && total > seen {
		out.Gap("variant:"+e.Key, fmt.Sprintf("org search capped at %d of %d results", seen, total))
	}
	if boolean(e.Data, "slug") {
		login := strings.ReplaceAll(e.Key, " ", "")
		var u struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		}
		r, err := env.GitHub.GetJSON(ctx, "/users/"+url.PathEscape(login), &u)
		switch {
		case errors.Is(err, github.ErrNotFound):
		case err != nil:
			out.Gap("variant:"+e.Key, "direct login probe failed: "+err.Error())
		default:
			id, err := out.Entity(KOrg, "github", orgKey(u.Login), u.Login, map[string]any{"gh_type": u.Type})
			if err != nil {
				return err
			}
			if err := out.Evidence(id, "direct_login_probe", e.Key, 0, r.URL); err != nil {
				return err
			}
		}
	}
	return nil
}

// GHOwnerProfile scores a GitHub owner (org or user acting as the company account)
// from its profile: verified domain, blog and email domains, display name.
type GHOwnerProfile struct{}

func (GHOwnerProfile) Name() string { return "gh_owner_profile" }

func (GHOwnerProfile) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KOrg && e.Platform == "github"
}

type ghProfile struct {
	ID          int64  `json:"id"`
	Login       string `json:"login"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	Company     string `json:"company"`
	Blog        string `json:"blog"`
	Email       string `json:"email"`
	Location    string `json:"location"`
	Bio         string `json:"bio"`
	Description string `json:"description"`
	IsVerified  bool   `json:"is_verified"`
	PublicRepos int    `json:"public_repos"`
	Followers   int    `json:"followers"`
	CreatedAt   string `json:"created_at"`
	HTMLURL     string `json:"html_url"`
}

func (GHOwnerProfile) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	var p ghProfile
	r, err := env.GitHub.GetJSON(ctx, "/users/"+url.PathEscape(e.Key), &p)
	if errors.Is(err, github.ErrNotFound) {
		_, err := out.Entity(KOrg, "github", e.Key, e.Label, map[string]any{"exists": false})
		if err == nil {
			err = out.Evidence(e.ID, "account_not_found", e.Key, -2, "")
		}
		return err
	}
	if err != nil {
		return err
	}
	src := r.URL
	if p.Type == "Organization" {
		r2, err := env.GitHub.GetJSON(ctx, "/orgs/"+url.PathEscape(e.Key), &p)
		if err != nil {
			out.Gap("org:github:"+e.Key, "could not read /orgs profile (verified flag unknown): "+err.Error())
		} else {
			src = r2.URL
		}
	}
	data := map[string]any{
		"exists": true, "gh_type": p.Type, "name": p.Name, "blog": p.Blog, "email": p.Email,
		"location": p.Location, "description": firstNonEmpty(p.Description, p.Bio), "company": p.Company,
		"is_verified": p.IsVerified, "public_repos": p.PublicRepos, "followers": p.Followers,
		"created_at": p.CreatedAt, "url": p.HTMLURL,
	}
	if _, err := out.Entity(KOrg, "github", e.Key, p.Login, data); err != nil {
		return err
	}
	for _, f := range ScoreOwner(env, p) {
		if err := out.Evidence(e.ID, f.Feature, f.Value, f.Points, src); err != nil {
			return err
		}
	}
	return nil
}

// Feature is one scored observation.
type Feature struct {
	Feature string
	Value   string
	Points  float64
}

// PtsPersonalAccount offsets a website link to what is really a person's profile.
const PtsPersonalAccount = -4

// ScoreOwner turns a GitHub profile into attribution features.
func ScoreOwner(env *engine.Env, p ghProfile) []Feature {
	cfg := env.Run.Config
	var fs []Feature
	ownDomains := 0
	for _, v := range []struct{ field, val string }{{"blog", p.Blog}, {"email", p.Email}} {
		if v.val == "" {
			continue
		}
		host := names.Host(v.val)
		if cfg.IsSeedDomain(host) {
			ownDomains++
			if p.IsVerified {
				fs = append(fs, Feature{"verified_domain", names.Registrable(host), PtsVerifiedDomain})
			} else {
				fs = append(fs, Feature{"profile_domain_match", v.field + "=" + v.val, PtsDomainMatch})
			}
		}
	}
	if p.IsVerified && ownDomains == 0 && (p.Blog != "" || p.Email != "") {
		fs = append(fs, Feature{"verified_other_domain", firstNonEmpty(p.Blog, p.Email), PtsVerifiedOther})
	}
	if cfg.Company != "" {
		for _, n := range []string{p.Name, p.Company} {
			if n == "" {
				continue
			}
			if exact, partial := names.Similar(n, cfg.Company); exact {
				fs = append(fs, Feature{"name_exact", n, PtsNameExact})
			} else if partial {
				fs = append(fs, Feature{"name_partial", n, PtsNamePartial})
			}
		}
	}
	login := names.Normalize(p.Login)
	for _, v := range names.CompanyVariants(cfg.Company, cfg.SeedDomains()) {
		if v.Slug && !v.Weak && login == names.Normalize(v.Value) {
			fs = append(fs, Feature{"login_exact", v.Value, PtsLoginExact})
			break
		}
	}
	desc := strings.ToLower(p.Description + " " + p.Bio)
	for _, d := range cfg.SeedDomains() {
		if strings.Contains(desc, d) {
			fs = append(fs, Feature{"description_mentions_domain", d, PtsNamePartial})
			break
		}
	}
	// A user account (not an org) with no domain or name tie is most likely a
	// person, e.g. an employee profile linked from the team page.
	if p.Type == "User" && ownDomains == 0 {
		named := false
		for _, f := range fs {
			if f.Points > 0 && f.Feature != "description_mentions_domain" {
				named = true
			}
		}
		if !named {
			fs = append(fs, Feature{"personal_user_account", p.Login, PtsPersonalAccount})
		}
	}
	return fs
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// GHOwnerRepos lists repos and public members of owners that are at least probable.
type GHOwnerRepos struct{}

func (GHOwnerRepos) Name() string { return "gh_owner_repos" }

func (GHOwnerRepos) Accepts(_ *engine.Env, e store.Entity) bool {
	return e.Kind == KOrg && e.Platform == "github" && e.Points >= engine.Probable && str(e.Data, "gh_type") != ""
}

func (GHOwnerRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	isOrg := str(e.Data, "gh_type") == "Organization"
	path := "/users/" + url.PathEscape(e.Key) + "/repos?type=owner&per_page=100"
	if isOrg {
		path = "/orgs/" + url.PathEscape(e.Key) + "/repos?type=public&per_page=100"
	}
	n := 0
	_, err := env.GitHub.Paginate(ctx, path, 0, func(p github.Page) error {
		for _, raw := range p.Items {
			var r struct {
				FullName      string `json:"full_name"`
				Fork          bool   `json:"fork"`
				Archived      bool   `json:"archived"`
				Size          int    `json:"size"`
				Language      string `json:"language"`
				PushedAt      string `json:"pushed_at"`
				CreatedAt     string `json:"created_at"`
				HasWiki       bool   `json:"has_wiki"`
				HasPages      bool   `json:"has_pages"`
				DefaultBranch string `json:"default_branch"`
				Description   string `json:"description"`
				Stars         int    `json:"stargazers_count"`
				HTMLURL       string `json:"html_url"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			n++
			id, err := out.Entity(KRepo, "github", strings.ToLower(r.FullName), r.FullName, map[string]any{
				"scope": ScopeCompany, "fork": r.Fork, "archived": r.Archived, "size_kb": r.Size, "language": r.Language,
				"pushed_at": r.PushedAt, "created_at": r.CreatedAt, "has_wiki": r.HasWiki, "has_pages": r.HasPages,
				"default_branch": r.DefaultBranch, "description": r.Description, "stars": r.Stars, "url": r.HTMLURL,
			})
			if err != nil {
				return err
			}
			if err := out.Evidence(id, "owned_by", e.Key, e.Points, p.URL); err != nil {
				return err
			}
			if e.Points >= engine.Probable {
				if err := upgradeToCompany(env, out, id); err != nil {
					return err
				}
			}
			if err := out.Edge(e.ID, id, "owns"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	env.Log.Info("github repos", "owner", e.Key, "repos", n)
	if !isOrg {
		return nil
	}
	// Public members: capped, since each one fans out into profiles, repos and clones.
	membersTruncated, err := env.GitHub.Paginate(ctx, "/orgs/"+url.PathEscape(e.Key)+"/public_members?per_page=100", 10, func(p github.Page) error {
		for _, raw := range p.Items {
			var m struct {
				Login string `json:"login"`
			}
			if err := json.Unmarshal(raw, &m); err != nil {
				return err
			}
			id, err := out.Entity(KAccount, "github", orgKey(m.Login), m.Login, nil)
			if err != nil {
				return err
			}
			if err := out.Evidence(id, "public_member_of_org", e.Key, PtsOrgMember, p.URL); err != nil {
				return err
			}
			if err := out.Edge(id, e.ID, "member_of"); err != nil {
				return err
			}
		}
		return nil
	})
	if membersTruncated {
		out.Gap("org:github:"+e.Key, "public member listing capped at 1000")
	}
	return err
}
