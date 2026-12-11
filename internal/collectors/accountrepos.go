package collectors

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// employeeAccount is a personal GitHub account worth collecting: probable or
// better affiliation (linked to an employee, org member, or commits with a
// company address) and a user, not an org.
func employeeAccount(e store.Entity) bool {
	return e.Kind == KAccount && e.Platform == "github" && e.Points >= engine.Probable &&
		boolean(e.Data, "exists") && str(e.Data, "gh_type") == "User"
}

// GHAccountRepos lists the public repos and gists of employee accounts.
type GHAccountRepos struct{}

func (GHAccountRepos) Name() string { return "gh_account_repos" }

func (GHAccountRepos) Accepts(_ *engine.Env, e store.Entity) bool { return employeeAccount(e) }

func (GHAccountRepos) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	login := url.PathEscape(e.Key)
	truncated, err := env.GitHub.Paginate(ctx, "/users/"+login+"/repos?type=owner&per_page=100", 10, func(p github.Page) error {
		for _, raw := range p.Items {
			var r struct {
				FullName      string `json:"full_name"`
				Fork          bool   `json:"fork"`
				Archived      bool   `json:"archived"`
				Size          int    `json:"size"`
				Language      string `json:"language"`
				PushedAt      string `json:"pushed_at"`
				DefaultBranch string `json:"default_branch"`
				Description   string `json:"description"`
				HTMLURL       string `json:"html_url"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			id, err := out.Entity(KRepo, "github", strings.ToLower(r.FullName), r.FullName, map[string]any{
				"fork": r.Fork, "archived": r.Archived, "size_kb": r.Size, "language": r.Language,
				"pushed_at": r.PushedAt, "default_branch": r.DefaultBranch, "description": r.Description, "url": r.HTMLURL,
			})
			if err != nil {
				return err
			}
			if err := setScope(env, out, id, ScopeEmployee); err != nil {
				return err
			}
			if err := out.Evidence(id, "owned_by_employee_account", e.Key, 0, p.URL); err != nil {
				return err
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
	if truncated {
		out.Gap("account:github:"+e.Key, "repo listing capped at 1000")
	}
	truncated, err = env.GitHub.Paginate(ctx, "/users/"+login+"/gists?per_page=100", 10, func(p github.Page) error {
		for _, raw := range p.Items {
			var g struct {
				ID          string                     `json:"id"`
				PullURL     string                     `json:"git_pull_url"`
				Description string                     `json:"description"`
				UpdatedAt   string                     `json:"updated_at"`
				HTMLURL     string                     `json:"html_url"`
				Files       map[string]json.RawMessage `json:"files"`
			}
			if err := json.Unmarshal(raw, &g); err != nil {
				return err
			}
			if g.ID == "" || g.PullURL == "" {
				continue
			}
			label := e.Key + "/" + g.ID
			if g.Description != "" {
				label += " (" + clipText(g.Description, 60) + ")"
			}
			id, err := out.Entity(KRepo, "gist", g.ID, label, map[string]any{
				"scope": ScopeGist, "clone_url": g.PullURL, "pushed_at": g.UpdatedAt, "url": g.HTMLURL,
				"files": len(g.Files), "owner": e.Key,
			})
			if err != nil {
				return err
			}
			if err := out.Edge(e.ID, id, "owns"); err != nil {
				return err
			}
		}
		return nil
	})
	if truncated {
		out.Gap("account:github:"+e.Key, "gist listing capped at 1000")
	}
	return err
}

func clipText(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}
