// Package bitbucket is a thin Bitbucket Cloud API 2.0 client
// (forges/SPEC.md section 3). Anonymous callers get 60 requests an hour, so
// every listing asks for the largest page and only the fields the specs use.
// It returns decoded responses and never builds entities.
package bitbucket

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/forge"
)

// DefaultBase is the Bitbucket Cloud API host. The API lives under /2.0.
const DefaultBase = "https://api.bitbucket.org"

const (
	apiPath = "/2.0"
	pageLen = "100" // the maximum for repositories
)

// repoFields is the partial-response filter for repo listings. "next" must be
// in it or paging stops after one page.
const repoFields = "next,size,page,pagelen," +
	"values.full_name,values.slug,values.name,values.uuid,values.is_private," +
	"values.parent.full_name,values.size,values.mainbranch.name,values.created_on," +
	"values.updated_on,values.has_wiki,values.links.clone,values.links.html.href," +
	"values.scm,values.description,values.owner.type,values.owner.username,values.owner.uuid"

// Client talks to Bitbucket Cloud. It sends no credentials.
type Client struct {
	*forge.Client
}

// New returns a client for base (normally DefaultBase).
func New(g forge.Getter, base string) (*Client, error) {
	fc, err := forge.New(g, base)
	if err != nil {
		return nil, fmt.Errorf("bitbucket: %w", err)
	}
	return &Client{fc}, nil
}

func (c *Client) api(path string, q url.Values) string {
	return c.URL(apiPath+path, q)
}

// Workspace runs GET /workspaces/{slug}. 404 means absent. There is no
// workspace search, so callers probe slugs.
func (c *Client) Workspace(ctx context.Context, slug string) (*Workspace, error) {
	s, err := forge.Segment(slug)
	if err != nil {
		return nil, fmt.Errorf("bitbucket workspace: %w", err)
	}
	var w Workspace
	if err := c.GetJSON(ctx, c.api("/workspaces/"+s, nil), &w); err != nil {
		return nil, fmt.Errorf("bitbucket workspace: %w", err)
	}
	if w.Slug == "" {
		return nil, fmt.Errorf("bitbucket workspace: %w: no slug", forge.ErrBadResponse)
	}
	return &w, nil
}

// WorkspaceRepos lists a workspace's repos visible to the caller.
func (c *Client) WorkspaceRepos(ctx context.Context, workspace string) ([]Repo, forge.Listing, error) {
	s, err := forge.Segment(workspace)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("bitbucket repos: %w", err)
	}
	q := url.Values{"pagelen": {pageLen}, "fields": {repoFields}}
	return forge.Collect(ctx, c.Client, c.api("/repositories/"+s, q), envelopePage[Repo], repoKey)
}

// Repo runs GET /repositories/{workspace}/{slug}.
func (c *Client) Repo(ctx context.Context, workspace, slug string) (*Repo, error) {
	p, err := forge.Segments(workspace+"/"+slug, 2)
	if err != nil {
		return nil, fmt.Errorf("bitbucket repo: %w", err)
	}
	var r Repo
	if err := c.GetJSON(ctx, c.api("/repositories/"+p, nil), &r); err != nil {
		return nil, fmt.Errorf("bitbucket repo: %w", err)
	}
	if !repoKey(r) {
		return nil, fmt.Errorf("bitbucket repo: %w: no full_name", forge.ErrBadResponse)
	}
	return &r, nil
}

// Forks lists the forks of a repo.
func (c *Client) Forks(ctx context.Context, workspace, slug string) ([]Repo, forge.Listing, error) {
	p, err := forge.Segments(workspace+"/"+slug, 2)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("bitbucket forks: %w", err)
	}
	q := url.Values{"pagelen": {pageLen}, "fields": {repoFields}}
	return forge.Collect(ctx, c.Client, c.api("/repositories/"+p+"/forks", q), envelopePage[Repo], repoKey)
}

// Commits lists commits reachable from rev (a branch, tag or hash). The
// author's raw "Name <email>" and account UUID are the identity signal. The
// mirror is the cheaper source of addresses: use this sparingly.
func (c *Client) Commits(ctx context.Context, workspace, slug, rev string) ([]Commit, forge.Listing, error) {
	p, err := forge.Segments(workspace+"/"+slug, 2)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("bitbucket commits: %w", err)
	}
	r, err := forge.Segment(rev)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("bitbucket commits: %w", err)
	}
	return forge.Collect(ctx, c.Client, c.api("/repositories/"+p+"/commits/"+r, url.Values{"pagelen": {pageLen}}), envelopePage[Commit], commitKey)
}

// User runs GET /users/{id}, where id is a "{uuid}" or an account_id.
// Lookups by nickname give 404 since the 2019 privacy change.
func (c *Client) User(ctx context.Context, id string) (*User, error) {
	s, err := forge.Segment(id)
	if err != nil {
		return nil, fmt.Errorf("bitbucket user: %w", err)
	}
	var u User
	if err := c.GetJSON(ctx, c.api("/users/"+s, nil), &u); err != nil {
		return nil, fmt.Errorf("bitbucket user: %w", err)
	}
	if u.UUID == "" && u.AccountID == "" {
		return nil, fmt.Errorf("bitbucket user: %w: no uuid", forge.ErrBadResponse)
	}
	return &u, nil
}

func repoKey(r Repo) bool {
	ws, slug, ok := strings.Cut(r.FullName, "/")
	return ok && ws != "" && slug != "" && !strings.Contains(slug, "/")
}

func commitKey(c Commit) bool { return c.Hash != "" }

// envelopePage decodes {"values":[...],"next":"..."}. Paging always follows
// next (never computed page numbers) and stops when it is absent or the page
// is empty. Collect refuses a next URL on another origin.
func envelopePage[T any](p *forge.Page) ([]T, string, error) {
	var env struct {
		Values *[]T   `json:"values"`
		Next   string `json:"next"`
	}
	if err := json.Unmarshal(p.Body, &env); err != nil {
		return nil, "", err
	}
	if env.Values == nil {
		return nil, "", fmt.Errorf("no values array")
	}
	if len(*env.Values) == 0 {
		return nil, "", nil
	}
	return *env.Values, env.Next, nil
}
