// Package gitea is a thin client for the Gitea API v1, which Forgejo
// (Codeberg) and, for the calls used here, Gogs also serve (forges/SPEC.md
// section 2). It returns decoded responses and never builds entities.
package gitea

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/forge"
)

// DefaultBase is Codeberg. The API lives under /api/v1 of any base.
const DefaultBase = "https://codeberg.org"

const apiPath = "/api/v1"

// PageLimit is the page size asked for. Codeberg caps limit at 50
// (max_response_items). A server with a lower cap is handled by the stop rule.
const PageLimit = 50

// Client talks to one Gitea-family instance. It sends no token: nothing used
// here needs one.
type Client struct {
	*forge.Client
}

// New returns a client for base (the instance root, for example https://codeberg.org).
func New(g forge.Getter, base string) (*Client, error) {
	fc, err := forge.New(g, base)
	if err != nil {
		return nil, fmt.Errorf("gitea: %w", err)
	}
	return &Client{fc}, nil
}

func (c *Client) api(path string, q url.Values) string {
	return c.URL(apiPath+path, q)
}

func pageQuery(extra map[string]string) url.Values {
	q := url.Values{"limit": {strconv.Itoa(PageLimit)}, "page": {"1"}}
	for k, v := range extra {
		q.Set(k, v)
	}
	return q
}

// Org runs GET /orgs/{name}. A 404 means no such org, or the name is a user.
func (c *Client) Org(ctx context.Context, name string) (*Org, error) {
	n, err := forge.Segment(name)
	if err != nil {
		return nil, fmt.Errorf("gitea org: %w", err)
	}
	var o Org
	if err := c.GetJSON(ctx, c.api("/orgs/"+n, nil), &o); err != nil {
		return nil, fmt.Errorf("gitea org: %w", err)
	}
	if o.Login() == "" {
		return nil, fmt.Errorf("gitea org: %w: no name", forge.ErrBadResponse)
	}
	return &o, nil
}

// User runs GET /users/{name}.
func (c *Client) User(ctx context.Context, name string) (*User, error) {
	n, err := forge.Segment(name)
	if err != nil {
		return nil, fmt.Errorf("gitea user: %w", err)
	}
	var u User
	if err := c.GetJSON(ctx, c.api("/users/"+n, nil), &u); err != nil {
		return nil, fmt.Errorf("gitea user: %w", err)
	}
	if u.Name() == "" {
		return nil, fmt.Errorf("gitea user: %w: no login", forge.ErrBadResponse)
	}
	return &u, nil
}

// OrgRepos lists an org's repos.
func (c *Client) OrgRepos(ctx context.Context, org string) ([]Repo, forge.Listing, error) {
	return c.ownerRepos(ctx, "/orgs/", org)
}

// UserRepos lists a user's repos. It works for orgs too.
func (c *Client) UserRepos(ctx context.Context, user string) ([]Repo, forge.Listing, error) {
	return c.ownerRepos(ctx, "/users/", user)
}

func (c *Client) ownerRepos(ctx context.Context, prefix, owner string) ([]Repo, forge.Listing, error) {
	n, err := forge.Segment(owner)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitea repos: %w", err)
	}
	return forge.Collect(ctx, c.Client, c.api(prefix+n+"/repos", pageQuery(nil)), arrayPage[Repo], repoKey)
}

// OrgPublicMembers lists an org's public members: a people pivot.
func (c *Client) OrgPublicMembers(ctx context.Context, org string) ([]User, forge.Listing, error) {
	n, err := forge.Segment(org)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitea members: %w", err)
	}
	return forge.Collect(ctx, c.Client, c.api("/orgs/"+n+"/public_members", pageQuery(nil)), arrayPage[User], userKey)
}

// UserFeed lists a user's public activity. performedOnly keeps the actions the
// user did, not those done to their repos by others.
func (c *Client) UserFeed(ctx context.Context, user string, performedOnly bool) ([]Activity, forge.Listing, error) {
	n, err := forge.Segment(user)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitea feed: %w", err)
	}
	q := pageQuery(nil)
	if performedOnly {
		q.Set("only-performed-by", "true")
	}
	return forge.Collect(ctx, c.Client, c.api("/users/"+n+"/activities/feeds", q), arrayPage[Activity], nil)
}

// SearchUsers runs GET /users/search. Orgs are not in the results. Codeberg may
// load-shed search with a plain-text 429 (ErrRateLimited): do not loop on it.
func (c *Client) SearchUsers(ctx context.Context, term string) ([]User, forge.Listing, error) {
	if strings.TrimSpace(term) == "" {
		return nil, forge.Listing{}, fmt.Errorf("gitea user search: %w: empty term", forge.ErrBadName)
	}
	return forge.Collect(ctx, c.Client, c.api("/users/search", pageQuery(map[string]string{"q": term})), envelopePage[User], userKey)
}

// Settings runs GET /settings/api.
func (c *Client) Settings(ctx context.Context) (*APISettings, error) {
	var s APISettings
	if err := c.GetJSON(ctx, c.api("/settings/api", nil), &s); err != nil {
		return nil, fmt.Errorf("gitea settings: %w", err)
	}
	return &s, nil
}

func repoKey(r Repo) bool {
	return strings.Count(r.FullName, "/") == 1 && !strings.HasPrefix(r.FullName, "/") && !strings.HasSuffix(r.FullName, "/")
}
func userKey(u User) bool { return u.Name() != "" }

func arrayPage[T any](p *forge.Page) ([]T, string, error) {
	var items []T
	if err := json.Unmarshal(p.Body, &items); err != nil {
		return nil, "", err
	}
	return items, nextPage(p, len(items)), nil
}

// envelopePage decodes the {"ok":true,"data":[...]} wrapper of search endpoints.
func envelopePage[T any](p *forge.Page) ([]T, string, error) {
	var env struct {
		OK   *bool `json:"ok"`
		Data []T   `json:"data"`
	}
	if err := json.Unmarshal(p.Body, &env); err != nil {
		return nil, "", err
	}
	if env.OK != nil && !*env.OK {
		return nil, "", fmt.Errorf("search answered ok=false")
	}
	return env.Data, nextPage(p, len(env.Data)), nil
}

// nextPage applies the stop rule. With x-total-count it stops once the items
// seen reach the total, which stays right when the server caps limit below
// what we asked. Without it, a short page with no Link rel="next" is the last.
// A page longer than limit with neither header means the server ignores
// paging (Gogs) and sent everything. The next URL is built from the current
// one, so the host cannot change.
func nextPage(p *forge.Page, n int) string {
	if n == 0 {
		return ""
	}
	limit := forge.IntParam(p.URL, "limit", PageLimit)
	if total, err := strconv.Atoi(strings.TrimSpace(p.Header.Get("X-Total-Count"))); err == nil {
		if p.Seen+n >= total {
			return ""
		}
	} else if forge.LinkNext(p.Header) == "" && n != limit {
		return ""
	}
	page := forge.IntParam(p.URL, "page", 1)
	return forge.WithParam(p.URL, "page", strconv.Itoa(page+1))
}
