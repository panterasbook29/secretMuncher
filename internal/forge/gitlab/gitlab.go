// Package gitlab is a thin GitLab REST v4 client for gitlab.com and
// self-managed instances (forges/SPEC.md section 1). It returns decoded
// responses and never builds entities.
package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/forge"
)

// DefaultBase is gitlab.com. The API lives under /api/v4 of any base.
const DefaultBase = "https://gitlab.com"

const (
	apiPath = "/api/v4"
	perPage = "100" // the documented maximum
)

// Client talks to one GitLab instance.
type Client struct {
	*forge.Client
}

// New returns a client for base (the instance root, for example
// https://gitlab.com). A non-empty token is sent as "Authorization: Bearer",
// never as PRIVATE-TOKEN: Go drops Authorization on a cross-host redirect but
// forwards custom headers (REVIEW.md G3.3).
func New(g forge.Getter, base, token string) (*Client, error) {
	fc, err := forge.New(g, base)
	if err != nil {
		return nil, fmt.Errorf("gitlab: %w", err)
	}
	if token != "" {
		fc.SetAuth("Authorization", "Bearer "+token)
	}
	return &Client{fc}, nil
}

func (c *Client) api(path string, q url.Values) string {
	return c.URL(apiPath+path, q)
}

// projectID escapes a numeric id or a full path (group/sub/project) for use as
// the :id path parameter, so "/" is sent as %2F.
func projectID(idOrPath string) (string, error) {
	if _, err := strconv.ParseUint(idOrPath, 10, 64); err == nil {
		return idOrPath, nil
	}
	return forge.Path(idOrPath)
}

func listQuery(extra map[string]string) url.Values {
	q := url.Values{"per_page": {perPage}}
	for k, v := range extra {
		q.Set(k, v)
	}
	return q
}

// SearchGroups runs GET /groups?search=. topLevelOnly matches top-level
// groups only, which keeps broad terms from timing out (a 500 on gitlab.com).
func (c *Client) SearchGroups(ctx context.Context, term string, topLevelOnly bool) ([]Group, forge.Listing, error) {
	if strings.TrimSpace(term) == "" {
		return nil, forge.Listing{}, fmt.Errorf("gitlab: %w: empty search term", forge.ErrBadName)
	}
	q := listQuery(map[string]string{"search": term})
	if topLevelOnly {
		q.Set("top_level_only", "true")
	}
	return forge.Collect(ctx, c.Client, c.api("/groups", q), pageOf[Group], groupKey)
}

// Group runs GET /groups/:id with with_projects=false (the default embeds up
// to 100 projects).
func (c *Client) Group(ctx context.Context, idOrPath string) (*Group, error) {
	id, err := projectID(idOrPath)
	if err != nil {
		return nil, fmt.Errorf("gitlab group: %w", err)
	}
	var g Group
	if err := c.GetJSON(ctx, c.api("/groups/"+id, url.Values{"with_projects": {"false"}}), &g); err != nil {
		return nil, fmt.Errorf("gitlab group: %w", err)
	}
	if g.FullPath == "" {
		return nil, fmt.Errorf("gitlab group: %w: no full_path", forge.ErrBadResponse)
	}
	return &g, nil
}

// GroupProjects lists a group's projects including subgroups. Shared projects
// from other namespaces are left out (with_shared=false). Offset pagination,
// because keyset is behind a feature flag on this endpoint.
func (c *Client) GroupProjects(ctx context.Context, idOrPath string) ([]Project, forge.Listing, error) {
	id, err := projectID(idOrPath)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitlab group projects: %w", err)
	}
	q := listQuery(map[string]string{"include_subgroups": "true", "with_shared": "false", "order_by": "id", "sort": "asc"})
	return forge.Collect(ctx, c.Client, c.api("/groups/"+id+"/projects", q), pageOf[Project], projectKey)
}

// Project runs GET /projects/:id, the only call that returns forked_from_project.
func (c *Client) Project(ctx context.Context, idOrPath string) (*Project, error) {
	id, err := projectID(idOrPath)
	if err != nil {
		return nil, fmt.Errorf("gitlab project: %w", err)
	}
	var p Project
	if err := c.GetJSON(ctx, c.api("/projects/"+id, nil), &p); err != nil {
		return nil, fmt.Errorf("gitlab project: %w", err)
	}
	if p.PathWithNamespace == "" {
		return nil, fmt.Errorf("gitlab project: %w: no path_with_namespace", forge.ErrBadResponse)
	}
	return &p, nil
}

// Forks lists the forks of a project. Like every list endpoint it omits
// forked_from_project, so ForkKnown stays false on the rows: the parent is the
// project asked about.
func (c *Client) Forks(ctx context.Context, idOrPath string) ([]Project, forge.Listing, error) {
	id, err := projectID(idOrPath)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitlab forks: %w", err)
	}
	q := listQuery(map[string]string{"order_by": "id", "sort": "asc"})
	return forge.Collect(ctx, c.Client, c.api("/projects/"+id+"/forks", q), pageOf[Project], projectKey)
}

// UserByUsername runs GET /users?username= (anonymous on gitlab.com). An
// empty result, or a row for another name, is ErrNotFound.
func (c *Client) UserByUsername(ctx context.Context, username string) (*User, error) {
	if strings.TrimSpace(username) == "" {
		return nil, fmt.Errorf("gitlab user: %w: empty username", forge.ErrBadName)
	}
	var list []User
	if err := c.GetJSON(ctx, c.api("/users", url.Values{"username": {username}}), &list); err != nil {
		return nil, fmt.Errorf("gitlab user: %w", err)
	}
	for i := range list {
		if strings.EqualFold(list[i].Username, username) {
			return &list[i], nil
		}
	}
	return nil, fmt.Errorf("gitlab user %s: %w", username, forge.ErrNotFound)
}

// User runs GET /users/:id. gitlab.com answers 403 (ErrAuth) without a token.
func (c *Client) User(ctx context.Context, id int64) (*UserDetail, error) {
	var u UserDetail
	if err := c.GetJSON(ctx, c.api("/users/"+strconv.FormatInt(id, 10), nil), &u); err != nil {
		return nil, fmt.Errorf("gitlab user %d: %w", id, err)
	}
	return &u, nil
}

// UserProjects lists the personal namespace of a user (id or username). A
// private profile gives an empty list (DOC).
func (c *Client) UserProjects(ctx context.Context, idOrUsername string) ([]Project, forge.Listing, error) {
	return c.userList(ctx, idOrUsername, "/projects")
}

// ContributedProjects lists projects the user contributed to, group projects
// included: a pivot from an employee to company groups.
func (c *Client) ContributedProjects(ctx context.Context, idOrUsername string) ([]Project, forge.Listing, error) {
	return c.userList(ctx, idOrUsername, "/contributed_projects")
}

func (c *Client) userList(ctx context.Context, idOrUsername, sub string) ([]Project, forge.Listing, error) {
	u, err := forge.Segment(idOrUsername)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitlab user projects: %w", err)
	}
	q := listQuery(map[string]string{"order_by": "id", "sort": "asc"})
	return forge.Collect(ctx, c.Client, c.api("/users/"+u+sub, q), pageOf[Project], projectKey)
}

// UserEvents lists a user's recent public events.
func (c *Client) UserEvents(ctx context.Context, idOrUsername string) ([]Event, forge.Listing, error) {
	u, err := forge.Segment(idOrUsername)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitlab user events: %w", err)
	}
	return forge.Collect(ctx, c.Client, c.api("/users/"+u+"/events", listQuery(nil)), pageOf[Event], nil)
}

// ProjectSnippets lists a project's snippets. gitlab.com answers 403
// anonymously. There is no endpoint that lists another user's snippets.
func (c *Client) ProjectSnippets(ctx context.Context, idOrPath string) ([]Snippet, forge.Listing, error) {
	id, err := projectID(idOrPath)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("gitlab snippets: %w", err)
	}
	return forge.Collect(ctx, c.Client, c.api("/projects/"+id+"/snippets", listQuery(nil)), pageOf[Snippet], snippetKey)
}

// PublicSnippets lists the instance-wide public snippet feed. It needs a token
// on gitlab.com (401 anonymously) and cannot be filtered by author.
func (c *Client) PublicSnippets(ctx context.Context) ([]Snippet, forge.Listing, error) {
	return forge.Collect(ctx, c.Client, c.api("/snippets/public", listQuery(nil)), pageOf[Snippet], snippetKey)
}

func groupKey(g Group) bool     { return g.FullPath != "" }
func projectKey(p Project) bool { return p.PathWithNamespace != "" }
func snippetKey(s Snippet) bool { return s.ID != 0 }
func decodeList[T any](b []byte) ([]T, error) {
	var out []T
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// pageOf decodes a JSON array page and finds the next page. Offset paging is
// followed through x-next-page, rebuilt on the current URL so the host cannot
// change. Keyset paging only has Link rel="next", which Collect checks.
func pageOf[T any](p *forge.Page) ([]T, string, error) {
	items, err := decodeList[T](p.Body)
	if err != nil || len(items) == 0 {
		return items, "", err
	}
	return items, nextPage(p), nil
}

// An x-next-page header that is present but empty marks the last offset page,
// whatever the Link header says. A value that is not a page number after the
// current one is not trusted, so a server cannot steer the walk back. The
// listing may be incomplete then, and the caller has to hear about it: the
// current URL is handed back, which Collect refuses as a loop and reports as
// a truncated listing.
func nextPage(p *forge.Page) string {
	vals := p.Header.Values("X-Next-Page")
	if len(vals) == 0 {
		return forge.LinkNext(p.Header)
	}
	v := strings.TrimSpace(vals[0])
	if v == "" {
		return ""
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= forge.IntParam(p.URL, "page", 1) {
		return p.URL.String()
	}
	return forge.WithParam(p.URL, "page", strconv.Itoa(n))
}
