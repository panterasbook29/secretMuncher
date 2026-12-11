// Package hf is a thin Hugging Face Hub API client (forges/SPEC.md section 4).
// It returns decoded responses and never builds entities.
//
// Hugging Face answers 401 "Invalid username or password." for a repo that does
// not exist or is private, so a 401 is ErrNotFound here, not ErrAuth. The
// exceptions are a token the server rejects, and org members, where 401 and
// 403 mean the list is not public.
package hf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/forge"
)

// DefaultBase is the Hub. The API lives under /api.
const DefaultBase = "https://huggingface.co"

const (
	apiPath   = "/api"
	listLimit = 1000 // the real maximum is UNVERIFIED, so ask for 1000 and follow Link
)

// Model list fields asked through expand[] (the valid values come from the
// 400 message in samples/hf_400_expand.json). siblings is left out on
// purpose: on a 1000-row page it can blow the body cap, and nothing uses it.
var modelExpand = []string{"author", "sha", "lastModified", "createdAt", "private", "gated", "disabled"}

// Space list fields. The space expand[] values are UNVERIFIED, so a 400 falls
// back to the default fields (which lack sha and lastModified).
var spaceExpand = []string{"author", "sha", "lastModified", "createdAt", "private", "gated", "disabled", "sdk"}

// Client talks to the Hub.
type Client struct {
	*forge.Client
}

// New returns a client for base (normally DefaultBase). A non-empty token is
// sent as "Authorization: Bearer" and only to the base host.
func New(g forge.Getter, base, token string) (*Client, error) {
	fc, err := forge.New(g, base)
	if err != nil {
		return nil, fmt.Errorf("hf: %w", err)
	}
	if token != "" {
		fc.SetAuth("Authorization", "Bearer "+token)
	}
	authed := token != ""
	fc.Classify = func(r *fetch.Response) *forge.Error { return classify(r, authed) }
	return &Client{fc}, nil
}

// classify applies the Hub's rules on top of the forge default. X-Error-Code
// values other than GatedRepo and the *NotFound family are UNVERIFIED.
func classify(r *fetch.Response, authed bool) *forge.Error {
	e := forge.DefaultClassify(r)
	code := r.Header.Get("X-Error-Code")
	msg := strings.ToLower(e.Message + " " + r.Header.Get("X-Error-Message"))
	switch {
	case code == "GatedRepo" || (r.Status == 403 && strings.Contains(msg, "gated")):
		e.Kind = forge.ErrGated
	case code == "RepoNotFound" || code == "EntryNotFound" || code == "RevisionNotFound":
		e.Kind = forge.ErrNotFound
	case r.Status == 401 && authed && (strings.Contains(msg, "credential") || strings.Contains(msg, "token")):
		e.Kind = forge.ErrAuth
	case r.Status == 401:
		e.Kind = forge.ErrNotFound
	}
	return e
}

func (c *Client) api(path string, q url.Values) string {
	return c.URL(apiPath+path, q)
}

func repoPath(kind Kind, id string) (string, error) {
	if !kind.Valid() {
		return "", fmt.Errorf("%w: repo kind %q", forge.ErrBadName, kind)
	}
	p, err := forge.Segments(id, 2)
	if err != nil {
		return "", err
	}
	return "/" + string(kind) + "/" + p, nil
}

// OrgOverview runs GET /api/organizations/{name}/overview. 404 means absent.
func (c *Client) OrgOverview(ctx context.Context, name string) (*OrgOverview, error) {
	n, err := forge.Segment(name)
	if err != nil {
		return nil, fmt.Errorf("hf org: %w", err)
	}
	var o OrgOverview
	if err := c.GetJSON(ctx, c.api("/organizations/"+n+"/overview", nil), &o); err != nil {
		return nil, fmt.Errorf("hf org: %w", err)
	}
	if o.Name == "" {
		return nil, fmt.Errorf("hf org: %w: no name", forge.ErrBadResponse)
	}
	return &o, nil
}

// UserOverview runs GET /api/users/{name}/overview. An org name gives 404.
func (c *Client) UserOverview(ctx context.Context, name string) (*UserOverview, error) {
	n, err := forge.Segment(name)
	if err != nil {
		return nil, fmt.Errorf("hf user: %w", err)
	}
	var u UserOverview
	if err := c.GetJSON(ctx, c.api("/users/"+n+"/overview", nil), &u); err != nil {
		return nil, fmt.Errorf("hf user: %w", err)
	}
	if u.User == "" {
		return nil, fmt.Errorf("hf user: %w: no user", forge.ErrBadResponse)
	}
	return &u, nil
}

// OrgSocials runs GET /api/organizations/{name}/socials. A "github" handle
// ties the org to a GitHub org.
func (c *Client) OrgSocials(ctx context.Context, name string) (*Socials, error) {
	return c.socials(ctx, "/organizations/", name)
}

// UserSocials runs GET /api/users/{name}/socials.
func (c *Client) UserSocials(ctx context.Context, name string) (*Socials, error) {
	return c.socials(ctx, "/users/", name)
}

func (c *Client) socials(ctx context.Context, prefix, name string) (*Socials, error) {
	n, err := forge.Segment(name)
	if err != nil {
		return nil, fmt.Errorf("hf socials: %w", err)
	}
	var s Socials
	if err := c.GetJSON(ctx, c.api(prefix+n+"/socials", nil), &s); err != nil {
		return nil, fmt.Errorf("hf socials: %w", err)
	}
	return &s, nil
}

// SearchOrgs runs GET /api/quicksearch?type=org (undocumented, verified).
func (c *Client) SearchOrgs(ctx context.Context, term string, limit int) ([]OrgHit, error) {
	if strings.TrimSpace(term) == "" {
		return nil, fmt.Errorf("hf search: %w: empty term", forge.ErrBadName)
	}
	if limit <= 0 {
		limit = 20
	}
	var res struct {
		Orgs []OrgHit `json:"orgs"`
	}
	q := url.Values{"q": {term}, "type": {"org"}, "limit": {itoa(limit)}}
	if err := c.GetJSON(ctx, c.api("/quicksearch", q), &res); err != nil {
		return nil, fmt.Errorf("hf search: %w", err)
	}
	out := res.Orgs[:0]
	for _, o := range res.Orgs {
		if o.Name != "" {
			out = append(out, o)
		}
	}
	return out, nil
}

// OrgMembers lists an org's members. A 401 or 403 is ErrAuth: the list is not
// public (UNVERIFIED which of the two the Hub sends).
func (c *Client) OrgMembers(ctx context.Context, org string) ([]Member, forge.Listing, error) {
	n, err := forge.Segment(org)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("hf members: %w", err)
	}
	q := url.Values{"limit": {itoa(listLimit)}} // the endpoint's minimum is 10
	out, l, err := forge.Collect(ctx, c.Client, c.api("/organizations/"+n+"/members", q), linkPage[Member], func(m Member) bool { return m.User != "" })
	if s := forge.StatusOf(err); s == 401 || s == 403 {
		err = forge.WithKind(err, forge.ErrAuth)
	}
	if err != nil {
		err = fmt.Errorf("hf members: %w", err)
	}
	return out, l, err
}

// Repos lists the models, datasets or spaces of an author (user or org).
func (c *Client) Repos(ctx context.Context, kind Kind, author string) ([]Repo, forge.Listing, error) {
	if !kind.Valid() {
		return nil, forge.Listing{}, fmt.Errorf("hf repos: %w: repo kind %q", forge.ErrBadName, kind)
	}
	if err := checkAuthor(author); err != nil {
		return nil, forge.Listing{}, fmt.Errorf("hf repos: %w", err)
	}
	q := url.Values{"author": {author}, "limit": {itoa(listLimit)}}
	switch kind {
	case Models:
		q["expand[]"] = modelExpand
	case Spaces:
		q["expand[]"] = spaceExpand
	}
	out, l, err := c.repos(ctx, kind, q)
	if kind == Spaces && l.Pages == 0 && forge.StatusOf(err) == 400 {
		q.Del("expand[]")
		out, l, err = c.repos(ctx, kind, q)
	}
	if err != nil {
		err = fmt.Errorf("hf %s: %w", kind, err)
	}
	return out, l, err
}

func (c *Client) repos(ctx context.Context, kind Kind, q url.Values) ([]Repo, forge.Listing, error) {
	page := func(p *forge.Page) ([]Repo, string, error) {
		items, next, err := linkPage[Repo](p)
		for i := range items {
			items[i].Kind = kind
		}
		return items, next, err
	}
	return forge.Collect(ctx, c.Client, c.api("/"+string(kind), q), page, repoKey)
}

// checkAuthor refuses names that cannot be a Hub namespace, so a query
// parameter cannot widen the listing.
func checkAuthor(a string) error {
	if strings.TrimSpace(a) == "" || strings.ContainsAny(a, "/?#&") {
		return fmt.Errorf("%w: author %q", forge.ErrBadName, a)
	}
	_, err := forge.Segment(a)
	return err
}

// Repo runs GET /api/{kind}/{id}. A missing or private repo is ErrNotFound.
// A gated repo still answers here: check Gated, since git, raw and resolve
// then need a token with access.
func (c *Client) Repo(ctx context.Context, kind Kind, id string) (*Repo, error) {
	return c.repo(ctx, kind, id, nil)
}

// RepoFiles is Repo with ?blobs=true, which adds size, blob id and LFS details
// to every sibling. It is a separate call because a repo with many files can
// exceed the body cap, and Repo must still answer for those.
func (c *Client) RepoFiles(ctx context.Context, kind Kind, id string) (*Repo, error) {
	return c.repo(ctx, kind, id, url.Values{"blobs": {"true"}})
}

func (c *Client) repo(ctx context.Context, kind Kind, id string, q url.Values) (*Repo, error) {
	p, err := repoPath(kind, id)
	if err != nil {
		return nil, fmt.Errorf("hf repo: %w", err)
	}
	var r Repo
	if err := c.GetJSON(ctx, c.api(p, q), &r); err != nil {
		return nil, fmt.Errorf("hf repo: %w", err)
	}
	r.Kind = kind
	if !repoKey(r) {
		return nil, fmt.Errorf("hf repo: %w: no id", forge.ErrBadResponse)
	}
	return &r, nil
}

// Refs runs GET /api/{kind}/{id}/refs?include_prs=true.
func (c *Client) Refs(ctx context.Context, kind Kind, id string) (*Refs, error) {
	p, err := repoPath(kind, id)
	if err != nil {
		return nil, fmt.Errorf("hf refs: %w", err)
	}
	var r Refs
	if err := c.GetJSON(ctx, c.api(p+"/refs", url.Values{"include_prs": {"true"}}), &r); err != nil {
		return nil, fmt.Errorf("hf refs: %w", err)
	}
	return &r, nil
}

// Commits lists commits from rev. The endpoint pages with p (from 0) and
// limit. A Link rel="next" is followed when present.
func (c *Client) Commits(ctx context.Context, kind Kind, id, rev string) ([]Commit, forge.Listing, error) {
	p, err := repoPath(kind, id)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("hf commits: %w", err)
	}
	r, err := revision(rev)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("hf commits: %w", err)
	}
	q := url.Values{"limit": {itoa(listLimit)}, "p": {"0"}}
	page := func(pg *forge.Page) ([]Commit, string, error) {
		items, next, err := linkPage[Commit](pg)
		if err != nil || next != "" || len(items) < forge.IntParam(pg.URL, "limit", listLimit) {
			return items, next, err
		}
		return items, forge.WithParam(pg.URL, "p", strconv.Itoa(forge.IntParam(pg.URL, "p", 0)+1)), nil
	}
	return forge.Collect(ctx, c.Client, c.api(p+"/commits/"+r, q), page, func(c Commit) bool { return c.ID != "" })
}

// Tree lists the files at rev, recursively, following the Link cursor.
func (c *Client) Tree(ctx context.Context, kind Kind, id, rev string) ([]TreeEntry, forge.Listing, error) {
	p, err := repoPath(kind, id)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("hf tree: %w", err)
	}
	r, err := revision(rev)
	if err != nil {
		return nil, forge.Listing{}, fmt.Errorf("hf tree: %w", err)
	}
	q := url.Values{"recursive": {"true"}, "limit": {itoa(listLimit)}}
	return forge.Collect(ctx, c.Client, c.api(p+"/tree/"+r, q), linkPage[TreeEntry], func(t TreeEntry) bool { return t.Path != "" })
}

// revision escapes a branch, tag, commit or ref name as one path segment. The
// Hub takes "refs/pr/1" and "refs/convert/parquet" with the slashes sent as
// %2F, as huggingface_hub does.
func revision(rev string) (string, error) { return forge.Path(rev) }

func repoKey(r Repo) bool {
	ns, name, ok := strings.Cut(r.ID, "/")
	return ok && ns != "" && name != "" && !strings.Contains(name, "/")
}

// linkPage decodes a JSON array page and follows the Link rel="next" cursor.
func linkPage[T any](p *forge.Page) ([]T, string, error) {
	var items []T
	if err := json.Unmarshal(p.Body, &items); err != nil {
		return nil, "", err
	}
	if len(items) == 0 {
		return items, "", nil
	}
	return items, forge.LinkNext(p.Header), nil
}
