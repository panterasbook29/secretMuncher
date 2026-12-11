package selfhosted

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Gitea family listing defaults (SPEC 4).
const (
	GiteaMaxPages = 40
	giteaLimit    = 50
)

type giteaRepo struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	FullName string `json:"full_name"`
	// Only the login is read. Gogs puts the owner's email in this object, and
	// an address is never stored without the PII switch, so it is not decoded.
	Owner struct {
		Login    string `json:"login"`
		Username string `json:"username"`
	} `json:"owner"`
	Private       bool   `json:"private"`
	Internal      bool   `json:"internal"`
	CloneURL      string `json:"clone_url"`
	HTMLURL       string `json:"html_url"`
	UpdatedAt     string `json:"updated_at"`
	Size          int64  `json:"size"`
	Empty         bool   `json:"empty"`
	Mirror        bool   `json:"mirror"`
	Fork          bool   `json:"fork"`
	Archived      bool   `json:"archived"`
	DefaultBranch string `json:"default_branch"`
	OriginalURL   string `json:"original_url"`
}

// ParseGiteaRepos decodes one page of GET /api/v1/repos/search (Gitea, Forgejo
// and Gogs share the envelope). Private and internal repos are dropped and
// counted in skipped: anonymous callers should never see them.
func ParseGiteaRepos(origin *url.URL, body []byte) (items []Item, skipped int, err error) {
	var env struct {
		OK   *bool       `json:"ok"`
		Data []giteaRepo `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, 0, fmt.Errorf("gitea repo search page: %w", err)
	}
	if env.Data == nil || (env.OK != nil && !*env.OK) {
		return nil, 0, fmt.Errorf("gitea repo search page: %w", ErrNotProduct)
	}
	for _, r := range env.Data {
		if r.Private || r.Internal || !safeRepoPath(r.FullName) {
			skipped++
			continue
		}
		items = append(items, giteaItem(origin, r))
	}
	return items, skipped, nil
}

func giteaItem(origin *url.URL, r giteaRepo) Item {
	clone := origin.String() + "/" + r.FullName + ".git"
	if r.CloneURL != "" {
		if c, err := Rebase(origin, r.CloneURL); err == nil {
			clone = c
		}
	}
	web := origin.String() + "/" + r.FullName
	if r.HTMLURL != "" {
		if w, err := Rebase(origin, r.HTMLURL); err == nil {
			web = w
		}
	}
	owner := r.Owner.Login
	if owner == "" {
		owner = r.Owner.Username
	}
	data := map[string]any{
		"id": r.ID, "owner": owner, "size_kb": r.Size, "empty": r.Empty, "mirror": r.Mirror,
		"fork": r.Fork, "archived": r.Archived, "default_branch": r.DefaultBranch, "scope": "company",
	}
	if r.OriginalURL != "" {
		// A mirror's source URL can carry credentials. Keep the stripped form.
		s := StripUserinfo(r.OriginalURL)
		data["original_url"] = s.URL
		if s.HadSecret {
			data["original_url_secret"] = s.Masked
		}
	}
	last, _ := time.Parse(time.RFC3339, r.UpdatedAt)
	return Item{
		Kind: "repo", Key: RepoKey(origin, r.FullName), Name: r.Name, Path: r.FullName,
		CloneURL: clone, WebURL: web, Visibility: "public", LastActivity: last, Data: data,
	}
}

func giteaPageURL(origin *url.URL, page int, sorted bool) string {
	u := origin.String() + "/api/v1/repos/search?limit=" + strconv.Itoa(giteaLimit) + "&page=" + strconv.Itoa(page)
	if sorted {
		u += "&sort=id&order=asc"
	}
	return u
}

// ListGitea walks the anonymous repo search of a Gitea, Forgejo or Gogs host.
// Page URLs are built here from the origin, never taken from the server. The
// walk stops when a page is empty or has no rel="next", at maxPages (0 means
// GiteaMaxPages), and on a 429. `q=` is never sent: it is the search path that
// hosts rate limit, and the full list is wanted anyway.
func ListGitea(ctx context.Context, g Getter, origin *url.URL, p Product, maxPages int) (Listing, error) {
	if maxPages <= 0 {
		maxPages = GiteaMaxPages
	}
	// Stable paging by id is UNVERIFIED on every version: a 422 falls back to
	// the default order.
	sorted := p != ProductGogs
	var l Listing
	var firstID int64 = -1
	for page := 1; ; page++ {
		if l.Pages >= maxPages {
			return incomplete(l, fmt.Sprintf("capped at %d pages", maxPages)), nil
		}
		r, err := g.Get(ctx, giteaPageURL(origin, page, sorted), map[string]string{"Accept": acceptJSON})
		if err != nil {
			return incomplete(l, "request failed"), err
		}
		l.Pages++
		if r.Status == http.StatusUnprocessableEntity && sorted && page == 1 {
			sorted, page = false, 0
			continue
		}
		if r.Status == http.StatusForbidden && giteaMessage(r.Body) == giteaSignIn && l.State == "" {
			l.State = StateLoginRequired
			return l, nil
		}
		if r.Status != http.StatusOK {
			return stopList(l, r.Status, r.Header)
		}
		if r.Truncated {
			return incomplete(l, "page over the size cap"), ErrTruncated
		}
		items, skipped, err := ParseGiteaRepos(origin, r.Body)
		if err != nil {
			return incomplete(l, "page did not decode"), err
		}
		if l.State == "" {
			l.State = StateOpen
			if len(items)+skipped == 0 {
				l.State = StateEmpty
			}
		}
		if t, err := strconv.Atoi(r.Header.Get("X-Total-Count")); err == nil {
			l.Total = t
		}
		if len(items)+skipped == 0 {
			return l, nil
		}
		if len(items) > 0 {
			id, _ := items[0].Data["id"].(int64)
			if id == firstID {
				return incomplete(l, "page repeats"), nil
			}
			firstID = id
		}
		l.Items = append(l.Items, items...)
		l.Skipped += skipped
		if linkRel(r.Header, "next") == "" {
			return l, nil
		}
	}
}
