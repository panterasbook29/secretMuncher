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

// GitLab listing defaults (SPEC 3).
const (
	GitLabMaxPages      = 20
	gitlabKeysetPath    = "/api/v4/projects?pagination=keyset&order_by=id&sort=asc&per_page=100&simple=true"
	gitlabOffsetPathFmt = "/api/v4/projects?page=%d&per_page=100&order_by=id&sort=asc&simple=true"
	gitlabMinRemaining  = 10
)

type gitlabProject struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	Path              string  `json:"path"`
	PathWithNamespace string  `json:"path_with_namespace"`
	HTTPURLToRepo     string  `json:"http_url_to_repo"`
	WebURL            string  `json:"web_url"`
	Visibility        string  `json:"visibility"`
	LastActivityAt    string  `json:"last_activity_at"`
	CreatedAt         string  `json:"created_at"`
	DefaultBranch     *string `json:"default_branch"`
	StarCount         int     `json:"star_count"`
	ForksCount        int     `json:"forks_count"`
	Namespace         struct {
		FullPath string `json:"full_path"`
		Kind     string `json:"kind"`
	} `json:"namespace"`
}

// ParseGitLabProjects decodes one page of GET /api/v4/projects?simple=true.
// Clone and web URLs are put on the probed origin: GitLab builds them from
// external_url, which may name another host. skipped counts unsafe paths.
func ParseGitLabProjects(origin *url.URL, body []byte) (items []Item, skipped int, err error) {
	var page []gitlabProject
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, 0, fmt.Errorf("gitlab projects page: %w", err)
	}
	if page == nil {
		return nil, 0, fmt.Errorf("gitlab projects page: %w", ErrNotProduct)
	}
	for _, p := range page {
		if !safeRepoPath(p.PathWithNamespace) {
			skipped++
			continue
		}
		items = append(items, gitlabItem(origin, p))
	}
	return items, skipped, nil
}

func gitlabItem(origin *url.URL, p gitlabProject) Item {
	clone := origin.String() + "/" + p.PathWithNamespace + ".git"
	if p.HTTPURLToRepo != "" {
		if c, err := Rebase(origin, p.HTTPURLToRepo); err == nil {
			clone = c
		}
	}
	web := origin.String() + "/" + p.PathWithNamespace
	if p.WebURL != "" {
		if w, err := Rebase(origin, p.WebURL); err == nil {
			web = w
		}
	}
	data := map[string]any{
		"id": p.ID, "star_count": p.StarCount, "forks_count": p.ForksCount,
		"namespace": p.Namespace.FullPath, "namespace_kind": p.Namespace.Kind,
		"scope": "company",
	}
	if p.DefaultBranch != nil {
		data["default_branch"] = *p.DefaultBranch
	} else {
		data["empty"] = true // GitLab sends null for a repo with no commits
	}
	if p.CreatedAt != "" {
		data["created_at"] = p.CreatedAt
	}
	last, _ := time.Parse(time.RFC3339Nano, p.LastActivityAt)
	return Item{
		Kind: "repo", Key: RepoKey(origin, p.PathWithNamespace), Name: p.Name, Path: p.PathWithNamespace,
		CloneURL: clone, WebURL: web, Visibility: p.Visibility, LastActivity: last, Data: data,
	}
}

// ListGitLab walks the anonymous project list: keyset pagination by id, the
// next page only from Link rel="next" on the same origin, and offset paging for
// an old GitLab that answers 405 to keyset. It stops at maxPages (0 means
// GitLabMaxPages), on a 429, and when RateLimit-Remaining drops under 10.
func ListGitLab(ctx context.Context, g Getter, origin *url.URL, maxPages int) (Listing, error) {
	if maxPages <= 0 {
		maxPages = GitLabMaxPages
	}
	var l Listing
	next := origin.String() + gitlabKeysetPath
	offset := 0 // > 0 once on offset paging
	var firstID int64 = -1
	for next != "" {
		if l.Pages >= maxPages {
			return incomplete(l, fmt.Sprintf("capped at %d pages", maxPages)), nil
		}
		r, err := g.Get(ctx, next, map[string]string{"Accept": acceptJSON})
		if err != nil {
			return incomplete(l, "request failed"), err
		}
		l.Pages++
		if r.Status == http.StatusMethodNotAllowed && offset == 0 && l.Pages == 1 {
			offset = 1
			next = origin.String() + fmt.Sprintf(gitlabOffsetPathFmt, offset)
			continue
		}
		if r.Status != http.StatusOK {
			return stopList(l, r.Status, r.Header)
		}
		if r.Truncated {
			return incomplete(l, "page over the size cap"), ErrTruncated
		}
		items, skipped, err := ParseGitLabProjects(origin, r.Body)
		if err != nil {
			return incomplete(l, "page did not decode"), err
		}
		if l.State == "" {
			l.State = StateOpen
			if len(items)+skipped == 0 {
				l.State = StateEmpty
			}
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
		if t, err := strconv.Atoi(r.Header.Get("X-Total")); err == nil {
			l.Total = t
		}
		next, err = gitlabNext(origin, r.URL, r.Header, &offset)
		if err != nil {
			return incomplete(l, "next page link leaves the probed origin"), nil
		}
		if next != "" && remainingLow(r.Header) {
			return incomplete(l, "RateLimit-Remaining under 10"), nil
		}
	}
	return l, nil
}

func gitlabNext(origin *url.URL, pageURL string, h http.Header, offset *int) (string, error) {
	if *offset > 0 {
		n, err := strconv.Atoi(h.Get("X-Next-Page"))
		if err != nil || n <= *offset {
			return "", nil
		}
		*offset = n
		return origin.String() + fmt.Sprintf(gitlabOffsetPathFmt, n), nil
	}
	link := linkRel(h, "next")
	if link == "" {
		return "", nil
	}
	page, err := url.Parse(pageURL)
	if err != nil {
		return "", err
	}
	u, err := FollowLink(origin, page, link)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

func remainingLow(h http.Header) bool {
	n, err := strconv.Atoi(h.Get("RateLimit-Remaining"))
	return err == nil && n < gitlabMinRemaining
}

func incomplete(l Listing, reason string) Listing {
	l.Incomplete, l.Reason = true, reason
	return l
}

// stopList ends a walk on a non-200 page. Before any data page an auth answer
// is the state. Later it means the listing is incomplete.
func stopList(l Listing, status int, h http.Header) (Listing, error) {
	st, reason := listStop(status, h)
	if reason == "rate limited" {
		return incomplete(l, reason), ErrRateLimited
	}
	if l.State == "" && st != "" {
		l.State = st
		return l, nil
	}
	return incomplete(l, reason), nil
}
