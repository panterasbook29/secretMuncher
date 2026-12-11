package npm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// Search limits. The registry silently caps size at 250.
const (
	MaxPageSize   = 250
	maxSearchText = 256
	// maxSearchPages stops a registry whose total keeps growing.
	maxSearchPages = 40
)

// SearchPage is one page of /-/v1/search.
type SearchPage struct {
	Objects []SearchObject
	Total   int
	// Skipped counts objects of the wrong shape.
	Skipped int
}

// SearchObject is one hit. Maintainers carry emails, so a hit gives a cheap
// first identity pass without a packument fetch.
type SearchObject struct {
	Name        string
	Version     string
	Description string
	Keywords    []string
	Date        string
	Publisher   SearchUser
	Maintainers []SearchUser
	Links       SearchLinks
	// Dependents is sent as a string ("202"). 0 when absent or not a number.
	Dependents int
}

// SearchUser is a maintainer or publisher in search results, keyed by
// "username" rather than the packument's "name".
type SearchUser struct {
	Username string
	Email    string
	// Trusted is set when the publish went through trusted publishing.
	Trusted bool
}

// SearchLinks are the package's links as the search index has them.
type SearchLinks struct {
	Homepage, Repository, Bugs, NPM string
}

type rawSearch struct {
	Objects []json.RawMessage `json:"objects"`
	Total   json.RawMessage   `json:"total"`
}

type rawObject struct {
	Dependents json.RawMessage `json:"dependents"`
	Package    struct {
		Name        registry.Text   `json:"name"`
		Version     registry.Text   `json:"version"`
		Description registry.Text   `json:"description"`
		Keywords    json.RawMessage `json:"keywords"`
		Date        registry.Text   `json:"date"`
		Publisher   json.RawMessage `json:"publisher"`
		Maintainers json.RawMessage `json:"maintainers"`
		Links       struct {
			Homepage   registry.Text `json:"homepage"`
			Repository registry.Text `json:"repository"`
			Bugs       registry.Text `json:"bugs"`
			NPM        registry.Text `json:"npm"`
		} `json:"links"`
	} `json:"package"`
}

// Search runs one search page. Use it for discovery by keyword or free text.
// The scope: qualifier does not filter and email search returns nothing, so
// callers filter hits themselves.
func (c *Client) Search(ctx context.Context, text string, from, size int) (*SearchPage, error) {
	if text == "" || len(text) > maxSearchText {
		return nil, fmt.Errorf("npm: %w: search text of %d bytes", registry.ErrInvalidName, len(text))
	}
	if from < 0 {
		from = 0
	}
	if size <= 0 || size > MaxPageSize {
		size = MaxPageSize
	}
	q := url.Values{"text": {text}, "size": {strconv.Itoa(size)}, "from": {strconv.Itoa(from)}}
	var raw rawSearch
	if err := c.get(ctx, "/-/v1/search?"+q.Encode(), acceptFull, &raw); err != nil {
		return nil, err
	}
	return decodeSearch(raw)
}

func decodeSearch(raw rawSearch) (*SearchPage, error) {
	if raw.Objects == nil && raw.Total == nil {
		return nil, fmt.Errorf("npm: %w: search answer has no objects", registry.ErrMalformed)
	}
	page := &SearchPage{Total: looseInt(raw.Total)}
	for _, o := range raw.Objects {
		obj, ok := decodeObject(o)
		if !ok {
			page.Skipped++
			continue
		}
		page.Objects = append(page.Objects, obj)
	}
	return page, nil
}

func decodeObject(b []byte) (SearchObject, bool) {
	var r rawObject
	if !isObject(b) || json.Unmarshal(b, &r) != nil || r.Package.Name == "" {
		return SearchObject{}, false
	}
	p := r.Package
	o := SearchObject{
		Name: string(p.Name), Version: string(p.Version), Description: string(p.Description),
		Date: string(p.Date), Dependents: looseInt(r.Dependents),
		Links: SearchLinks{
			Homepage: string(p.Links.Homepage), Repository: string(p.Links.Repository),
			Bugs: string(p.Links.Bugs), NPM: string(p.Links.NPM),
		},
	}
	var kw []registry.Text
	if json.Unmarshal(p.Keywords, &kw) == nil {
		for _, k := range kw {
			if k != "" {
				o.Keywords = append(o.Keywords, string(k))
			}
		}
	}
	o.Publisher, _ = searchUser(p.Publisher)
	var ms []json.RawMessage
	if json.Unmarshal(p.Maintainers, &ms) == nil {
		for _, m := range ms {
			if u, ok := searchUser(m); ok {
				o.Maintainers = append(o.Maintainers, u)
			}
		}
	}
	return o, true
}

func searchUser(b []byte) (SearchUser, bool) {
	var u struct {
		Username         registry.Text   `json:"username"`
		Name             registry.Text   `json:"name"`
		Email            registry.Text   `json:"email"`
		TrustedPublisher json.RawMessage `json:"trustedPublisher"`
	}
	if !isObject(b) || json.Unmarshal(b, &u) != nil {
		return SearchUser{}, false
	}
	name := first(u.Username, u.Name)
	tp := len(u.TrustedPublisher) > 0 && string(u.TrustedPublisher) != "null"
	return SearchUser{Username: string(name), Email: string(u.Email), Trusted: tp}, name != "" || u.Email != ""
}

// looseInt reads an int sent as a number or a numeric string.
func looseInt(b json.RawMessage) int {
	var t registry.Text
	if json.Unmarshal(b, &t) != nil {
		return 0
	}
	n, err := strconv.Atoi(string(t))
	if err != nil {
		f, ferr := strconv.ParseFloat(string(t), 64)
		if ferr != nil || f < 0 || f > 1<<31 {
			return 0
		}
		return int(f)
	}
	return n
}

// SearchResult is every page SearchAll read.
type SearchResult struct {
	Objects []SearchObject
	Total   int
	Skipped int
	// Truncated means more hits exist than were read: max was reached or the
	// page limit stopped a total that kept growing.
	Truncated bool
}

// SearchAll pages through a search until max hits, the reported total, or an
// empty page. max <= 0 means one full page.
func (c *Client) SearchAll(ctx context.Context, text string, max int) (*SearchResult, error) {
	if max <= 0 {
		max = MaxPageSize
	}
	res := &SearchResult{}
	seen := map[string]bool{}
	from := 0
	for pages := 0; ; pages++ {
		if pages == maxSearchPages {
			res.Truncated = true
			return res, nil
		}
		page, err := c.Search(ctx, text, from, min(MaxPageSize, max-len(res.Objects)))
		if err != nil {
			return res, err
		}
		res.Total, res.Skipped = page.Total, res.Skipped+page.Skipped
		for _, o := range page.Objects {
			// A page boundary that shifts between calls repeats hits.
			if !seen[o.Name] && len(res.Objects) < max {
				seen[o.Name] = true
				res.Objects = append(res.Objects, o)
			}
		}
		got := len(page.Objects) + page.Skipped
		from += got
		if got == 0 || from >= page.Total {
			// An empty page short of the reported total leaves hits unread.
			res.Truncated = from < page.Total
			return res, nil
		}
		if len(res.Objects) >= max {
			res.Truncated = true
			return res, nil
		}
	}
}
