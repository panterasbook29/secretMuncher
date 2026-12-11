package forge

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Page is one fetched page handed to a forge's page function.
type Page struct {
	Index  int // 0 for the first page
	URL    *url.URL
	Header http.Header
	Body   []byte
	Seen   int // items decoded on earlier pages, kept or not
}

// Listing says how a paginated listing ended.
type Listing struct {
	Pages     int
	Items     int // items returned
	Skipped   int // items dropped because they lacked their key field
	Truncated bool
	Reason    string // why it was truncated
}

func (l *Listing) stop(reason string) {
	l.Truncated, l.Reason = true, reason
}

// PageFunc decodes one page and returns its items and the URL of the next page
// ("" to stop). The next URL may be relative to the page URL. Collect checks
// it before following it.
type PageFunc[T any] func(p *Page) (items []T, next string, err error)

// Collect walks a listing from first. It stops when the page function returns
// no next URL, and it stops with Truncated set when:
//   - the page cap is reached with more pages left,
//   - the next URL leaves the base origin (another host, another scheme or port,
//     or user info),
//   - a URL comes back that was already fetched (a loop),
//   - a page body repeats an earlier page.
//
// On an error the items fetched so far are returned with the error. keep, when
// set, drops items that lack their key field and counts them in Skipped.
func Collect[T any](ctx context.Context, c *Client, first string, page PageFunc[T], keep func(T) bool) ([]T, Listing, error) {
	var (
		out      []T
		l        Listing
		cur      *url.URL
		seen     int
		seenURL  = map[string]bool{}
		seenBody = map[[32]byte]int{}
	)
	for next := first; next != ""; {
		u, err := c.resolve(cur, next)
		if err != nil {
			if cur == nil {
				return nil, l, err
			}
			l.stop("next page refused: " + err.Error())
			return out, l, nil
		}
		key := u.String()
		if seenURL[key] {
			l.stop(fmt.Sprintf("pagination loop after page %d", l.Pages))
			return out, l, nil
		}
		if l.Pages >= c.maxPages() {
			l.stop(fmt.Sprintf("page cap %d reached", c.maxPages()))
			return out, l, nil
		}
		seenURL[key] = true
		r, err := c.Get(ctx, key)
		if err != nil {
			if l.Pages > 0 {
				l.stop(fmt.Sprintf("page %d failed", l.Pages+1))
			}
			return out, l, err
		}
		l.Pages++
		sum := sha256.Sum256(r.Body)
		if i, dup := seenBody[sum]; dup {
			l.stop(fmt.Sprintf("page %d repeats page %d", l.Pages, i))
			return out, l, nil
		}
		seenBody[sum] = l.Pages
		items, nx, err := page(&Page{Index: l.Pages - 1, URL: u, Header: r.Header, Body: r.Body, Seen: seen})
		if err != nil {
			if l.Pages > 1 {
				l.stop(fmt.Sprintf("page %d undecodable", l.Pages))
			}
			return out, l, &Error{Status: r.Status, Kind: ErrBadResponse, Path: u.Path, Message: "decode: " + clean(err.Error(), 120)}
		}
		seen += len(items)
		for _, it := range items {
			if keep != nil && !keep(it) {
				l.Skipped++
				continue
			}
			out = append(out, it)
		}
		l.Items = len(out)
		next, cur = nx, u
	}
	return out, l, nil
}

// resolve parses next relative to cur (the first URL must be absolute) and
// checks that it stays on the base origin.
func (c *Client) resolve(cur *url.URL, next string) (*url.URL, error) {
	var u *url.URL
	var err error
	if cur == nil {
		u, err = url.Parse(next)
	} else {
		u, err = cur.Parse(next)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: unparsable next URL", ErrOffOrigin)
	}
	if !c.SameOrigin(u) {
		return nil, fmt.Errorf("%w: %s://%s", ErrOffOrigin, u.Scheme, u.Host)
	}
	return u, nil
}

// WithParam returns u with one query parameter set. Forges whose page number
// we compute ourselves build the next URL with it, so the host never changes.
func WithParam(u *url.URL, key, value string) string {
	c := *u
	q := c.Query()
	q.Set(key, value)
	c.RawQuery = q.Encode()
	return c.String()
}

// IntParam reads an integer query parameter, def when absent or invalid.
func IntParam(u *url.URL, key string, def int) int {
	if n, err := strconv.Atoi(u.Query().Get(key)); err == nil {
		return n
	}
	return def
}

// LinkNext returns the target of rel="next" in the Link headers, or "".
func LinkNext(h http.Header) string {
	for _, v := range h.Values("Link") {
		for _, l := range ParseLink(v) {
			for _, rel := range strings.Fields(strings.ToLower(l.Rel)) {
				if rel == "next" {
					return l.URL
				}
			}
		}
	}
	return ""
}

// Link is one entry of an RFC 8288 Link header.
type Link struct {
	URL string
	Rel string
}

// ParseLink parses one Link header value: `<url>; rel="next", <url>; rel=last`.
// URLs are taken between angle brackets, so commas inside them are kept.
// Malformed entries are skipped.
func ParseLink(v string) []Link {
	var out []Link
	for len(v) > 0 {
		lt := strings.IndexByte(v, '<')
		if lt < 0 {
			break
		}
		gt := strings.IndexByte(v[lt:], '>')
		if gt < 0 {
			break
		}
		l := Link{URL: strings.TrimSpace(v[lt+1 : lt+gt])}
		rest := v[lt+gt+1:]
		end := nextEntry(rest)
		for _, p := range splitOutsideQuotes(rest[:end], ';') {
			k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "rel") {
				l.Rel = strings.Trim(strings.TrimSpace(val), `"`)
			}
		}
		out = append(out, l)
		v = rest[end:]
	}
	return out
}

// nextEntry returns the index of the comma that ends the current Link entry's
// parameters, or len(s). Commas inside quoted strings do not count.
func nextEntry(s string) int {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				return i
			}
		case '<':
			if !quoted {
				return i
			}
		}
	}
	return len(s)
}
