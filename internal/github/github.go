// Package github is a small GitHub REST client with a token pool. It tracks each
// token's remaining quota per rate-limit resource (core, search, code_search,
// graphql) and always picks the token with the most headroom, pacing search calls
// so we never trip the secondary limits.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// ErrNotFound is returned for 404s.
var ErrNotFound = errors.New("not found")

// ErrGone is returned by Redirect for 410: Actions logs or artifacts past
// retention. It is terminal.
var ErrGone = errors.New("gone")

// ErrForbidden is returned by Redirect for 401 and for a 403 that is not a
// rate limit, for example run logs requested without a token.
var ErrForbidden = errors.New("forbidden")

// ErrPageShape is returned by PaginateKey when a page is not an object whose
// key holds an array. Treating it as an empty page would hide a gap.
var ErrPageShape = errors.New("unexpected page shape")

type quota struct {
	remaining int
	reset     time.Time
	nextOK    time.Time // per-token pacing within the bucket
}

type token struct {
	value  string
	quotas map[string]*quota
}

// Client talks to api.github.com (or BaseURL for tests).
type Client struct {
	BaseURL string
	HTTP    *fetch.Client
	MaxWait time.Duration
	Spacing map[string]time.Duration // per-token pacing per bucket (tests zero it)

	mu     sync.Mutex
	tokens []*token
}

// Spacing per token for each bucket. Search is 30/min, code search 10/min.
var spacing = map[string]time.Duration{
	"core":        100 * time.Millisecond,
	"search":      2100 * time.Millisecond,
	"code_search": 6500 * time.Millisecond,
}

// TokensFromEnv reads GITHUB_TOKENS (comma separated), then GITHUB_TOKEN, then
// falls back to `gh auth token`.
func TokensFromEnv() []string {
	var out []string
	for _, t := range strings.Split(os.Getenv("GITHUB_TOKENS"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		if t := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		if b, err := exec.Command("gh", "auth", "token").Output(); err == nil {
			if t := strings.TrimSpace(string(b)); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// New builds a client. With no tokens it runs unauthenticated (60 req/h).
func New(h *fetch.Client, tokens []string) *Client {
	c := &Client{BaseURL: "https://api.github.com", HTTP: h, MaxWait: 15 * time.Minute, Spacing: map[string]time.Duration{}}
	for k, v := range spacing {
		c.Spacing[k] = v
	}
	for _, t := range tokens {
		c.tokens = append(c.tokens, &token{value: t, quotas: map[string]*quota{}})
	}
	if len(c.tokens) == 0 {
		c.tokens = append(c.tokens, &token{quotas: map[string]*quota{}})
	}
	return c
}

// Authenticated reports whether at least one token is configured.
func (c *Client) Authenticated() bool { return c.tokens[0].value != "" }

func bucketFor(path string) string {
	// Link-header pages are absolute URLs: classify by their path.
	if u, err := url.Parse(path); err == nil && u.Path != "" {
		path = u.Path
	}
	switch {
	case strings.HasPrefix(path, "/search/code"):
		return "code_search"
	case strings.HasPrefix(path, "/search/"):
		return "search"
	}
	return "core"
}

// pick chooses the token with the most remaining quota in the bucket and reserves
// a pacing slot. It returns how long the caller must wait first.
func (c *Client) pick(bucket string) (*token, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	var best *token
	var bestWait time.Duration
	for _, t := range c.tokens {
		q := t.quotas[bucket]
		if q == nil {
			q = &quota{remaining: -1}
			t.quotas[bucket] = q
		}
		wait := time.Duration(0)
		if q.remaining == 0 && q.reset.After(now) {
			wait = q.reset.Sub(now) + time.Second
		}
		if d := q.nextOK.Sub(now); d > wait {
			wait = d
		}
		if best == nil || wait < bestWait || (wait == bestWait && q.remaining > best.quotas[bucket].remaining) {
			best, bestWait = t, wait
		}
	}
	q := best.quotas[bucket]
	start := now.Add(bestWait)
	q.nextOK = start.Add(c.Spacing[bucket])
	return best, bestWait
}

func (c *Client) update(t *token, h http.Header) {
	res := h.Get("X-Ratelimit-Resource")
	if res == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	q := t.quotas[res]
	if q == nil {
		q = &quota{}
		t.quotas[res] = q
	}
	if v, err := strconv.Atoi(h.Get("X-Ratelimit-Remaining")); err == nil {
		q.remaining = v
	}
	if v, err := strconv.ParseInt(h.Get("X-Ratelimit-Reset"), 10, 64); err == nil {
		q.reset = time.Unix(v, 0)
	}
}

// Get performs GET path (relative to BaseURL, may include a query string).
// It returns the raw response for 2xx, ErrNotFound for 404, and an error otherwise.
func (c *Client) Get(ctx context.Context, path string) (*fetch.Response, error) {
	return c.get(ctx, path, false)
}

// get is Get's token pick, quota update and retry loop. With redirect set,
// redirects are not followed and a 3xx is returned as a success.
func (c *Client) get(ctx context.Context, path string, redirect bool) (*fetch.Response, error) {
	if redirect {
		ctx = fetch.WithoutRedirects(ctx)
	}
	bucket := bucketFor(path)
	full := path
	if !strings.HasPrefix(path, "http") {
		full = c.BaseURL + path
	}
	for attempt := 0; attempt < 6; attempt++ {
		t, wait := c.pick(bucket)
		if wait > c.MaxWait {
			return nil, fmt.Errorf("%w: %s quota exhausted for %s", fetch.ErrGiveUp, bucket, wait.Round(time.Second))
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		req, err := http.NewRequest(http.MethodGet, full, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if t.value != "" {
			req.Header.Set("Authorization", "Bearer "+t.value)
		}
		r, err := c.HTTP.Once(ctx, req)
		if err != nil {
			if fetch.Permanent(err) {
				return nil, err
			}
			time.Sleep(time.Duration(1<<attempt) * time.Second)
			continue
		}
		c.update(t, r.Header)
		switch {
		case r.Status >= 200 && r.Status < 300:
			return r, nil
		case redirect && r.Status >= 300 && r.Status < 400:
			return r, nil
		case r.Status == 404:
			return r, ErrNotFound
		case r.Status == 403 || r.Status == 429:
			ra := fetch.RetryAfter(r.Header)
			if ra == 0 && bytes.Contains(bytes.ToLower(r.Body), []byte("secondary rate limit")) {
				ra = time.Duration(60*(attempt+1)) * time.Second // GitHub asks for at least a minute
			}
			if ra == 0 {
				if r.Header.Get("X-Ratelimit-Remaining") != "0" {
					// Plain 403: permission problem, not rate limit.
					return r, fmt.Errorf("HTTP %d: %s", r.Status, snippet(r.Body))
				}
				ra = 60 * time.Second
			}
			if ra > c.MaxWait {
				return r, fmt.Errorf("%w: rate limited for %s", fetch.ErrGiveUp, ra.Round(time.Second))
			}
			c.mu.Lock()
			q := t.quotas[bucket]
			q.nextOK = time.Now().Add(ra)
			c.mu.Unlock()
			continue
		case r.Status == 422:
			return r, fmt.Errorf("HTTP 422: %s", snippet(r.Body))
		case r.Status >= 500:
			time.Sleep(time.Duration(1<<attempt) * time.Second)
			continue
		default:
			return r, fmt.Errorf("HTTP %d: %s", r.Status, snippet(r.Body))
		}
	}
	return nil, fmt.Errorf("%w: GET %s", fetch.ErrGiveUp, path)
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// GetJSON decodes a GET into v. The returned response is non-nil on success.
func (c *Client) GetJSON(ctx context.Context, path string, v any) (*fetch.Response, error) {
	r, err := c.Get(ctx, path)
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(r.Body, v)
}

var linkNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Page is one page of a paginated listing.
type Page struct {
	Items      []json.RawMessage
	Total      int  // search total_count, -1 for plain listings
	Incomplete bool // search incomplete_results
	URL        string
}

// Paginate walks a listing or search endpoint, calling fn for every page, up to
// maxPages (0 = unlimited). Search endpoints are detected by their "items" wrapper.
// It returns truncated=true when it stopped because of maxPages.
func (c *Client) Paginate(ctx context.Context, path string, maxPages int, fn func(Page) error) (truncated bool, err error) {
	return c.walk(ctx, path, maxPages, decodeListing, fn)
}

// PaginateKey walks a listing whose items sit under key in an object, as the
// Actions endpoints return them: {"total_count": N, "workflow_runs": [...]}.
// Page.Total is total_count, or -1 when absent. A page that is not an object,
// lacks key, or holds something other than an array under key is
// ErrPageShape. Paginate would read such a body as zero items.
func (c *Client) PaginateKey(ctx context.Context, path, key string, maxPages int, fn func(Page) error) (truncated bool, err error) {
	return c.walk(ctx, path, maxPages, func(body []byte, p *Page) error { return decodeKeyed(body, key, p) }, fn)
}

func (c *Client) walk(ctx context.Context, path string, maxPages int, decode func([]byte, *Page) error, fn func(Page) error) (bool, error) {
	next := path
	for n := 0; next != ""; n++ {
		if maxPages > 0 && n >= maxPages {
			return true, nil
		}
		r, err := c.Get(ctx, next)
		if err != nil {
			return false, err
		}
		p := Page{Total: -1, URL: r.URL}
		if err := decode(r.Body, &p); err != nil {
			return false, err
		}
		if err := fn(p); err != nil {
			return false, err
		}
		next = ""
		if m := linkNext.FindStringSubmatch(r.Header.Get("Link")); m != nil {
			next = m[1]
		}
	}
	return false, nil
}

// decodeListing reads a plain array or a search "items" wrapper.
func decodeListing(body []byte, p *Page) error {
	if len(bytes.TrimSpace(body)) == 0 {
		// 204 No Content (e.g. contributors of an empty repo)
		return nil
	}
	if body[0] == '{' {
		var s struct {
			Total      int               `json:"total_count"`
			Incomplete bool              `json:"incomplete_results"`
			Items      []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(body, &s); err != nil {
			return err
		}
		p.Items, p.Total, p.Incomplete = s.Items, s.Total, s.Incomplete
		return nil
	}
	return json.Unmarshal(body, &p.Items)
}

func decodeKeyed(body []byte, key string, p *Page) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return fmt.Errorf("%w: %s page is not a JSON object", ErrPageShape, key)
	}
	raw, ok := obj[key]
	if !ok {
		return fmt.Errorf("%w: key %q missing", ErrPageShape, key)
	}
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '[' {
		return fmt.Errorf("%w: key %q is not an array", ErrPageShape, key)
	}
	if err := json.Unmarshal(raw, &p.Items); err != nil {
		return fmt.Errorf("%w: key %q: %v", ErrPageShape, key, err)
	}
	if t, ok := obj["total_count"]; ok {
		if err := json.Unmarshal(t, &p.Total); err != nil {
			p.Total = -1
		}
	}
	return nil
}

// Redirect performs GET path without following the redirect and returns the
// Location, resolved against the request URL. It is for endpoints that answer
// with a short-lived signed link (Actions run logs, artifact zips).
//
// The location is a bearer capability: it appears in no error, and the
// caller must not log or store it. Hand it to fetch.Download at once.
// Errors: ErrGone for 410, ErrNotFound for 404, ErrForbidden for 401 and for
// a 403 that is not a rate limit. Rate limits are handled as in Get.
func (c *Client) Redirect(ctx context.Context, path string) (string, *fetch.Response, error) {
	r, err := c.get(ctx, path, true)
	if err != nil {
		if r == nil || errors.Is(err, ErrNotFound) || errors.Is(err, fetch.ErrGiveUp) {
			return "", r, err
		}
		switch r.Status {
		case http.StatusGone:
			return "", r, fmt.Errorf("%w: HTTP 410", ErrGone)
		case http.StatusUnauthorized, http.StatusForbidden:
			return "", r, fmt.Errorf("%w: %w", ErrForbidden, err)
		}
		return "", r, err
	}
	if r.Status < 300 || r.Status >= 400 {
		return "", r, fmt.Errorf("expected a redirect, got HTTP %d", r.Status)
	}
	loc := r.Header.Get("Location")
	if loc == "" {
		return "", r, fmt.Errorf("HTTP %d without a Location", r.Status)
	}
	base, err := url.Parse(r.URL)
	if err != nil {
		return "", r, fmt.Errorf("redirect: request url: %w", err)
	}
	u, err := base.Parse(loc)
	if err != nil {
		return "", r, errors.New("redirect: unparsable Location")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", r, errors.New("redirect: Location is not http(s)")
	}
	if u.User != nil {
		return "", r, fmt.Errorf("redirect: %w", fetch.ErrCredentialURL)
	}
	return u.String(), r, nil
}

// Q escapes a search query for use in a URL.
func Q(s string) string { return url.QueryEscape(s) }
