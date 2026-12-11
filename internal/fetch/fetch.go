// Package fetch is the shared HTTP layer: per-host pacing, retries that honor
// Retry-After, a body size cap, and an on-disk archive of raw responses so every
// piece of evidence can be traced to the bytes it came from.
//
// It also holds the safety rails every outbound request shares: an optional
// host guard checked on the first request and on every redirect hop, a refusal
// to carry credentials across hosts, and errors that never hold a URL query
// (signed download links are bearer capabilities).
package fetch

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultUA is deliberately generic: no operator or customer details leave the box.
const DefaultUA = "secretMuncher/0.1 (+https://github.com/panterasbook29/secretMuncher)"

// ErrGiveUp is returned when retries or the wait budget are exhausted.
var ErrGiveUp = errors.New("gave up after retries")

// ErrGuard wraps a refusal by Client.Guard. It is never retried.
var ErrGuard = errors.New("host refused by guard")

// ErrRedirectRefused is returned when a redirect would carry credentials to
// another origin, or points at a URL with userinfo. It is never retried.
var ErrRedirectRefused = errors.New("redirect refused")

// ErrCredentialURL is returned for a request URL that holds userinfo. Found
// credentials are never sent, so such a URL is refused instead of stripped.
var ErrCredentialURL = errors.New("url carries credentials")

// maxRedirects matches net/http's default policy.
const maxRedirects = 10

// Response is a fully-read HTTP response.
type Response struct {
	URL     string
	Status  int
	Header  http.Header
	Body    []byte
	RawPath string // archived copy of Body, "" if not archived
	// Truncated means the body hit MaxBody and was cut. It is not archived.
	Truncated bool
}

// Client is safe for concurrent use.
type Client struct {
	HTTP        *http.Client
	UA          string
	MinInterval time.Duration // minimum spacing between requests to the same host
	MaxRetries  int
	MaxWait     time.Duration // longest single Retry-After we are willing to sleep
	MaxBody     int64
	RawDir      string // when set, 2xx bodies are archived here

	// Guard, when set, is asked about the lower-case host name (no port, no
	// trailing dot) of the first request and of every redirect hop. A non-nil
	// error refuses the request. A context marked with AllowHost skips it. Set
	// it before the client is shared: it is read without a lock. It sees names
	// only: a guard that must also cover a host's IP literals checks those
	// itself.
	Guard func(host string) error

	// StallTimeout ends a Download that receives no bytes for this long.
	// Zero means 30 s.
	StallTimeout time.Duration
	// DownloadTimeout bounds one Download from start to finish. Zero means 15 min.
	DownloadTimeout time.Duration

	mu        sync.Mutex
	next      map[string]time.Time
	intervals map[string]time.Duration // per-host MinInterval overrides
}

// New returns a client with sane defaults.
func New(rawDir string) *Client {
	return &Client{
		HTTP:        &http.Client{Timeout: 60 * time.Second},
		UA:          DefaultUA,
		MinInterval: 250 * time.Millisecond,
		MaxRetries:  4,
		MaxWait:     5 * time.Minute,
		MaxBody:     32 << 20,
		RawDir:      rawDir,
		next:        map[string]time.Time{},
	}
}

// NoRedirectClient returns an http.Client that hands back every 3xx response
// instead of following it. Callers that talk to untrusted hosts use it to
// decide about each hop themselves.
func NoRedirectClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// SetHostInterval overrides MinInterval for one host. host is matched against
// the request URL's host[:port] first and then its bare host name, case
// insensitively. A forge with a strict anonymous limit (gitlab.com at 60/h)
// gets a long interval without slowing every other host.
func (c *Client) SetHostInterval(host string, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.intervals == nil {
		c.intervals = map[string]time.Duration{}
	}
	c.intervals[strings.ToLower(host)] = d
}

func (c *Client) intervalFor(u *url.URL) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d, ok := c.intervals[strings.ToLower(u.Host)]; ok {
		return d
	}
	if d, ok := c.intervals[strings.ToLower(u.Hostname())]; ok {
		return d
	}
	return c.MinInterval
}

func (c *Client) pace(ctx context.Context, host string, interval time.Duration) error {
	c.mu.Lock()
	if c.next == nil {
		c.next = map[string]time.Time{}
	}
	t := c.next[host]
	n := time.Now()
	if t.Before(n) {
		t = n
	}
	c.next[host] = t.Add(interval)
	c.mu.Unlock()
	if d := time.Until(t); d > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
	return nil
}

type ctxKey int

const (
	allowKey ctxKey = iota
	noFollowKey
)

// AllowHost marks a request context as approved: Client.Guard is not asked
// about its first host or any redirect hop. Only collectors the rules of
// engagement always allow (the homepage crawl) use it.
func AllowHost(ctx context.Context) context.Context {
	return context.WithValue(ctx, allowKey, true)
}

func hostAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(allowKey).(bool)
	return v
}

// WithoutRedirects makes Once return a 3xx response as is instead of following
// it, so the caller can read Location (a signed download link) without the
// client fetching it.
func WithoutRedirects(ctx context.Context) context.Context {
	return context.WithValue(ctx, noFollowKey, true)
}

func noFollow(ctx context.Context) bool {
	v, _ := ctx.Value(noFollowKey).(bool)
	return v
}

// Permanent reports whether err is a refusal that a retry cannot change.
func Permanent(err error) bool {
	return errors.Is(err, ErrGuard) || errors.Is(err, ErrRedirectRefused) || errors.Is(err, ErrCredentialURL)
}

func (c *Client) checkHost(ctx context.Context, u *url.URL) error {
	if c.Guard == nil || hostAllowed(ctx) {
		return nil
	}
	// "company.com." resolves like "company.com", so the trailing dot of a
	// fully qualified name must not let a host slip past a name comparison.
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if err := c.Guard(host); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrGuard, host, err)
	}
	return nil
}

// httpClient returns a per-request copy of c.HTTP whose CheckRedirect runs the
// guard and the credential rule on every hop. A copy is used so a caller or
// test that swaps c.HTTP still gets the checks.
func (c *Client) httpClient() *http.Client {
	hc := *c.HTTP
	prev := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if noFollow(req.Context()) {
			return http.ErrUseLastResponse
		}
		// The caller's policy goes first: a hop it will not follow (for
		// example NoRedirectClient) contacts nobody, so the 3xx is handed
		// back instead of being turned into a guard or credential refusal.
		if prev != nil {
			if err := prev(req, via); err != nil {
				return err
			}
		} else if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		return c.checkRedirect(req, via)
	}
	return &hc
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.User != nil {
		return fmt.Errorf("%w: redirect target carries credentials", ErrRedirectRefused)
	}
	first := via[0]
	if sendsCredentials(first) && !sameOrigin(first.URL, req.URL) {
		// Go drops Authorization and Cookie on a cross-domain hop but forwards
		// custom headers such as PRIVATE-TOKEN, and keeps Authorization for a
		// subdomain. Refusing the hop is the only rule that covers all of them.
		return fmt.Errorf("%w: request with credentials redirected from %s to %s", ErrRedirectRefused, first.URL.Host, req.URL.Host)
	}
	return c.checkHost(req.Context(), req.URL)
}

// sensitiveHeader reports whether a request header name looks like it carries
// a credential. The match is broad on purpose: a false positive only stops a
// cross-host redirect.
func sensitiveHeader(name string) bool {
	n := strings.ToLower(name)
	switch n {
	case "authorization", "proxy-authorization", "cookie":
		return true
	}
	for _, s := range []string{"token", "auth", "key", "secret", "password", "session", "cookie", "credential", "signature"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

func sendsCredentials(r *http.Request) bool {
	if r.URL.User != nil {
		return true
	}
	for k := range r.Header {
		if sensitiveHeader(k) {
			return true
		}
	}
	return false
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return "443"
}

// RedactURL returns u without userinfo, query and fragment, for errors and
// logs. A removed query is marked so the reader knows one was there.
func RedactURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "(unparsable url)"
	}
	return redacted(p)
}

func redacted(p *url.URL) string {
	q := *p
	hadQuery := q.RawQuery != "" || q.ForceQuery
	q.User, q.RawQuery, q.ForceQuery, q.Fragment, q.RawFragment = nil, "", false, "", ""
	s := q.String()
	if hadQuery {
		s += "?(query removed)"
	}
	return s
}

// scrubErr removes the URL query from a net/http *url.Error. On a refused
// redirect its URL is the Location, which may be a signed link.
func scrubErr(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return &url.Error{Op: ue.Op, URL: RedactURL(ue.URL), Err: ue.Err}
	}
	return err
}

// Once performs a single request with pacing but no retries.
func (c *Client) Once(ctx context.Context, req *http.Request) (*Response, error) {
	if req.URL.User != nil {
		return nil, fmt.Errorf("%w: %s", ErrCredentialURL, redacted(req.URL))
	}
	if err := c.checkHost(ctx, req.URL); err != nil {
		return nil, err
	}
	if err := c.pace(ctx, req.URL.Host, c.intervalFor(req.URL)); err != nil {
		return nil, err
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.UA)
	}
	resp, err := c.httpClient().Do(req.WithContext(ctx))
	if err != nil {
		return nil, scrubErr(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBody+1))
	if err != nil {
		return nil, scrubErr(err)
	}
	truncated := int64(len(body)) > c.MaxBody
	if truncated {
		body = body[:c.MaxBody]
	}
	r := &Response{URL: req.URL.String(), Status: resp.StatusCode, Header: resp.Header, Body: body, Truncated: truncated}
	if c.RawDir != "" && resp.StatusCode >= 200 && resp.StatusCode < 300 && !truncated {
		r.RawPath = c.archive(r.URL, body)
	}
	return r, nil
}

func (c *Client) archive(url string, body []byte) string {
	h := sha1.Sum([]byte(url))
	name := hex.EncodeToString(h[:])
	p := filepath.Join(c.RawDir, name[:2], name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return ""
	}
	if err := os.WriteFile(p, body, 0o640); err != nil {
		return ""
	}
	return p
}

// RetryAfter parses Retry-After (seconds or HTTP date) and GitHub-style
// x-ratelimit-reset headers. Returns 0 when neither is present.
func RetryAfter(h http.Header) time.Duration {
	if v := h.Get("Retry-After"); v != "" {
		if s, err := strconv.Atoi(v); err == nil {
			return time.Duration(s) * time.Second
		}
		if t, err := http.ParseTime(v); err == nil {
			return time.Until(t)
		}
	}
	if h.Get("X-Ratelimit-Remaining") == "0" {
		if v := h.Get("X-Ratelimit-Reset"); v != "" {
			if s, err := strconv.ParseInt(v, 10, 64); err == nil {
				return time.Until(time.Unix(s, 0)) + time.Second
			}
		}
	}
	return 0
}

func retryable(r *Response) bool {
	if r.Status == 429 || r.Status >= 500 {
		return true
	}
	return r.Status == 403 && RetryAfter(r.Header) > 0
}

// HTTPError is the last retryable answer of a request that Do gave up on. It is
// wrapped in ErrGiveUp, so a caller can tell a 429 from a 503 with errors.As.
type HTTPError struct {
	Status int
	URL    string // already redacted
}

func (e *HTTPError) Error() string {
	if e.URL == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d from %s", e.Status, e.URL)
}

// Do performs a request, retrying network errors, 429, 5xx and rate-limited 403s.
// newReq must build a fresh request each call (bodies are not reusable).
// Guard and redirect refusals are returned at once: a retry cannot change them.
func (c *Client) Do(ctx context.Context, newReq func() (*http.Request, error)) (*Response, error) {
	var last error
	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		req, err := newReq()
		if err != nil {
			return nil, err
		}
		r, err := c.Once(ctx, req)
		if err == nil && !retryable(r) {
			return r, nil
		}
		if Permanent(err) {
			return nil, err
		}
		wait := time.Duration(1<<attempt) * time.Second
		if err != nil {
			last = err
		} else {
			last = &HTTPError{Status: r.Status, URL: RedactURL(r.URL)}
			if ra := RetryAfter(r.Header); ra > 0 {
				if ra > c.MaxWait {
					return r, fmt.Errorf("%w: server asked to wait %s (max %s)", ErrGiveUp, ra.Round(time.Second), c.MaxWait)
				}
				wait = ra
			}
		}
		if attempt == c.MaxRetries {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	// Only the HTTP status joins the error chain. A network error stays text, so
	// a wrapped timeout is never mistaken for the caller's own context ending.
	if he, ok := last.(*HTTPError); ok {
		return nil, fmt.Errorf("%w: %w", ErrGiveUp, he)
	}
	return nil, fmt.Errorf("%w: %v", ErrGiveUp, last)
}

// Get is a convenience GET with retries and optional headers.
func (c *Client) Get(ctx context.Context, url string, headers map[string]string) (*Response, error) {
	return c.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, scrubErr(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req, nil
	})
}
