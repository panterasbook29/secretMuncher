// Package forge holds what the forge API clients (gitlab, gitea, bitbucket,
// hf) share: the Getter seam, the error sentinels, requests pinned to one
// origin that carry a token only to the configured base host, and a page
// walker with a page cap and loop checks.
//
// The clients do no entity or evidence work. They return decoded responses and
// say plainly when a listing stopped early.
package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// Getter is the one HTTP call the clients need. *fetch.Client satisfies it, and
// the self-hosted package passes its own safe client.
type Getter interface {
	Get(ctx context.Context, url string, headers map[string]string) (*fetch.Response, error)
}

// Sentinels shared by every forge. Use errors.Is on the returned errors.
var (
	// ErrNotFound means the entity is absent or not visible to this caller.
	ErrNotFound = errors.New("not found")
	// ErrAuth means the endpoint needs a token or a signed-in user.
	ErrAuth = errors.New("needs a token or sign-in")
	// ErrRateLimited means the forge refused the call for quota reasons.
	// RetryAfterOf gives the wait when the forge said how long.
	ErrRateLimited = errors.New("rate limited")
	// ErrGated means the repo exists but its content needs an accepted access request.
	ErrGated = errors.New("gated")
	// ErrBadResponse means a 2xx answer that is not usable JSON (empty, HTML,
	// over the size cap, or malformed).
	ErrBadResponse = errors.New("unexpected response")
	// ErrOffOrigin means a URL outside the configured base was refused.
	ErrOffOrigin = errors.New("URL outside the forge base")
	// ErrBadName means a caller-supplied name cannot be put in a URL path safely.
	ErrBadName = errors.New("unsafe name for a URL path")
)

// Error describes one failed call. Kind is one of the sentinels or nil for a
// status with no special meaning (for example a 500).
type Error struct {
	Status     int
	Kind       error
	Message    string        // short server message, control characters removed
	RetryAfter time.Duration // from Retry-After or the rate-limit headers, 0 when unknown
	Path       string        // request path, never the query

	cause error // the Getter error, when there was no usable response
}

func (e *Error) Error() string {
	var b strings.Builder
	if e.Status > 0 {
		fmt.Fprintf(&b, "HTTP %d", e.Status)
	} else {
		b.WriteString("request failed")
	}
	if e.Path != "" {
		b.WriteString(" from " + e.Path)
	}
	if e.Kind != nil {
		b.WriteString(": " + e.Kind.Error())
	}
	if e.RetryAfter > 0 {
		b.WriteString(", retry after " + e.RetryAfter.Round(time.Second).String())
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	return b.String()
}

// Unwrap exposes both the kind and the Getter error to errors.Is.
func (e *Error) Unwrap() []error {
	var out []error
	if e.Kind != nil {
		out = append(out, e.Kind)
	}
	if e.cause != nil {
		out = append(out, e.cause)
	}
	return out
}

// RetryAfterOf returns the wait a rate-limited error carries, or 0.
func RetryAfterOf(err error) time.Duration {
	var e *Error
	if errors.As(err, &e) {
		return e.RetryAfter
	}
	return 0
}

// StatusOf returns the HTTP status behind err, or 0.
func StatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// WithKind returns a copy of err's *Error with another kind. Callers use it
// where one endpoint gives a status a meaning the forge default does not.
func WithKind(err error, kind error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	c := *e
	c.Kind = kind
	return &c
}

// Defaults for Client.MaxPages and Client.MaxBody.
const (
	DefaultMaxPages = 50
	DefaultMaxBody  = 8 << 20
)

// Client issues GETs against one origin (scheme, host and port of the base).
// Any other URL is refused before a request is made, so the auth header can
// only ever reach the base host. Following redirects is the Getter's job: a
// Getter that carries a token must refuse a redirect to another host.
type Client struct {
	HTTP     Getter
	MaxPages int // page cap for every listing, DefaultMaxPages when 0
	MaxBody  int // largest accepted body in bytes, DefaultMaxBody when 0
	// Classify turns a non-2xx response into an *Error. DefaultClassify when nil.
	Classify func(*fetch.Response) *Error

	base *url.URL
	auth map[string]string

	mu      sync.Mutex
	rate    Rate
	hasRate bool
}

// New checks base (http or https, a host, no user info, query or fragment) and
// returns a client for it. A path prefix in base is kept.
func New(g Getter, base string) (*Client, error) {
	if g == nil {
		return nil, errors.New("forge: nil Getter")
	}
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil {
		return nil, fmt.Errorf("forge: base URL: %w", err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("forge: base URL scheme %q", u.Scheme)
	case u.Host == "":
		return nil, errors.New("forge: base URL has no host")
	case u.User != nil:
		return nil, errors.New("forge: base URL must not carry user info")
	case u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("forge: base URL must not carry a query or fragment")
	}
	return &Client{HTTP: g, base: u, auth: map[string]string{}}, nil
}

// Base returns the base URL without a trailing slash.
func (c *Client) Base() string { return c.base.String() }

// Host returns the base host (with the port when one was given).
func (c *Client) Host() string { return c.base.Host }

// SetAuth sets a header sent with every request. Only same-origin URLs are
// ever requested, so it never leaves the base host through this client.
func (c *Client) SetAuth(name, value string) {
	if value == "" {
		delete(c.auth, name)
		return
	}
	c.auth[name] = value
}

// Authenticated reports whether an auth header is set.
func (c *Client) Authenticated() bool { return len(c.auth) > 0 }

// URL joins the base, path (already escaped by the caller) and query.
func (c *Client) URL(path string, q url.Values) string {
	s := c.base.String() + path
	if len(q) > 0 {
		s += "?" + q.Encode()
	}
	return s
}

func (c *Client) maxPages() int {
	if c.MaxPages > 0 {
		return c.MaxPages
	}
	return DefaultMaxPages
}

func (c *Client) maxBody() int {
	if c.MaxBody > 0 {
		return c.MaxBody
	}
	return DefaultMaxBody
}

// SameOrigin reports whether u has the base's scheme, host and port and no
// user info. Default ports count as equal to an omitted port.
func (c *Client) SameOrigin(u *url.URL) bool {
	if u == nil || u.User != nil || !strings.EqualFold(u.Scheme, c.base.Scheme) {
		return false
	}
	return strings.EqualFold(u.Hostname(), c.base.Hostname()) && port(u) == port(c.base)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// Rate returns the quota seen on the last response that carried rate-limit
// headers.
func (c *Client) Rate() (Rate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rate, c.hasRate
}

func (c *Client) noteRate(h http.Header) {
	if r, ok := RateOf(h, time.Now()); ok {
		c.mu.Lock()
		c.rate, c.hasRate = r, true
		c.mu.Unlock()
	}
}

// Get requests raw, which must be absolute and on the base origin. It returns
// the response for a 2xx JSON body, and an error wrapping one of the
// sentinels otherwise.
func (c *Client) Get(ctx context.Context, raw string) (*fetch.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: unparsable URL", ErrOffOrigin)
	}
	if !c.SameOrigin(u) {
		return nil, fmt.Errorf("%w: %s://%s", ErrOffOrigin, u.Scheme, u.Host)
	}
	h := map[string]string{"Accept": "application/json"}
	for k, v := range c.auth {
		h[k] = v
	}
	r, err := c.HTTP.Get(ctx, u.String(), h)
	if r == nil {
		if err == nil {
			err = errors.New("no response")
		}
		return nil, transportError(u.Path, err)
	}
	c.noteRate(r.Header)
	if r.Status < 200 || r.Status > 299 {
		cls := c.Classify
		if cls == nil {
			cls = DefaultClassify
		}
		e := cls(r)
		e.Path = u.Path
		return r, e
	}
	if err != nil {
		return r, transportError(u.Path, err)
	}
	if err := c.checkBody(r); err != nil {
		return r, &Error{Status: r.Status, Path: u.Path, Kind: err}
	}
	return r, nil
}

// GetJSON is Get plus json.Unmarshal into v.
func (c *Client) GetJSON(ctx context.Context, raw string, v any) error {
	r, err := c.Get(ctx, raw)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(r.Body, v); err != nil {
		return &Error{Status: r.Status, Kind: ErrBadResponse, Path: pathOf(raw), Message: "decode: " + clean(err.Error(), 120)}
	}
	return nil
}

// giveUp matches the text of a give-up error from a Getter other than
// fetch.Client. fetch.Client itself wraps a typed fetch.HTTPError, which
// giveUpStatus reads first.
var giveUp = regexp.MustCompile(`HTTP (\d{3}) from `)

// giveUpStatus returns the last HTTP status of a request the Getter gave up
// on after retries, or 0.
func giveUpStatus(err error) int {
	var he *fetch.HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	if m := giveUp.FindStringSubmatch(err.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// transportError wraps a Getter error. A give-up message drops the URL.
func transportError(path string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	e := &Error{Path: path, Message: clean(errText(err), 200), cause: err}
	if st := giveUpStatus(err); st != 0 {
		e.Status = st
		e.Message = "no answer after retries"
		if e.Status == http.StatusTooManyRequests || e.Status == http.StatusForbidden {
			// fetch retries a 403 only when it carries a wait, so both are quota.
			e.Kind = ErrRateLimited
		}
	}
	return e
}

// errText is the error text without the request URL, whose query a
// *url.Error would otherwise carry into logs and gaps. fetch.Client formats
// its give-up error with %v, so the *url.Error is not in the chain there and
// any URL left in the text loses its query and fragment instead.
func errText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return dropQueries(ue.Op + ": " + ue.Err.Error())
	}
	return dropQueries(err.Error())
}

var urlInText = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+`)

// dropQueries cuts the query and fragment off every URL in s.
func dropQueries(s string) string {
	return urlInText.ReplaceAllStringFunc(s, func(m string) string {
		if i := strings.IndexAny(m, "?#"); i >= 0 {
			return m[:i]
		}
		return m
	})
}

func (c *Client) checkBody(r *fetch.Response) error {
	if r.Truncated || len(r.Body) > c.maxBody() {
		return fmt.Errorf("%w: body over %d bytes", ErrBadResponse, c.maxBody())
	}
	return CheckJSON(r.Body, r.Header.Get("Content-Type"))
}

// CheckJSON accepts a body that starts (after white space and a BOM) with an
// object or an array. An HTML page that looks like a sign-in form wraps
// ErrAuth as well as ErrBadResponse.
func CheckJSON(body []byte, contentType string) error {
	b := bytes.TrimLeft(bytes.TrimPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("\xef\xbb\xbf")), " \t\r\n")
	if len(b) == 0 {
		return fmt.Errorf("%w: empty body", ErrBadResponse)
	}
	if b[0] == '{' || b[0] == '[' {
		return nil
	}
	ct := clean(contentType, 60)
	if looksLikeSignIn(b) {
		return fmt.Errorf("%w: %w: sign-in page instead of JSON (%s)", ErrAuth, ErrBadResponse, ct)
	}
	return fmt.Errorf("%w: not JSON (%s)", ErrBadResponse, ct)
}

var signInHints = [][]byte{[]byte("sign_in"), []byte("sign in"), []byte("signin"), []byte("/login"), []byte("log in"), []byte("user/login"), []byte("password")}

func looksLikeSignIn(b []byte) bool {
	if len(b) > 64<<10 {
		b = b[:64<<10]
	}
	l := bytes.ToLower(b)
	if !bytes.Contains(l, []byte("<html")) && !bytes.Contains(l, []byte("<!doctype")) && !bytes.Contains(l, []byte("<form")) {
		return false
	}
	for _, h := range signInHints {
		if bytes.Contains(l, h) {
			return true
		}
	}
	return false
}

// DefaultClassify maps a non-2xx response to an *Error:
// 404 and 410 are ErrNotFound, 401 is ErrAuth, 429 is ErrRateLimited, and 403
// is ErrRateLimited when the headers carry a wait or an empty quota, else ErrAuth.
// A redirect reaches here only from a Getter that does not follow redirects
// (the self-hosted client). One to a sign-in page is ErrAuth. Any other
// status keeps a nil Kind, so callers treat it as a plain failure.
func DefaultClassify(r *fetch.Response) *Error {
	e := &Error{Status: r.Status, Message: ServerMessage(r.Body), Path: pathOf(r.URL)}
	if r.Status >= 300 && r.Status < 400 {
		e.Message = "redirect not followed"
		if signInPath(r.Header.Get("Location")) {
			e.Kind, e.Message = ErrAuth, "redirect to a sign-in page"
		}
		return e
	}
	switch r.Status {
	case http.StatusNotFound, http.StatusGone:
		e.Kind = ErrNotFound
	case http.StatusUnauthorized:
		e.Kind = ErrAuth
	case http.StatusTooManyRequests:
		e.Kind, e.RetryAfter = ErrRateLimited, retryHint(r.Header, time.Now())
	case http.StatusForbidden:
		if d := retryHint(r.Header, time.Now()); d > 0 || quotaEmpty(r.Header) {
			e.Kind, e.RetryAfter = ErrRateLimited, d
		} else {
			e.Kind = ErrAuth
		}
	}
	return e
}

// signInPath reports whether a redirect target looks like a login route
// (GitLab /users/sign_in, Gitea and Forgejo /user/login, Gogs /user/login).
func signInPath(loc string) bool {
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	for _, h := range []string{"sign_in", "signin", "login"} {
		if strings.Contains(p, h) {
			return true
		}
	}
	return false
}

func quotaEmpty(h http.Header) bool {
	r, ok := RateOf(h, time.Now())
	return ok && r.Remaining == 0
}

// ServerMessage pulls a short message out of an error body: the JSON
// "message" or "error" key (Bitbucket nests it as error.message), or the start
// of a plain-text body. HTML is not quoted.
func ServerMessage(body []byte) string {
	var m struct {
		Message json.RawMessage `json:"message"`
		Error   json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &m) == nil {
		for _, raw := range []json.RawMessage{m.Message, m.Error} {
			var s string
			if json.Unmarshal(raw, &s) == nil && s != "" {
				return clean(s, 200)
			}
			var nested struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(raw, &nested) == nil && nested.Message != "" {
				return clean(nested.Message, 200)
			}
		}
		return ""
	}
	b := bytes.TrimSpace(body)
	if len(b) == 0 || b[0] == '<' {
		return ""
	}
	return clean(string(b), 200)
}

// clean drops control characters and cuts s to n bytes on a rune boundary.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

func pathOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Path
	}
	return ""
}

// Segment escapes one path segment supplied by a caller (a user, org or
// workspace name). Empty names, "." and "..", "/" and control characters are
// refused: no forge allows a slash in an owner name, and servers that decode
// %2F would read it as another path level.
func Segment(s string) (string, error) {
	if err := checkSegment(s); err != nil {
		return "", err
	}
	if strings.Contains(s, "/") {
		return "", fmt.Errorf("%w: slash in a name", ErrBadName)
	}
	return url.PathEscape(s), nil
}

// Path escapes a slash-separated path (a GitLab full path, a Hugging Face repo
// id) as a single segment, so "/" becomes %2F. Each part is checked as in Segment.
func Path(s string) (string, error) {
	for _, p := range strings.Split(s, "/") {
		if err := checkSegment(p); err != nil {
			return "", err
		}
	}
	return url.PathEscape(s), nil
}

// Segments escapes each part of a slash-separated path and keeps the slashes,
// for routes where the server expects them (Hugging Face "/api/models/ns/name").
func Segments(s string, want int) (string, error) {
	parts := strings.Split(s, "/")
	if want > 0 && len(parts) != want {
		return "", fmt.Errorf("%w: want %d segments", ErrBadName, want)
	}
	for i, p := range parts {
		e, err := Segment(p)
		if err != nil {
			return "", err
		}
		parts[i] = e
	}
	return strings.Join(parts, "/"), nil
}

func checkSegment(s string) error {
	if s == "" || s == "." || s == ".." {
		return fmt.Errorf("%w: empty or dot segment", ErrBadName)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: control character", ErrBadName)
		}
	}
	return nil
}
