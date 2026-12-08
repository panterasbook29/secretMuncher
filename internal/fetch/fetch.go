// Package fetch is the shared HTTP layer: per-host pacing, retries that honor
// Retry-After, a body size cap, and an on-disk archive of raw responses so every
// piece of evidence can be traced to the bytes it came from.
package fetch

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// DefaultUA is deliberately generic: no operator or customer details leave the box.
const DefaultUA = "secretMuncher/0.1 (+https://github.com/panterasbook29/secretMuncher)"

// ErrGiveUp is returned when retries or the wait budget are exhausted.
var ErrGiveUp = errors.New("gave up after retries")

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

	mu   sync.Mutex
	next map[string]time.Time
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

func (c *Client) pace(ctx context.Context, host string, interval time.Duration) error {
	c.mu.Lock()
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

// Once performs a single request with pacing but no retries.
func (c *Client) Once(ctx context.Context, req *http.Request) (*Response, error) {
	if err := c.pace(ctx, req.URL.Host, c.MinInterval); err != nil {
		return nil, err
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.UA)
	}
	resp, err := c.HTTP.Do(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBody+1))
	if err != nil {
		return nil, err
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

// Do performs a request, retrying network errors, 429, 5xx and rate-limited 403s.
// newReq must build a fresh request each call (bodies are not reusable).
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
		wait := time.Duration(1<<attempt) * time.Second
		if err != nil {
			last = err
		} else {
			last = fmt.Errorf("HTTP %d from %s", r.Status, r.URL)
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
	return nil, fmt.Errorf("%w: %v", ErrGiveUp, last)
}

// Get is a convenience GET with retries and optional headers.
func (c *Client) Get(ctx context.Context, url string, headers map[string]string) (*Response, error) {
	return c.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req, nil
	})
}
