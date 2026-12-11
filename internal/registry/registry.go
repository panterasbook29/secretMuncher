// Package registry holds what the npm and PyPI clients share: the small HTTP
// seams they are built on, error classification, download URL checks, repo link
// parsing and version selection. The clients only read metadata. They download
// nothing: artifact URLs are handed back as data for fetch.Client.Download.
package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// Getter is the read side of fetch.Client. Tests point it at httptest.
type Getter interface {
	Get(ctx context.Context, url string, headers map[string]string) (*fetch.Response, error)
}

// Poster sends one request with a body. Only the PyPI XML-RPC call needs it.
type Poster interface {
	Post(ctx context.Context, url string, headers map[string]string, body []byte) (*fetch.Response, error)
}

// FetchPoster adapts a fetch.Client to Poster with the client's pacing and
// retries. The calls it carries are read-only, so a retry is harmless.
type FetchPoster struct{ C *fetch.Client }

// Post implements Poster.
func (p FetchPoster) Post(ctx context.Context, url string, headers map[string]string, body []byte) (*fetch.Response, error) {
	return p.C.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req, nil
	})
}

var (
	// ErrNotFound covers 404 and 410: unknown package, version, user or scope.
	ErrNotFound = errors.New("not found")
	// ErrRateLimited is matched by *RateLimitedError.
	ErrRateLimited = errors.New("rate limited")
	// ErrMalformed means a 2xx answer that is not the expected document.
	ErrMalformed = errors.New("malformed response")
	// ErrTooLarge means the body hit the fetch size cap and was cut.
	ErrTooLarge = errors.New("response too large")
	// ErrInvalidName is returned before any request for a name that is not
	// safe to put in a URL path.
	ErrInvalidName = errors.New("invalid name")
	// ErrUnsafeURL flags an artifact URL the caller must not download.
	ErrUnsafeURL = errors.New("unsafe download URL")
)

// RateLimitedError carries the wait the server asked for, 0 when it gave none.
type RateLimitedError struct {
	URL        string
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("rate limited by %s, retry after %s", e.URL, e.RetryAfter.Round(time.Second))
	}
	return "rate limited by " + e.URL
}

// Is makes errors.Is(err, ErrRateLimited) work.
func (e *RateLimitedError) Is(target error) bool { return target == ErrRateLimited }

// StatusError is any other non-2xx answer. Msg is the registry's own short
// error text when the body had one.
type StatusError struct {
	URL    string
	Status int
	Msg    string
}

func (e *StatusError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("HTTP %d from %s: %s", e.Status, e.URL, e.Msg)
	}
	return fmt.Sprintf("HTTP %d from %s", e.Status, e.URL)
}

// Check turns the result of a Getter or Poster call into nil (a usable 2xx
// body) or a classified error.
func Check(r *fetch.Response, err error) error {
	if err != nil {
		if rl := rateLimited(r, err); rl != nil {
			return rl
		}
		return err
	}
	if r == nil {
		return fmt.Errorf("%w: no response", ErrMalformed)
	}
	switch {
	case r.Status >= 200 && r.Status < 300:
		if r.Truncated {
			return fmt.Errorf("%w: %s", ErrTooLarge, r.URL)
		}
		return nil
	case r.Status == http.StatusNotFound || r.Status == http.StatusGone:
		return fmt.Errorf("%w: %s", ErrNotFound, r.URL)
	case r.Status == http.StatusTooManyRequests,
		r.Status == http.StatusForbidden && fetch.RetryAfter(r.Header) > 0:
		return &RateLimitedError{URL: r.URL, RetryAfter: fetch.RetryAfter(r.Header)}
	}
	return &StatusError{URL: r.URL, Status: r.Status, Msg: errorText(r.Body)}
}

// rateLimited recognizes a 429 that fetch.Client gave up on. fetch returns the
// response only when Retry-After was too long, and otherwise an ErrGiveUp that
// wraps a fetch.HTTPError with the last status.
func rateLimited(r *fetch.Response, err error) error {
	if r != nil && (r.Status == http.StatusTooManyRequests ||
		r.Status == http.StatusForbidden && fetch.RetryAfter(r.Header) > 0) {
		return fmt.Errorf("%w: %w", &RateLimitedError{URL: r.URL, RetryAfter: fetch.RetryAfter(r.Header)}, err)
	}
	var he *fetch.HTTPError
	if errors.Is(err, fetch.ErrGiveUp) && errors.As(err, &he) && he.Status == http.StatusTooManyRequests {
		return fmt.Errorf("%w: %w", ErrRateLimited, err)
	}
	return nil
}

// errorText pulls a short printable message out of an error body. npm uses
// {"error": ...}, PyPI {"message": ...}, and npm's version 404 a bare string.
func errorText(body []byte) string {
	var s string
	if json.Unmarshal(body, &s) != nil {
		var m struct {
			Error   Text `json:"error"`
			Message Text `json:"message"`
		}
		if json.Unmarshal(body, &m) != nil {
			return ""
		}
		s = string(m.Error)
		if s == "" {
			s = string(m.Message)
		}
	}
	return clip(s, 200)
}

// clip keeps at most n bytes of printable text so a hostile body cannot fill
// an error or a log line.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	if len(s) > n {
		cut := n
		for cut > 0 && !utf8Start(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return strings.TrimSpace(s)
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// DecodeJSON checks the response and decodes a JSON body into v. An HTML page
// where JSON was expected (a sign-in or bot-challenge page) is ErrMalformed.
func DecodeJSON(r *fetch.Response, err error, v any) error {
	if err := Check(r, err); err != nil {
		return err
	}
	if IsHTML(r) {
		return fmt.Errorf("%w: HTML instead of JSON from %s", ErrMalformed, r.URL)
	}
	if err := json.Unmarshal(r.Body, v); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrMalformed, r.URL, err)
	}
	return nil
}

// IsHTML reports whether the answer is an HTML page.
func IsHTML(r *fetch.Response) bool {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "text/html") {
		return true
	}
	b := bytes.TrimSpace(r.Body)
	return len(b) > 0 && b[0] == '<'
}

// Text is a string field that tolerates the other JSON scalar types old
// registry documents put in it. Objects, arrays and null become "".
type Text string

// UnmarshalJSON implements json.Unmarshaler.
func (t *Text) UnmarshalJSON(b []byte) error {
	*t = ""
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*t = Text(s)
	case 't', 'f', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		*t = Text(b)
	}
	return nil
}
