// Package bigquery is a small BigQuery REST client built on the standard
// library. It exists for the GH Archive and force-push collectors, which read
// public datasets billed to the operator's own project, so every query is
// priced by a dry run and held against a byte budget before it may start.
//
// Credentials (a service-account key, an access token) are never written to an
// error, a log line or a struct dump.
package bigquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
)

// DefaultBaseURL is the REST root. Tests point Client.BaseURL at httptest.
var DefaultBaseURL = "https://bigquery.googleapis.com/bigquery/v2"

// Sentinels. The ones that wrap engine.ErrNotConfigured or engine.ErrOverBudget
// make the engine skip the job with a gap instead of burning retry attempts.
var (
	ErrNotConfigured = fmt.Errorf("bigquery: %w", engine.ErrNotConfigured)
	ErrAuth          = fmt.Errorf("bigquery credentials rejected: %w", engine.ErrNotConfigured)
	ErrBilling       = fmt.Errorf("bigquery billing disabled or project missing: %w", engine.ErrNotConfigured)
	ErrBytesLimit    = fmt.Errorf("bigquery bytes billed limit exceeded: %w", engine.ErrOverBudget)
	ErrOverBudget    = fmt.Errorf("bigquery byte budget: %w", engine.ErrOverBudget)
	ErrQuota         = fmt.Errorf("bigquery quota exceeded: %w", engine.ErrOverBudget)
	ErrBadQuery      = errors.New("bigquery rejected the query")
	ErrTransient     = errors.New("bigquery transient error")
	ErrTimeout       = errors.New("bigquery job did not finish before the deadline")
	ErrStopped       = errors.New("bigquery job was stopped")
)

// maxBody caps a response. BigQuery pages are limited to 10 MB.
const maxBody = 64 << 20

// Client is safe for concurrent use once built.
type Client struct {
	BaseURL  string
	Project  string // billing project, not the dataset owner
	Location string
	HTTP     *http.Client
	Auth     TokenSource

	PollTimeout  time.Duration // server-side long poll per call
	PollInterval time.Duration // pause between polls, so a server that answers at once is not hammered
	MaxWait      time.Duration // wall clock for one job, then it is cancelled
	PageSize     int
	Retries      int
	RetryBase    time.Duration
}

// New checks the project and location (both go into URL paths) and returns a
// client with production defaults.
func New(project, location string, auth TokenSource) (*Client, error) {
	if err := checkProject(project); err != nil {
		return nil, err
	}
	if location == "" {
		location = "US"
	}
	if !locationRe.MatchString(location) {
		return nil, fmt.Errorf("%w: MUNCHER_BQ_LOCATION %q is not a location name", ErrNotConfigured, location)
	}
	if auth == nil {
		return nil, fmt.Errorf("%w: no credentials", ErrNotConfigured)
	}
	return &Client{
		BaseURL:      DefaultBaseURL,
		Project:      project,
		Location:     location,
		HTTP:         noRedirectClient(5 * time.Minute),
		Auth:         auth,
		PollTimeout:  60 * time.Second,
		PollInterval: time.Second,
		MaxWait:      30 * time.Minute,
		PageSize:     10000,
		Retries:      4,
		RetryBase:    2 * time.Second,
	}, nil
}

// FromEnv builds a client from MUNCHER_BQ_PROJECT, MUNCHER_BQ_LOCATION and the
// credential chain of NewTokenSource.
func FromEnv() (*Client, error) {
	project := keys.Get("MUNCHER_BQ_PROJECT")
	if project == "" {
		return nil, fmt.Errorf("%w: set MUNCHER_BQ_PROJECT (billing project) and GOOGLE_APPLICATION_CREDENTIALS, MUNCHER_BQ_TOKEN or gcloud application-default login", ErrNotConfigured)
	}
	auth, err := NewTokenSource(keys.Get)
	if err != nil {
		return nil, err
	}
	return New(project, strings.TrimSpace(os.Getenv("MUNCHER_BQ_LOCATION")), auth)
}

// noRedirectClient refuses every redirect. The BigQuery and token endpoints
// never redirect, and following one could carry the bearer elsewhere.
func noRedirectClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirect refused")
		},
	}
}

// APIError is a Google error envelope, mapped to one of the sentinels.
type APIError struct {
	Status  int
	Reason  string
	Message string
	kind    error
}

func (e *APIError) Error() string {
	msg := e.Message
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return fmt.Sprintf("bigquery: HTTP %d %s: %s", e.Status, e.Reason, msg)
}

// Unwrap exposes the sentinel, so errors.Is works on the engine sentinels too.
func (e *APIError) Unwrap() error { return e.kind }

type errorProto struct {
	Reason   string `json:"reason"`
	Location string `json:"location"`
	Message  string `json:"message"`
}

type envelope struct {
	Error struct {
		Code    int          `json:"code"`
		Message string       `json:"message"`
		Status  string       `json:"status"`
		Errors  []errorProto `json:"errors"`
	} `json:"error"`
}

// parseError reads a Google error envelope. A body that is not one still gives
// an APIError classified by the HTTP status alone.
func parseError(status int, body []byte) *APIError {
	var env envelope
	_ = json.Unmarshal(body, &env)
	e := &APIError{Status: status, Message: env.Error.Message}
	if len(env.Error.Errors) > 0 {
		e.Reason = env.Error.Errors[0].Reason
		if e.Message == "" {
			e.Message = env.Error.Errors[0].Message
		}
	}
	if e.Reason == "" {
		e.Reason = env.Error.Status
	}
	e.kind = classify(status, e.Reason, e.Message)
	return e
}

// classify maps a reason (or failing that the status) to a sentinel. The
// reasons are those of the BigQuery error table.
func classify(status int, reason, message string) error {
	switch reason {
	case "bytesBilledLimitExceeded":
		return ErrBytesLimit
	case "billingNotEnabled":
		return ErrBilling
	case "quotaExceeded":
		return ErrQuota
	case "accessDenied", "required", "authError", "unauthorized", "UNAUTHENTICATED", "PERMISSION_DENIED":
		return ErrAuth
	case "invalidQuery", "invalid", "resourcesExceeded", "billingTierLimitExceeded", "responseTooLarge", "timeout", "duplicate":
		return ErrBadQuery
	case "rateLimitExceeded", "backendError", "internalError", "jobBackendError", "jobInternalError":
		return ErrTransient
	case "stopped":
		return ErrStopped
	case "notFound":
		// A missing billing project is a setup problem. A missing table or a
		// wrong location is a query problem.
		if strings.HasPrefix(message, "Not found: Project") {
			return ErrBilling
		}
		return ErrBadQuery
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ErrAuth
	case status == http.StatusTooManyRequests || status >= 500:
		return ErrTransient
	case status == http.StatusNotFound:
		return ErrBadQuery
	}
	return errors.New("bigquery request failed")
}

// retryable reports whether an idempotent call may be repeated.
func retryable(err error) bool {
	return errors.Is(err, ErrTransient)
}

// call sends one request with a bearer token. A 401 drops the cached token and
// tries once more. Transient errors are retried only when idempotent is set:
// jobs.query is not, because a repeat could start a second billed job.
func (c *Client) call(ctx context.Context, method, rawURL string, body any, idempotent bool, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("bigquery: encode request: %w", err)
		}
	}
	refreshed := false
	for attempt := 0; ; attempt++ {
		err := c.once(ctx, method, rawURL, payload, out)
		var api *APIError
		if errors.As(err, &api) && api.Status == http.StatusUnauthorized && !refreshed {
			refreshed = true
			c.Auth.Invalidate()
			continue
		}
		if err == nil || !idempotent || !retryable(err) || attempt >= c.Retries {
			return err
		}
		if werr := sleepCtx(ctx, c.RetryBase<<attempt); werr != nil {
			return werr
		}
	}
}

func (c *Client) once(ctx context.Context, method, rawURL string, payload []byte, out any) error {
	tok, err := c.Auth.Token(ctx)
	if err != nil {
		return err
	}
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return fmt.Errorf("bigquery: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// url.Error repeats the URL. Ours hold no secret, but keep only the
		// cause so the text stays short.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return fmt.Errorf("%w: %s %s: %v", ErrTransient, method, redactURL(rawURL), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("%w: read response: %v", ErrTransient, err)
	}
	if len(data) > maxBody {
		return fmt.Errorf("bigquery: response over %d bytes", maxBody)
	}
	if resp.StatusCode/100 != 2 {
		return parseError(resp.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("bigquery: decode response: %w", err)
	}
	return nil
}

// redactURL drops the query string from a URL before it goes into an error.
func redactURL(raw string) string {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		return raw[:i]
	}
	return raw
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
