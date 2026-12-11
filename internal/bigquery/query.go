package bigquery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// ErrJobMismatch means a stored job belongs to a different query.
var ErrJobMismatch = errors.New("bigquery: stored job is for a different query")

// Query is GoogleSQL text plus named parameters. Only table names and
// _TABLE_SUFFIX literals may be spliced into SQL, and only after the checks
// in sql.go. Every other value is a Param.
type Query struct {
	SQL    string
	Params []Param
}

// Param is a typed named parameter. Build it with the constructors below.
type Param struct {
	Name  string     `json:"name"`
	Type  paramType  `json:"parameterType"`
	Value paramValue `json:"parameterValue"`
}

type paramType struct {
	Type      string     `json:"type"`
	ArrayType *paramType `json:"arrayType,omitempty"`
}

type paramValue struct {
	Value       *string      `json:"value,omitempty"`
	ArrayValues []paramValue `json:"arrayValues,omitempty"`
}

func scalar(name, typ, v string) Param {
	return Param{Name: name, Type: paramType{Type: typ}, Value: paramValue{Value: &v}}
}

// StringParam is a STRING parameter.
func StringParam(name, v string) Param { return scalar(name, "STRING", v) }

// Int64Param is an INT64 parameter.
func Int64Param(name string, v int64) Param { return scalar(name, "INT64", strconv.FormatInt(v, 10)) }

// BoolParam is a BOOL parameter.
func BoolParam(name string, v bool) Param { return scalar(name, "BOOL", strconv.FormatBool(v)) }

// TimestampParam is a TIMESTAMP parameter (sent in UTC).
func TimestampParam(name string, t time.Time) Param {
	return scalar(name, "TIMESTAMP", t.UTC().Format("2006-01-02 15:04:05.999999+00:00"))
}

// DateParam is a DATE parameter (the UTC calendar day of t).
func DateParam(name string, t time.Time) Param {
	return scalar(name, "DATE", t.UTC().Format("2006-01-02"))
}

// StringArrayParam is an ARRAY<STRING> parameter. It must not be empty: an
// empty array has no arrayValues on the wire, and how BigQuery reads that is
// not documented.
func StringArrayParam(name string, vs []string) Param {
	p := Param{Name: name, Type: paramType{Type: "ARRAY", ArrayType: &paramType{Type: "STRING"}}}
	for _, v := range vs {
		v := v
		p.Value.ArrayValues = append(p.Value.ArrayValues, paramValue{Value: &v})
	}
	return p
}

func (q Query) validate() error {
	if q.SQL == "" {
		return errors.New("bigquery: empty query")
	}
	seen := map[string]bool{}
	for _, p := range q.Params {
		if !paramRe.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("bigquery: bad or duplicate parameter name %q", truncate(p.Name, 40))
		}
		seen[p.Name] = true
		if p.Type.Type == "ARRAY" && len(p.Value.ArrayValues) == 0 {
			return fmt.Errorf("bigquery: array parameter %s is empty", p.Name)
		}
		if p.Type.Type != "ARRAY" && p.Value.Value == nil {
			return fmt.Errorf("bigquery: parameter %s has no value", p.Name)
		}
	}
	return nil
}

// hash binds an estimate and a stored job to the exact SQL and parameters.
func (q Query) hash() string {
	b, _ := json.Marshal(struct {
		SQL    string  `json:"sql"`
		Params []Param `json:"params"`
	}{q.SQL, q.Params})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type formatOptions struct {
	UseInt64Timestamp bool `json:"useInt64Timestamp"`
}

// queryRequest is QueryRequest. useLegacySql has no omitempty on purpose:
// the API default is true, and legacy SQL would ignore the parameters.
type queryRequest struct {
	Query              string            `json:"query"`
	UseLegacySQL       bool              `json:"useLegacySql"`
	ParameterMode      string            `json:"parameterMode,omitempty"`
	QueryParameters    []Param           `json:"queryParameters,omitempty"`
	DryRun             bool              `json:"dryRun,omitempty"`
	MaximumBytesBilled string            `json:"maximumBytesBilled,omitempty"`
	TimeoutMs          int64             `json:"timeoutMs,omitempty"`
	MaxResults         int               `json:"maxResults,omitempty"`
	Location           string            `json:"location"`
	FormatOptions      *formatOptions    `json:"formatOptions,omitempty"`
	RequestID          string            `json:"requestId,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
}

type jobRef struct {
	ProjectID string `json:"projectId"`
	JobID     string `json:"jobId"`
	Location  string `json:"location"`
}

// queryResponse covers QueryResponse and GetQueryResultsResponse.
type queryResponse struct {
	JobComplete         bool              `json:"jobComplete"`
	JobReference        *jobRef           `json:"jobReference"`
	Schema              *Schema           `json:"schema"`
	Rows                []json.RawMessage `json:"rows"`
	TotalRows           string            `json:"totalRows"`
	PageToken           string            `json:"pageToken"`
	TotalBytesProcessed string            `json:"totalBytesProcessed"`
	TotalBytesBilled    string            `json:"totalBytesBilled"`
	Errors              []errorProto      `json:"errors"`
}

// Page is one page of a job's results.
type Page struct {
	Complete       bool
	Schema         Schema
	Rows           []Row
	PageToken      string
	TotalRows      int64
	BytesProcessed int64
	BytesBilled    int64 // -1 when the response did not say
}

func (c *Client) build(q Query, dry bool) (*queryRequest, error) {
	if err := q.validate(); err != nil {
		return nil, err
	}
	req := &queryRequest{Query: q.SQL, Location: c.Location, DryRun: dry}
	if len(q.Params) > 0 {
		req.ParameterMode, req.QueryParameters = "NAMED", q.Params
	}
	return req, nil
}

func (c *Client) projectURL(parts ...string) string {
	u := c.BaseURL + "/projects/" + url.PathEscape(c.Project)
	for _, p := range parts {
		u += "/" + url.PathEscape(p)
	}
	return u
}

// DryRun prices a query without running it (dry runs are not billed). A
// response without totalBytesProcessed is an error: the budget never guesses.
func (c *Client) DryRun(ctx context.Context, q Query) (Estimate, error) {
	req, err := c.build(q, true)
	if err != nil {
		return Estimate{}, err
	}
	var resp queryResponse
	if err := c.call(ctx, http.MethodPost, c.projectURL("queries"), req, true, &resp); err != nil {
		return Estimate{}, fmt.Errorf("dry run: %w", err)
	}
	n, err := strconv.ParseInt(resp.TotalBytesProcessed, 10, 64)
	if err != nil || n < 0 {
		return Estimate{}, errors.New("bigquery: dry run returned no usable totalBytesProcessed")
	}
	return Estimate{Bytes: n, hash: q.hash()}, nil
}

// Query starts the job (jobs.query) under a reservation from Budget.Reserve,
// which in turn needs a DryRun estimate of this same query. The reservation's
// size is sent as maximumBytesBilled, so BigQuery itself refuses, without
// charge, a job that would bill more than was reserved. The reservation's
// requestId is sent too. Persist r.Job() before the call and again after it.
func (c *Client) Query(ctx context.Context, q Query, r *Reservation) (*Page, error) {
	if r == nil || !r.live() {
		return nil, errors.New("bigquery: Query needs a live reservation")
	}
	if r.Job().QueryHash != q.hash() {
		return nil, ErrJobMismatch
	}
	r.mu.Lock()
	j, started := r.job, r.startedOnce()
	r.mu.Unlock()
	if started || j.JobID != "" {
		return nil, errors.New("bigquery: this reservation already started a job, poll it instead")
	}
	req, err := c.build(q, false)
	if err != nil {
		return nil, err
	}
	req.RequestID = j.RequestID
	req.MaximumBytesBilled = strconv.FormatInt(j.Reserved, 10)
	req.TimeoutMs = c.PollTimeout.Milliseconds()
	req.MaxResults = c.PageSize
	req.FormatOptions = &formatOptions{UseInt64Timestamp: true}
	req.Labels = map[string]string{"tool": "muncher", "muncher_request": j.RequestID}
	var resp queryResponse
	// Not idempotent: a retry here could start a second billed job.
	if err := c.call(ctx, http.MethodPost, c.projectURL("queries"), req, false, &resp); err != nil {
		return nil, fmt.Errorf("start query: %w", err)
	}
	if resp.JobReference == nil || !jobIDRe.MatchString(resp.JobReference.JobID) {
		return nil, errors.New("bigquery: jobs.query returned no usable jobReference")
	}
	loc := resp.JobReference.Location
	if loc == "" || !locationRe.MatchString(loc) {
		loc = c.Location
	}
	r.setJobID(resp.JobReference.JobID, loc)
	return toPage(&resp, nil)
}

// startedOnce marks the reservation as used. The caller holds r.mu.
func (r *Reservation) startedOnce() bool {
	was := r.started
	r.started = true
	return was
}

// Poll calls jobs.getQueryResults on a started job until it completes. After
// MaxWait it cancels the job and returns ErrTimeout. It never starts a job.
func (c *Client) Poll(ctx context.Context, r *Reservation) (*Page, error) {
	j := r.Job()
	if !jobIDRe.MatchString(j.JobID) {
		return nil, errors.New("bigquery: Poll needs a started job")
	}
	deadline := time.Now().Add(c.MaxWait)
	for {
		wait := c.PollTimeout
		if left := time.Until(deadline); left < wait {
			wait = left
		}
		if wait <= 0 {
			_ = c.cancel(ctx, j)
			return nil, fmt.Errorf("%w: job %s after %s (cancelled, it may still be billed)", ErrTimeout, j.JobID, c.MaxWait)
		}
		page, err := c.results(ctx, j, "", wait, nil)
		if err != nil {
			return nil, err
		}
		if page.Complete {
			return page, nil
		}
		if err := sleepCtx(ctx, c.PollInterval); err != nil {
			return nil, err
		}
	}
}

// Pages hands every page of a completed job to fn, starting with first. The
// whole walk, fn included, is bounded by MaxWait, so a server that keeps
// handing out new page tokens cannot hold the job forever.
func (c *Client) Pages(ctx context.Context, r *Reservation, first *Page, fn func([]Row) error) error {
	if first == nil || !first.Complete {
		return errors.New("bigquery: Pages needs a completed first page")
	}
	j := r.Job()
	if err := fn(first.Rows); err != nil {
		return err
	}
	pctx, stop := context.WithTimeout(ctx, c.MaxWait)
	defer stop()
	schema := first.Schema
	seen := map[string]bool{}
	for tok := first.PageToken; tok != ""; {
		if seen[tok] {
			return errors.New("bigquery: page token repeated")
		}
		seen[tok] = true
		page, err := c.results(pctx, j, tok, c.PollTimeout, &schema)
		if err != nil {
			if ctx.Err() == nil && pctx.Err() != nil {
				return fmt.Errorf("%w: reading the pages of job %s took over %s", ErrTimeout, j.JobID, c.MaxWait)
			}
			return fmt.Errorf("page: %w", err)
		}
		if !page.Complete {
			return errors.New("bigquery: results page reported an incomplete job")
		}
		if err := fn(page.Rows); err != nil {
			return err
		}
		tok = page.PageToken
	}
	return nil
}

// results is one jobs.getQueryResults call.
func (c *Client) results(ctx context.Context, j Job, pageToken string, wait time.Duration, schema *Schema) (*Page, error) {
	v := url.Values{}
	v.Set("location", j.Location)
	if j.Location == "" {
		v.Set("location", c.Location)
	}
	v.Set("timeoutMs", strconv.FormatInt(wait.Milliseconds(), 10))
	v.Set("formatOptions.useInt64Timestamp", "true")
	if c.PageSize > 0 {
		v.Set("maxResults", strconv.Itoa(c.PageSize))
	}
	if pageToken != "" {
		v.Set("pageToken", pageToken)
	}
	var resp queryResponse
	if err := c.call(ctx, http.MethodGet, c.projectURL("queries", j.JobID)+"?"+v.Encode(), nil, true, &resp); err != nil {
		return nil, err
	}
	return toPage(&resp, schema)
}

// toPage decodes a response. A completed response with errors and no schema
// is a failed job.
func toPage(resp *queryResponse, fallback *Schema) (*Page, error) {
	p := &Page{Complete: resp.JobComplete, PageToken: resp.PageToken, BytesBilled: -1}
	p.TotalRows, _ = strconv.ParseInt(resp.TotalRows, 10, 64)
	p.BytesProcessed, _ = strconv.ParseInt(resp.TotalBytesProcessed, 10, 64)
	if n, err := strconv.ParseInt(resp.TotalBytesBilled, 10, 64); err == nil && n >= 0 {
		p.BytesBilled = n
	}
	if !p.Complete {
		return p, nil
	}
	s := resp.Schema
	if s == nil {
		s = fallback
	}
	if s == nil {
		if len(resp.Errors) > 0 {
			e := resp.Errors[0]
			return nil, &APIError{Status: http.StatusOK, Reason: e.Reason, Message: e.Message, kind: classify(http.StatusOK, e.Reason, e.Message)}
		}
		return nil, errors.New("bigquery: completed response has no schema")
	}
	p.Schema = *s
	rows, err := DecodeRows(*s, resp.Rows)
	if err != nil {
		return nil, err
	}
	p.Rows = rows
	return p, nil
}

// cancel asks BigQuery to stop a job. Cancelling may still bill the job.
func (c *Client) cancel(ctx context.Context, j Job) error {
	loc := j.Location
	if loc == "" {
		loc = c.Location
	}
	// A fresh context: the caller's may be the one that ran out.
	cctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer stop()
	u := c.projectURL("jobs", j.JobID, "cancel") + "?location=" + url.QueryEscape(loc)
	return c.call(cctx, http.MethodPost, u, nil, true, nil)
}

type jobResource struct {
	Statistics struct {
		Query struct {
			TotalBytesBilled string `json:"totalBytesBilled"`
		} `json:"query"`
	} `json:"statistics"`
}

// billed returns the bytes a completed job billed. When neither the response
// nor jobs.get says, it assumes the whole reservation was billed.
func (c *Client) billed(ctx context.Context, j Job, first *Page) int64 {
	if first.BytesBilled >= 0 {
		return first.BytesBilled
	}
	loc := j.Location
	if loc == "" {
		loc = c.Location
	}
	var jr jobResource
	u := c.projectURL("jobs", j.JobID) + "?location=" + url.QueryEscape(loc)
	if err := c.call(ctx, http.MethodGet, u, nil, true, &jr); err != nil {
		return j.Reserved
	}
	n, err := strconv.ParseInt(jr.Statistics.Query.TotalBytesBilled, 10, 64)
	if err != nil || n < 0 {
		return j.Reserved
	}
	return n
}

// newRequestID returns a random UUID (version 4), the form BigQuery suggests.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("bigquery: crypto/rand failed: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
