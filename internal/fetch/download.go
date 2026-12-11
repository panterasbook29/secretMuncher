package fetch

import (
	"context"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// ErrTooLarge means a download exceeded its byte cap.
var ErrTooLarge = errors.New("download over size cap")

// ErrStalled means a download received no bytes for StallTimeout.
var ErrStalled = errors.New("download stalled")

const (
	defaultStall           = 30 * time.Second
	defaultDownloadTimeout = 15 * time.Minute
)

// Download streams url into w and returns the number of bytes written.
//
// It is the only way to fetch an artifact (a package tarball, a logs zip):
//   - no auth header is sent and a URL with userinfo is refused, because the
//     URL often comes from registry metadata or a signed redirect;
//   - nothing is archived under RawDir and MaxBody does not apply;
//   - more than maxBytes is ErrTooLarge, and w never receives more than
//     maxBytes;
//   - when want is set, the bytes must hash to it (ErrDigestMismatch);
//   - a server silent for StallTimeout ends it with ErrStalled;
//   - errors never hold the URL query, which may be a signature.
//
// On error w may hold a prefix of the body: the caller discards it.
// DownloadFile does that for files. Pacing, the guard and the redirect rules
// are those of Once. A 429, 5xx or network error before the body starts is
// retried like Do.
func (c *Client) Download(ctx context.Context, rawURL string, w io.Writer, maxBytes int64, want Digest) (int64, error) {
	if maxBytes <= 0 {
		return 0, fmt.Errorf("download: maxBytes must be positive")
	}
	spec, err := parseDigest(want)
	if err != nil {
		return 0, fmt.Errorf("download: %w", err)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, fmt.Errorf("download: unparsable url")
	}
	where := redacted(u)
	if u.Scheme != "https" && u.Scheme != "http" {
		return 0, fmt.Errorf("download %s: unsupported scheme", where)
	}
	if u.User != nil {
		return 0, fmt.Errorf("download %s: %w", where, ErrCredentialURL)
	}
	timeout := c.DownloadTimeout
	if timeout <= 0 {
		timeout = defaultDownloadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dl, err := c.openDownload(ctx, u, where)
	if err != nil {
		return 0, err
	}
	defer dl.close()
	if dl.resp.ContentLength > maxBytes {
		return 0, fmt.Errorf("download %s: %w (%d bytes announced, cap %d)", where, ErrTooLarge, dl.resp.ContentLength, maxBytes)
	}
	return c.copyBody(dl, w, maxBytes, spec, where)
}

func (c *Client) stallTimeout() time.Duration {
	if c.StallTimeout > 0 {
		return c.StallTimeout
	}
	return defaultStall
}

// dlResp is a response whose request context the stall timer can cancel.
type dlResp struct {
	resp   *http.Response
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func (d *dlResp) close() {
	d.resp.Body.Close()
	d.cancel(nil)
}

// failure turns a copy error into one that names its real cause.
func (d *dlResp) failure(where string, n int64, err error) error {
	switch cause := context.Cause(d.ctx); {
	case errors.Is(cause, ErrStalled):
		return fmt.Errorf("download %s: %w after %d bytes", where, ErrStalled, n)
	case cause != nil:
		return fmt.Errorf("download %s: %w", where, cause)
	}
	return fmt.Errorf("download %s: %w", where, scrubErr(err))
}

// openDownload sends the GET, retrying 429, 5xx and network errors while no
// body byte has been handed to the caller. It returns a 2xx response.
func (c *Client) openDownload(ctx context.Context, u *url.URL, where string) (*dlResp, error) {
	var last error
	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		dl, err := c.downloadOnce(ctx, u)
		wait := time.Duration(1<<attempt) * time.Second
		switch {
		case err != nil:
			if Permanent(err) || ctx.Err() != nil {
				return nil, fmt.Errorf("download %s: %w", where, err)
			}
			last = err
		case dl.resp.StatusCode >= 200 && dl.resp.StatusCode < 300:
			return dl, nil
		default:
			status, header := dl.resp.StatusCode, dl.resp.Header
			drain(dl)
			if status != 429 && status < 500 {
				// Typed, so a caller can tell a missing file from a refusal.
				return nil, fmt.Errorf("download %s: %w", where, &HTTPError{Status: status})
			}
			last = fmt.Errorf("HTTP %d", status)
			if ra := RetryAfter(header); ra > 0 {
				if ra > c.MaxWait {
					return nil, fmt.Errorf("download %s: %w: server asked to wait %s", where, ErrGiveUp, ra.Round(time.Second))
				}
				wait = ra
			}
		}
		if attempt == c.MaxRetries {
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("download %s: %w", where, ctx.Err())
		case <-time.After(wait):
		}
	}
	return nil, fmt.Errorf("download %s: %w: %w", where, ErrGiveUp, last)
}

func (c *Client) downloadOnce(ctx context.Context, u *url.URL) (*dlResp, error) {
	if err := c.checkHost(ctx, u); err != nil {
		return nil, err
	}
	if err := c.pace(ctx, u.Host, c.intervalFor(u)); err != nil {
		return nil, err
	}
	actx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(actx, http.MethodGet, u.String(), nil)
	if err != nil {
		cancel(nil)
		return nil, scrubErr(err)
	}
	req.Header.Set("User-Agent", c.UA)
	// identity keeps the transport from decompressing: the digest covers the
	// bytes the registry published, not a decoded form.
	req.Header.Set("Accept-Encoding", "identity")
	hc := c.httpClient()
	// The download has its own deadline and stall timer. The client-wide
	// timeout would cut a large file on a slow link.
	hc.Timeout = 0
	timer := time.AfterFunc(c.stallTimeout(), func() { cancel(ErrStalled) })
	resp, err := hc.Do(req)
	timer.Stop()
	if err != nil {
		if errors.Is(context.Cause(actx), ErrStalled) {
			err = fmt.Errorf("%w waiting for response headers", ErrStalled)
		}
		cancel(nil)
		return nil, scrubErr(err)
	}
	return &dlResp{resp: resp, ctx: actx, cancel: cancel}, nil
}

func drain(d *dlResp) {
	_, _ = io.Copy(io.Discard, io.LimitReader(d.resp.Body, 64<<10))
	d.close()
}

// copyBody copies at most maxBytes into w, hashing as it goes, and then
// reads one more byte to tell "exactly maxBytes" from "more than maxBytes".
func (c *Client) copyBody(dl *dlResp, w io.Writer, maxBytes int64, spec *digestSpec, where string) (int64, error) {
	body := newStallReader(dl.resp.Body, c.stallTimeout(), dl.cancel)
	defer body.stop()
	dst := w
	var h hash.Hash
	if spec != nil {
		h = spec.algo.new()
		dst = io.MultiWriter(w, h)
	}
	n, err := io.Copy(dst, io.LimitReader(body, maxBytes))
	if err == nil && n == maxBytes {
		var one [1]byte
		m, rerr := io.ReadFull(body, one[:])
		if m > 0 {
			return n, fmt.Errorf("download %s: %w (cap %d bytes)", where, ErrTooLarge, maxBytes)
		}
		if !errors.Is(rerr, io.EOF) {
			err = rerr
		}
	}
	if err != nil {
		return n, dl.failure(where, n, err)
	}
	if spec != nil {
		if err := spec.check(h.Sum(nil)); err != nil {
			return n, fmt.Errorf("download %s: %w", where, err)
		}
	}
	return n, nil
}

// stallReader cancels the request when one Read waits on the server for the
// stall interval, which unblocks a Read stuck on a silent server. The timer
// runs only inside Read: time the caller's writer spends (a slow disk, a
// consumer behind a pipe) is not the server stalling.
type stallReader struct {
	r     io.Reader
	d     time.Duration
	timer *time.Timer
}

func newStallReader(r io.Reader, d time.Duration, cancel context.CancelCauseFunc) *stallReader {
	t := time.AfterFunc(d, func() { cancel(ErrStalled) })
	t.Stop()
	return &stallReader{r: r, d: d, timer: t}
}

func (s *stallReader) Read(p []byte) (int, error) {
	s.timer.Reset(s.d)
	n, err := s.r.Read(p)
	s.timer.Stop()
	return n, err
}

func (s *stallReader) stop() { s.timer.Stop() }

// DownloadFile downloads url to path through a temp file in the same
// directory, renamed into place only after the size and digest checks pass.
// On any error no file is left behind and an existing file at path is kept.
func (c *Client) DownloadFile(ctx context.Context, rawURL, path string, maxBytes int64, want Digest) (int64, error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".part-*")
	if err != nil {
		return 0, fmt.Errorf("download: temp file: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	n, err := c.Download(ctx, rawURL, f, maxBytes, want)
	if err != nil {
		return n, err
	}
	if err := f.Close(); err != nil {
		return n, fmt.Errorf("download: close temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return n, fmt.Errorf("download: rename into place: %w", err)
	}
	ok = true
	return n, nil
}
