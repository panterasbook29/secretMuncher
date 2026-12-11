package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

var payload = bytes.Repeat([]byte("synthetic-artifact-bytes."), 40) // 1000 bytes

func sha256Of(b []byte) Digest {
	s := sha256.Sum256(b)
	return Digest("sha256:" + hex.EncodeToString(s[:]))
}

func sriOf(b []byte) Digest {
	s := sha512.Sum512(b)
	return Digest("sha512-" + base64.StdEncoding.EncodeToString(s[:]))
}

// artifactServer serves payload at /full, and payload with chunked encoding
// (no Content-Length) at /chunked. Every response is checked for auth.
func artifactServer(t *testing.T, n *fakeNet, host string, body []byte) *hostServer {
	return n.serve(t, host, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked" {
			w.Write(body[:len(body)/2])
			w.(http.Flusher).Flush()
			w.Write(body[len(body)/2:])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body)
	})
}

func TestDownloadOK(t *testing.T) {
	n := newFakeNet()
	srv := artifactServer(t, n, "reg.test", payload)
	c := n.client(t)
	c.RawDir = t.TempDir()
	for _, want := range []Digest{"", sha256Of(payload), sriOf(payload), "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA= " + sriOf(payload)} {
		for _, path := range []string{"/full", "/chunked"} {
			var buf bytes.Buffer
			got, err := c.Download(context.Background(), "http://reg.test"+path+"?"+signedQuery, &buf, int64(len(payload)), want)
			if err != nil || got != int64(len(payload)) || !bytes.Equal(buf.Bytes(), payload) {
				t.Fatalf("%s %q: n=%d err=%v", path, want, got, err)
			}
		}
	}
	for _, h := range srv.headers() {
		for k := range h {
			if sensitiveHeader(k) {
				t.Errorf("download sent %s", k)
			}
		}
		if h.Get("Accept-Encoding") != "identity" {
			t.Errorf("Accept-Encoding = %q", h.Get("Accept-Encoding"))
		}
	}
	entries, _ := os.ReadDir(c.RawDir)
	if len(entries) != 0 {
		t.Errorf("download archived %d entries under raw/", len(entries))
	}
}

func TestDownloadOverCap(t *testing.T) {
	n := newFakeNet()
	artifactServer(t, n, "reg.test", payload)
	c := n.client(t)
	limit := int64(len(payload) - 1) // one byte under the body
	for _, path := range []string{"/full", "/chunked"} {
		var buf bytes.Buffer
		_, err := c.Download(context.Background(), "http://reg.test"+path+"?"+signedQuery, &buf, limit, "")
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("%s: err = %v, want ErrTooLarge", path, err)
		}
		assertNoSecret(t, err.Error())
		if int64(buf.Len()) > limit {
			t.Errorf("%s: writer got %d bytes, cap %d", path, buf.Len(), limit)
		}

		dir := t.TempDir()
		_, err = c.DownloadFile(context.Background(), "http://reg.test"+path, filepath.Join(dir, "a.tgz"), limit, "")
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("%s file: err = %v", path, err)
		}
		assertEmptyDir(t, dir)
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("partial file left behind: %s", e.Name())
	}
}

func TestDownloadFile(t *testing.T) {
	n := newFakeNet()
	artifactServer(t, n, "reg.test", payload)
	c := n.client(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "pkg.tgz")
	if _, err := c.DownloadFile(context.Background(), "http://reg.test/chunked", dst, 1<<20, sriOf(payload)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, payload) {
		t.Fatal("file content differs")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temp files left: %d entries", len(entries))
	}
}

func TestDownloadDigestMismatch(t *testing.T) {
	n := newFakeNet()
	artifactServer(t, n, "reg.test", payload)
	c := n.client(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "pkg.tgz")
	if err := os.WriteFile(dst, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrong := []Digest{sha256Of([]byte("other")), sriOf([]byte("other")), "sha512-" + Digest(base64.StdEncoding.EncodeToString(make([]byte, 64)))}
	for _, want := range wrong {
		_, err := c.DownloadFile(context.Background(), "http://reg.test/full?"+signedQuery, dst, 1<<20, want)
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("%q: err = %v", want, err)
		}
		assertNoSecret(t, err.Error())
	}
	if b, _ := os.ReadFile(dst); string(b) != "previous" {
		t.Errorf("failed download replaced the existing file")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temp files left: %d entries", len(entries))
	}
	if _, err := c.Download(context.Background(), "http://reg.test/full", &bytes.Buffer{}, 1<<20, "md5:abc"); !errors.Is(err, ErrBadDigest) {
		t.Errorf("bad digest form: %v", err)
	}
}

func TestDownloadStall(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	n := newFakeNet()
	n.serve(t, "slow.test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/headers" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte("first bytes"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	c := n.client(t)
	c.StallTimeout = 200 * time.Millisecond
	for _, path := range []string{"/body", "/headers"} {
		dir := t.TempDir()
		start := time.Now()
		_, err := c.DownloadFile(context.Background(), "http://slow.test"+path+"?"+signedQuery, filepath.Join(dir, "x"), 1<<20, "")
		if !errors.Is(err, ErrStalled) {
			t.Fatalf("%s: err = %v, want ErrStalled", path, err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: stall detected after %s", path, d)
		}
		assertNoSecret(t, err.Error())
		assertEmptyDir(t, dir)
	}
}

func TestDownloadRefusals(t *testing.T) {
	n := newFakeNet()
	srv := artifactServer(t, n, "reg.test", payload)
	n.serve(t, "api.test", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-reg":
			http.Redirect(w, r, "http://reg.test/full?"+signedQuery, http.StatusFound)
		case "/missing":
			http.NotFound(w, r)
		}
	})
	c := n.client(t)
	ctx := context.Background()
	if _, err := c.Download(ctx, "http://u:SECRETPW@reg.test/full", &bytes.Buffer{}, 1<<20, ""); !errors.Is(err, ErrCredentialURL) {
		t.Errorf("userinfo: %v", err)
	}
	if _, err := c.Download(ctx, "file:///etc/hostname", &bytes.Buffer{}, 1<<20, ""); err == nil {
		t.Error("file scheme accepted")
	}
	if _, err := c.Download(ctx, "http://reg.test/full", &bytes.Buffer{}, 0, ""); err == nil {
		t.Error("zero cap accepted")
	}
	if srv.hits.Load() != 0 {
		t.Errorf("refused downloads reached the server")
	}
	_, err := c.Download(ctx, "http://api.test/missing?"+signedQuery, &bytes.Buffer{}, 1<<20, "")
	if err == nil {
		t.Fatal("404 succeeded")
	}
	assertNoSecret(t, err.Error())

	// A redirect to another host is followed (no credentials are sent) but
	// the guard still sees the hop.
	var buf bytes.Buffer
	if _, err := c.Download(ctx, "http://api.test/to-reg", &buf, 1<<20, sha256Of(payload)); err != nil {
		t.Fatalf("redirected download: %v", err)
	}
	c.Guard = refuse("reg.test")
	_, err = c.Download(ctx, "http://api.test/to-reg", &bytes.Buffer{}, 1<<20, "")
	if !errors.Is(err, ErrGuard) {
		t.Fatalf("guarded hop: %v", err)
	}
	assertNoSecret(t, err.Error())
}

func TestDownloadRetriesBeforeBody(t *testing.T) {
	n := newFakeNet()
	var calls atomic.Int64
	n.serve(t, "reg.test", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write(payload)
	})
	c := n.client(t)
	c.MaxRetries = 1
	var buf bytes.Buffer
	if _, err := c.Download(context.Background(), "http://reg.test/x", &buf, 1<<20, ""); err != nil || calls.Load() != 2 {
		t.Fatalf("err %v, calls %d", err, calls.Load())
	}
	if !bytes.Equal(buf.Bytes(), payload) {
		t.Error("retried body differs")
	}
}

// slowWriter blocks on its first write, as a consumer behind a pipe may.
type slowWriter struct {
	bytes.Buffer
	delay time.Duration
	once  bool
}

func (w *slowWriter) Write(p []byte) (int, error) {
	if !w.once {
		w.once = true
		time.Sleep(w.delay)
	}
	return w.Buffer.Write(p)
}

// Time spent in the caller's writer is not a server stall.
func TestDownloadSlowWriterIsNotStall(t *testing.T) {
	n := newFakeNet()
	n.serve(t, "reg.test", func(w http.ResponseWriter, r *http.Request) {
		// Two flushes, so the body needs a second Read after the slow write.
		w.Write(payload[:500])
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		w.Write(payload[500:])
	})
	c := n.client(t)
	c.StallTimeout = 100 * time.Millisecond
	w := &slowWriter{delay: 400 * time.Millisecond}
	got, err := c.Download(context.Background(), "http://reg.test/x", w, 1<<20, sha256Of(payload))
	if err != nil || got != int64(len(payload)) || !bytes.Equal(w.Bytes(), payload) {
		t.Errorf("n=%d err=%v", got, err)
	}
}
