package selfhosted

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// requestLog is the operator's record of every request sent to a company host:
// one JSON line per request with time, method, URL without query, status and
// body bytes. It is what the activity write-up quotes.
type requestLog struct {
	mu sync.Mutex
	f  *os.File
}

type logEntry struct {
	Time   string `json:"time"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	Bytes  int    `json:"bytes"`
	Error  string `json:"error,omitempty"`
}

func openRequestLog(path string) (*requestLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("request log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open request log: %w", err)
	}
	return &requestLog{f: f}, nil
}

// write records one request. logURL must already be in LogURL form, and errors
// built by the client never hold a query string or userinfo.
func (l *requestLog) write(t time.Time, method, logURL string, status, n int, reqErr error) error {
	e := logEntry{Time: t.UTC().Format(time.RFC3339Nano), Method: method, URL: logURL, Status: status, Bytes: n}
	if reqErr != nil {
		e.Error = reqErr.Error()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("request log: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("request log: %w", err)
	}
	return nil
}

func (l *requestLog) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
