package selfhosted

import (
	"bufio"
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// readHdr parses a saved `curl -D` header file: a status line, then headers.
func readHdr(t testing.TB, name string) (int, http.Header) {
	t.Helper()
	sc := bufio.NewScanner(bytes.NewReader(readTestdata(t, name)))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	if !sc.Scan() {
		t.Fatalf("%s: empty", name)
	}
	f := strings.Fields(sc.Text())
	status, err := strconv.Atoi(f[1])
	if err != nil {
		t.Fatalf("%s: status line %q", name, sc.Text())
	}
	h := http.Header{}
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return status, h
}

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}
