package github

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzDecodeKeyed feeds API bodies to the PaginateKey decoder. A body either
// decodes into items or fails with ErrPageShape. It never panics and never
// reports success with a key that is not an array.
func FuzzDecodeKeyed(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "actions_*.json"))
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		for _, key := range []string{"workflow_runs", "jobs", "artifacts"} {
			f.Add(b, key)
		}
	}
	f.Add([]byte(`{"total_count":"x","jobs":[1,2]}`), "jobs")
	f.Add([]byte(`{"jobs":null}`), "jobs")
	f.Add([]byte(`[{"jobs":[]}]`), "jobs")
	f.Add([]byte(`null`), "jobs")
	f.Fuzz(func(t *testing.T, body []byte, key string) {
		p := Page{Total: -1}
		err := decodeKeyed(body, key, &p)
		if err != nil {
			if !errors.Is(err, ErrPageShape) {
				t.Fatalf("error is not ErrPageShape: %v", err)
			}
			return
		}
		if p.Items == nil {
			t.Fatalf("success without an items array")
		}
	})
}
