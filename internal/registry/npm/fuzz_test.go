package npm

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

func FuzzSearch(f *testing.F) {
	for _, n := range []string{
		"npm_search_maintainer_gr2m_size2.json", "npm_search_scope_without_at_empty.json",
		"npm_search_scope_qualifier_not_filtering.json",
	} {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"objects":[{"dependents":"1e9","package":{"name":"x","maintainers":"nope","publisher":7}}],"total":"3"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var raw rawSearch
		if json.Unmarshal(b, &raw) != nil {
			return
		}
		page, err := decodeSearch(raw)
		if err != nil {
			if !errors.Is(err, registry.ErrMalformed) {
				t.Fatalf("unclassified: %v", err)
			}
			return
		}
		if len(page.Objects)+page.Skipped != len(raw.Objects) {
			t.Fatalf("objects lost: %d + %d != %d", len(page.Objects), page.Skipped, len(raw.Objects))
		}
		for _, o := range page.Objects {
			if o.Name == "" || o.Dependents < 0 {
				t.Fatalf("bad object %+v", o)
			}
		}
	})
}

func FuzzSRIDigest(f *testing.F) {
	for _, s := range []string{
		"sha512-qCqy1xSoaugxOD4IVHb1ZWdkvCF2W3aE2okKouWj8VwJ+ztskSiXoBnCSJqfKT+cVPJhuJqe9YLbY425+Zh00g==",
		"sha1-SIpNeKluuyPs9t8XeoFXTMXv5wk=", "", "sha512-", "sha512-a?b", "md5-x sha512-y",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := SRIDigest(s)
		if err != nil {
			if d != "" || !errors.Is(err, registry.ErrMalformed) {
				t.Fatalf("%q: %q %v", s, d, err)
			}
			return
		}
		if d == "" {
			return
		}
		b64, ok := strings.CutPrefix(d, "sha512-")
		sum, derr := base64.StdEncoding.DecodeString(b64)
		if !ok || derr != nil || len(sum) != 64 {
			t.Fatalf("%q gave unverifiable digest %q", s, d)
		}
	})
}
