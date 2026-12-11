package fetch

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestParseDigest(t *testing.T) {
	body := []byte("synthetic")
	good := []Digest{
		"",
		sha256Of(body),
		Digest(strings.ToUpper(string(sha256Of(body)))),
		sriOf(body),
		sriOf(body) + "?opt=1",
		Digest(strings.TrimRight(string(sriOf(body)), "=")),
		"sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA= " + sriOf(body),
		// GitHub's artifact digest from actions_artifacts_list.json.
		"sha256:4b6de7fa7df333243411c4d02141e111591cd7a10438fad37037c4a29c733dd1",
	}
	for _, d := range good {
		if err := d.Validate(); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
	for _, d := range []Digest{"md5:00", "sha256:zz", "sha256:abcd", "sha512-!!!", "sha512-AAAA", "nodigest", "sha256-"} {
		if err := d.Validate(); !errors.Is(err, ErrBadDigest) {
			t.Errorf("%q: err = %v, want ErrBadDigest", d, err)
		}
	}

	// The strongest algorithm decides: a matching sha1 next to a wrong
	// sha512 does not pass.
	s1 := Digest("sha1-" + "WhOQzqf8gnPbb0yv+K4n7VT+zJk=")
	spec, err := parseDigest(s1 + " " + sriOf([]byte("other")))
	if err != nil || spec.algo.name != "sha512" {
		t.Fatalf("strongest pick: %v %+v", err, spec)
	}
	h := sha256.Sum256(body)
	if err := mustSpec(t, sha256Of(body)).check(h[:]); err != nil {
		t.Errorf("matching sum: %v", err)
	}
	if err := mustSpec(t, sha256Of([]byte("x"))).check(h[:]); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("wrong sum: %v", err)
	}
}

func mustSpec(t *testing.T, d Digest) *digestSpec {
	t.Helper()
	s, err := parseDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func FuzzParseDigest(f *testing.F) {
	f.Add("sha256:4b6de7fa7df333243411c4d02141e111591cd7a10438fad37037c4a29c733dd1")
	f.Add("sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==")
	f.Add("sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA= sha384-x?y")
	f.Fuzz(func(t *testing.T, s string) {
		spec, err := parseDigest(Digest(s))
		if err != nil {
			if !errors.Is(err, ErrBadDigest) {
				t.Fatalf("error not ErrBadDigest: %v", err)
			}
			return
		}
		if spec == nil {
			if strings.TrimSpace(s) != "" {
				t.Fatalf("nil spec for %q", s)
			}
			return
		}
		for _, sum := range spec.sums {
			if len(sum) != spec.algo.size {
				t.Fatalf("sum length %d for %s", len(sum), spec.algo.name)
			}
		}
		h := spec.algo.new()
		_ = spec.check(h.Sum(nil))
	})
}
