package fetch

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// Digest is an expected content digest as a registry states it. Two forms
// are accepted:
//   - "<algo>:<hex>", as GitHub artifacts and OCI registries give it
//     ("sha256:4b6d...")
//   - Subresource Integrity "<algo>-<base64>", as npm's dist.integrity gives
//     it ("sha512-z4Ph..."). Several space-separated SRI values may be given.
//     The strongest algorithm present decides, and any one of its values may
//     match, as the SRI rules say.
//
// algo is one of sha1, sha256, sha384, sha512. The empty Digest checks nothing.
type Digest string

// ErrBadDigest means the expected digest could not be parsed.
var ErrBadDigest = errors.New("unparsable digest")

// ErrDigestMismatch means the downloaded bytes do not hash to the expected digest.
var ErrDigestMismatch = errors.New("digest mismatch")

type algo struct {
	name     string
	strength int
	size     int
	new      func() hash.Hash
}

var algos = map[string]algo{
	"sha1":   {"sha1", 1, sha1.Size, sha1.New},
	"sha256": {"sha256", 2, sha256.Size, sha256.New},
	"sha384": {"sha384", 3, sha512.Size384, sha512.New384},
	"sha512": {"sha512", 4, sha512.Size, sha512.New},
}

// digestSpec is a parsed Digest: one algorithm and the sums that satisfy it.
type digestSpec struct {
	algo algo
	sums [][]byte
}

// Validate reports whether d can be parsed. The empty Digest is valid.
func (d Digest) Validate() error {
	_, err := parseDigest(d)
	return err
}

// parseDigest returns nil, nil for the empty Digest. Error text never echoes
// the input in full: it comes from registry metadata.
func parseDigest(d Digest) (*digestSpec, error) {
	s := strings.TrimSpace(string(d))
	if s == "" {
		return nil, nil
	}
	fields := strings.Fields(s)
	var best *digestSpec
	for _, f := range fields {
		a, sum, err := parseOne(f)
		if err != nil {
			return nil, err
		}
		switch {
		case best == nil || a.strength > best.algo.strength:
			best = &digestSpec{algo: a, sums: [][]byte{sum}}
		case a.strength == best.algo.strength:
			best.sums = append(best.sums, sum)
		}
	}
	return best, nil
}

func parseOne(f string) (algo, []byte, error) {
	if name, hexSum, ok := strings.Cut(f, ":"); ok {
		a, known := algos[strings.ToLower(name)]
		if !known {
			return algo{}, nil, fmt.Errorf("%w: unknown algorithm", ErrBadDigest)
		}
		sum, err := hex.DecodeString(hexSum)
		if err != nil || len(sum) != a.size {
			return algo{}, nil, fmt.Errorf("%w: bad %s hex value", ErrBadDigest, a.name)
		}
		return a, sum, nil
	}
	name, b64, ok := strings.Cut(f, "-")
	if !ok {
		return algo{}, nil, fmt.Errorf("%w: want <algo>:<hex> or <algo>-<base64>", ErrBadDigest)
	}
	a, known := algos[strings.ToLower(name)]
	if !known {
		return algo{}, nil, fmt.Errorf("%w: unknown algorithm", ErrBadDigest)
	}
	// SRI allows options after "?". None of them change the hash.
	b64, _, _ = strings.Cut(b64, "?")
	sum, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		sum, err = base64.RawStdEncoding.DecodeString(b64)
	}
	if err != nil || len(sum) != a.size {
		return algo{}, nil, fmt.Errorf("%w: bad %s base64 value", ErrBadDigest, a.name)
	}
	return a, sum, nil
}

func (s *digestSpec) check(got []byte) error {
	for _, want := range s.sums {
		if bytes.Equal(got, want) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s of the downloaded bytes differs from the registry value", ErrDigestMismatch, s.algo.name)
}
