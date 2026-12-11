package registry

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Release is one published version as the selection helper sees it.
type Release struct {
	Version string
	// Time is the publish time, zero when the registry did not say.
	Time time.Time
	// Skip marks a release that must not be downloaded: yanked, unpublished,
	// or with no file to fetch.
	Skip bool
}

// Select returns the newest n releases by publish time plus the first release,
// leaving out skipped ones. The order is stable: newest first, ties broken by
// version, releases without a time after all dated ones, and the first release
// last when the newest n did not already include it.
func Select(rs []Release, n int) []Release {
	if n <= 0 {
		return nil
	}
	seen := map[string]bool{}
	var c []Release
	for _, r := range rs {
		if r.Skip || r.Version == "" || seen[r.Version] {
			continue
		}
		seen[r.Version] = true
		c = append(c, r)
	}
	sort.SliceStable(c, func(i, j int) bool { return newer(c[i], c[j]) })
	if len(c) <= n {
		return c
	}
	out := append([]Release(nil), c[:n]...)
	if f := firstIndex(c); f >= n {
		out = append(out, c[f])
	}
	return out
}

// firstIndex finds the oldest dated release, or the lowest version when none
// has a time. c is sorted newest first, so it is the last dated entry.
func firstIndex(c []Release) int {
	for i := len(c) - 1; i >= 0; i-- {
		if !c[i].Time.IsZero() {
			return i
		}
	}
	return len(c) - 1
}

func newer(a, b Release) bool {
	az, bz := a.Time.IsZero(), b.Time.IsZero()
	if az != bz {
		return bz
	}
	if !a.Time.Equal(b.Time) {
		return a.Time.After(b.Time)
	}
	if c := CompareVersions(a.Version, b.Version); c != 0 {
		return c > 0
	}
	return a.Version < b.Version
}

// CompareVersions orders version strings well enough for selection: dotted
// numbers compare numerically, a release sorts above its own pre-releases
// ("1.0.0" > "1.0.0-rc.1", "1.0" > "1.0rc1"), and anything else falls back to
// plain string order. A post-release suffix also sorts below its base, which
// is wrong but harmless: publish time decides first. It returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	an, ar := splitNumeric(a)
	bn, br := splitNumeric(b)
	for i := 0; i < len(an) || i < len(bn); i++ {
		x, y := part(an, i), part(bn, i)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ar == br:
		return 0
	case ar == "":
		return 1
	case br == "":
		return -1
	case ar < br:
		return -1
	}
	return 1
}

func part(n []uint64, i int) uint64 {
	if i < len(n) {
		return n[i]
	}
	return 0
}

// splitNumeric splits "1.2.3-rc.1" into [1 2 3] and "-rc.1". A leading "v" is
// ignored.
func splitNumeric(v string) ([]uint64, string) {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	var nums []uint64
	for len(v) > 0 {
		i := 0
		for i < len(v) && v[i] >= '0' && v[i] <= '9' {
			i++
		}
		if i == 0 {
			break
		}
		n, err := strconv.ParseUint(v[:i], 10, 64)
		if err != nil {
			n = math.MaxUint64 // overflow: only "very large" matters for order
		}
		nums = append(nums, n)
		v = v[i:]
		if len(v) < 2 || v[0] != '.' || v[1] < '0' || v[1] > '9' {
			break
		}
		v = v[1:]
	}
	return nums, v
}
