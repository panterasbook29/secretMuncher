package collectors

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/keys"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Run-wide mirror budget. Company repos only count against the disk budget,
// so other scopes cannot crowd them out. Artifact repos and self-hosted repos
// have their own count caps. A repo over budget is skipped with a gap and
// retried on the next run, so raising a limit picks it up.
type mirrorBudget struct {
	MaxMirrors    int     // full mirrors of non-company repos
	MaxThirdParty int     // of those, repos found only by work-email commits
	MaxArtifact   int     // synthetic artifact repos (npm, PyPI, Actions, ...)
	MaxSelfHosted int     // repos on self-hosted forges of the company
	MaxKB         float64 // total size of all mirrors
	DefaultKB     float64 // reserved for a repo whose size is unknown
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(keys.Get(name)); err == nil && n > 0 {
		return n
	}
	return def
}

func budgetFromEnv() mirrorBudget {
	return mirrorBudget{
		MaxMirrors:    envInt("MUNCHER_MAX_MIRRORS", 1000),
		MaxThirdParty: envInt("MUNCHER_MAX_THIRD_PARTY", 200),
		MaxArtifact:   envInt("MUNCHER_MAX_ARTIFACT_REPOS", 300),
		MaxSelfHosted: envInt("MUNCHER_SELFHOSTED_MIRRORS", 200),
		MaxKB:         float64(envInt("MUNCHER_MAX_TOTAL_GB", 100)) * 1024 * 1024,
		DefaultKB:     float64(envInt("MUNCHER_DEFAULT_REPO_MB", 100)) * 1024,
	}
}

// mirrorClass is what a mirror counts against.
type mirrorClass struct {
	scope      string
	artifact   bool
	selfHosted bool
}

func classOf(platform, scope string, artifact bool) mirrorClass {
	t, _ := PlatformTraits(platform)
	return mirrorClass{scope: scope, artifact: artifact, selfHosted: t.SelfHosted || strings.HasPrefix(platform, selfhostedPfx)}
}

type reservation struct {
	class mirrorClass
	kb    float64
}

var (
	budgetMu sync.Mutex
	// inFlight are mirrors started but not yet recorded, counted against the
	// budget so parallel workers cannot overshoot it.
	inFlight = map[int64]reservation{}
)

// knownSizeKB is the repo's size from platform metadata, -1 when no platform
// reported one (GitLab and Hugging Face give none anonymously).
func knownSizeKB(data map[string]any, e store.Entity) float64 {
	known := -1.0
	for _, m := range []map[string]any{data, e.Data} {
		if kb, ok := m["size_kb"].(float64); ok {
			if kb > 0 {
				return kb
			}
			known = 0 // reported empty
		}
	}
	return known
}

// reserveMirror checks the budget for a new mirror of e and reserves room for
// it. kb < 0 means the size is unknown: MUNCHER_DEFAULT_REPO_MB is reserved,
// and the measured disk_kb replaces it once the mirror is recorded. The
// returned func releases the reservation after that.
func reserveMirror(s *store.Store, e store.Entity, scope string, kb float64) (func(), error) {
	if str(e.Data, "mirror_path") != "" {
		return func() {}, nil // already mirrored: updating it costs nothing new
	}
	b := budgetFromEnv()
	if kb < 0 {
		kb = b.DefaultKB
	}
	want := classOf(e.Platform, scope, str(e.Data, "artifact") != "")
	budgetMu.Lock()
	defer budgetMu.Unlock()
	stats, total, err := s.MirrorStats()
	if err != nil {
		return nil, err
	}
	count := map[mirrorClass]int{}
	for k, n := range stats {
		count[classOf(k.Platform, k.Scope, k.Artifact)] += n
	}
	for _, f := range inFlight {
		count[f.class]++
		total += f.kb
	}
	var others, thirdParty, artifacts, selfHosted int
	for c, n := range count {
		switch {
		case c.artifact:
			artifacts += n
		case c.selfHosted:
			selfHosted += n
		}
		// Company repos and their wikis are limited only by disk.
		if !c.artifact && c.scope != ScopeCompany && c.scope != ScopeWiki {
			others += n
		}
		if !c.artifact && c.scope == ScopeWorkEmail {
			thirdParty += n
		}
	}
	switch {
	case total+kb > b.MaxKB:
		return nil, fmt.Errorf("%w: mirrors would pass MUNCHER_MAX_TOTAL_GB (%.0f GB)", engine.ErrOverBudget, b.MaxKB/1024/1024)
	case want.artifact && artifacts >= b.MaxArtifact:
		return nil, fmt.Errorf("%w: %d artifact repos reached MUNCHER_MAX_ARTIFACT_REPOS", engine.ErrOverBudget, artifacts)
	case want.artifact:
		// Counted only against their own cap and the disk.
	case want.selfHosted && selfHosted >= b.MaxSelfHosted:
		return nil, fmt.Errorf("%w: %d self-hosted repos reached MUNCHER_SELFHOSTED_MIRRORS", engine.ErrOverBudget, selfHosted)
	case scope != ScopeCompany && scope != ScopeWiki && others >= b.MaxMirrors:
		return nil, fmt.Errorf("%w: %d non-company mirrors reached MUNCHER_MAX_MIRRORS", engine.ErrOverBudget, others)
	case scope == ScopeWorkEmail && thirdParty >= b.MaxThirdParty:
		return nil, fmt.Errorf("%w: %d work-email-commit repos reached MUNCHER_MAX_THIRD_PARTY", engine.ErrOverBudget, thirdParty)
	}
	inFlight[e.ID] = reservation{want, kb}
	return func() {
		budgetMu.Lock()
		delete(inFlight, e.ID)
		budgetMu.Unlock()
	}, nil
}

func maxRepoKB() float64 {
	mb := 1024.0
	if v, err := strconv.ParseFloat(keys.Get("MUNCHER_MAX_REPO_MB"), 64); err == nil && v > 0 {
		mb = v
	}
	return mb * 1024
}
