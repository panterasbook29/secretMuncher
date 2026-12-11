package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

var reSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// recoveredRefPrefix holds commits muncher fetched by SHA (refs/muncher/recovered/<sha>).
const recoveredRefPrefix = "refs/muncher/"

// ErrArtifactRepo means a fetch was asked of a synthetic repo (data.artifact
// set). It has no remote: muncher built it from downloaded artifacts.
var ErrArtifactRepo = errors.New("synthetic artifact repository has no remote")

// refuseArtifact is the check every fetching path makes first.
func refuseArtifact(e store.Entity) error {
	if a := str(e.Data, "artifact"); a != "" {
		return fmt.Errorf("%w (%s)", ErrArtifactRepo, a)
	}
	return nil
}

// originURL returns the mirror's fetch URL, refusing a mirror without one (a
// synthetic repo) or one whose URL carries credentials.
func originURL(ctx context.Context, dir string) (string, error) {
	b, err := gitCmd(ctx, dir, "config", "--get", "remote.origin.url").Output()
	u := strings.TrimSpace(string(b))
	if err != nil || u == "" {
		return "", ErrArtifactRepo
	}
	if _, had := StripUserinfo(u); had {
		return "", errors.New("remote URL carries credentials: refusing to fetch")
	}
	return u, nil
}

// FetchCommit pulls one commit by SHA into a private ref. GitHub serves
// unreachable commits (force-pushed over, deleted branches) until GC. A
// mirror without an origin (a synthetic artifact repo) is refused.
func FetchCommit(ctx context.Context, dir, sha string) error {
	if !reSHA.MatchString(sha) {
		return fmt.Errorf("not a commit SHA: %q", sha)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, err := originURL(ctx, dir); err != nil {
		return err
	}
	cmd := gitCmd(ctx, dir, "fetch", "--quiet", "--no-tags", "origin", sha+":"+recoveredRefPrefix+"recovered/"+sha)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// activityPages caps the pages read per activity type (100 events a page).
const activityPages = 5

// recoverActivity fetches the commits that force pushes and branch deletions
// left behind. It asks the activity API once per type: the API filters
// server-side, so busy repos fill the page cap with relevant events only.
// Artifact repos are refused.
func recoverActivity(ctx context.Context, env *engine.Env, e store.Entity, dir string) (recovered, gone int, truncated bool, err error) {
	if err := refuseArtifact(e); err != nil {
		return 0, 0, false, err
	}
	// Newest first within each type, so the recovery cap drops the oldest.
	seen := map[string]bool{}
	var shas []string
	var errs []error
	for _, typ := range []string{"force_push", "branch_deletion"} {
		path := "/repos/" + e.Key + "/activity?activity_type=" + typ + "&per_page=100"
		cut, err := env.GitHub.Paginate(ctx, path, activityPages, func(p github.Page) error {
			for _, raw := range p.Items {
				var a struct {
					Before string `json:"before"`
					Type   string `json:"activity_type"`
				}
				if err := json.Unmarshal(raw, &a); err != nil {
					return err
				}
				if a.Type == typ && isRecoverableSHA(a.Before) && !seen[a.Before] {
					seen[a.Before] = true
					shas = append(shas, a.Before)
				}
			}
			return nil
		})
		truncated = truncated || cut
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", typ, err))
		}
	}
	res, rerr := recoverSHAs(ctx, env, e, dir, shas)
	if res.Capped {
		truncated = true
	}
	return res.Recovered, res.Gone, truncated, errors.Join(append(errs, rerr)...)
}

// isRecoverableSHA accepts a full lower-case commit SHA that is not the zero
// SHA (a branch creation or deletion has no old or new commit).
func isRecoverableSHA(sha string) bool {
	return reSHA.MatchString(sha) && strings.Trim(sha, "0") != ""
}

// maxRecoverSHAs caps the commits one recovery fetches into a mirror. Each
// fetch is one git round trip with a 5 minute limit.
var maxRecoverSHAs = 500

// recoverResult counts what recoverSHAs did.
type recoverResult struct {
	Recovered int  // fetched into refs/muncher/recovered/
	Gone      int  // the remote no longer serves them
	Present   int  // already in the mirror (reachable, or recovered before)
	Capped    bool // more SHAs than maxRecoverSHAs were offered
}

// recoverSHAs fetches commits by SHA into the mirror at dir, under the
// recovered-refs namespace, and resets the repo's scanners once when at
// least one new commit arrived. Commits the mirror already holds are not
// fetched. Artifact repos are refused. The caller holds the mirror lock (or
// runs inside the mirror job that holds it).
func recoverSHAs(ctx context.Context, env *engine.Env, e store.Entity, dir string, shas []string) (recoverResult, error) {
	var r recoverResult
	if err := refuseArtifact(e); err != nil {
		return r, err
	}
	if len(shas) > maxRecoverSHAs {
		shas, r.Capped = shas[:maxRecoverSHAs], true
	}
	for _, sha := range shas {
		if err := ctx.Err(); err != nil {
			// Commits fetched before the interruption still need a scan.
			if r.Recovered > 0 {
				err = errors.Join(err, env.Store.ResetJobs(e.ID, scanJobsFor(e)...))
			}
			return r, err
		}
		if hasCommit(ctx, dir, sha) {
			r.Present++
			continue
		}
		if FetchCommit(ctx, dir, sha) == nil {
			r.Recovered++
		} else {
			r.Gone++
		}
	}
	if r.Recovered == 0 {
		return r, nil
	}
	return r, env.Store.ResetJobs(e.ID, scanJobsFor(e)...)
}

// scanJobsFor returns the scanner jobs of a repo: the ones that must read a
// mirror again once commits were added to it.
func scanJobsFor(e store.Entity) []string {
	var out []string
	for _, j := range mirrorJobsFor(e) {
		if strings.HasPrefix(j, "scan_") {
			out = append(out, j)
		}
	}
	return out
}

func hasCommit(ctx context.Context, dir, sha string) bool {
	return gitCmd(ctx, dir, "cat-file", "-e", sha+"^{commit}").Run() == nil
}
