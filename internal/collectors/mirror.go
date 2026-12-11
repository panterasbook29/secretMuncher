package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/github"
	"github.com/panterasbook29/secretMuncher/internal/gitx"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Mirror states (data.mirror). Real versus synthetic is data.artifact, never
// this value.
//   - full: every object reachable from the stored refs is local.
//   - authors: G10 partial mirror. Scanners read data.view_path, never mirror_path.
//   - skipped, stale: not mirrored (see skip_reason), or mirrored under an
//     older scope and queued again.

// StripUserinfo removes user:password@ from a URL. had reports that there
// was some, so the caller can note it. A credential harvested from content is
// never sent anywhere, and git would send it on every clone.
func StripUserinfo(raw string) (clean string, had bool) {
	u, err := url.Parse(raw)
	if err == nil {
		if u.User == nil {
			return raw, false
		}
		u.User = nil
		return u.String(), true
	}
	// Unparsable (a space or bad escape in the password): cut the authority
	// by hand so nothing before the last '@' survives.
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw, false
	}
	auth, path := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		auth, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		return scheme + "://" + auth[i+1:] + path, true
	}
	return raw, false
}

// cloneURL is the URL a repo is mirrored from: data.clone_url, else the
// platform's template, with userinfo stripped either way.
func cloneURL(e store.Entity) string {
	u, _ := cloneURLChecked(e)
	return u
}

// cloneURLChecked is cloneURL that also reports stripped credentials.
func cloneURLChecked(e store.Entity) (u string, stripped bool) {
	if raw := str(e.Data, "clone_url"); raw != "" {
		return StripUserinfo(raw)
	}
	if t, _ := PlatformTraits(e.Platform); t.CloneURL != nil {
		return StripUserinfo(t.CloneURL(e.Key))
	}
	return "", false
}

// checkRemoteURL accepts only anonymous http(s) remotes (file:// in tests).
// ssh would use the operator's keys, and userinfo is a credential.
func checkRemoteURL(raw string, o gitx.Opts) error {
	if raw == "" {
		return errors.New("no clone URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("clone URL does not parse")
	}
	if u.User != nil {
		return errors.New("clone URL carries credentials")
	}
	switch u.Scheme {
	case "https", "http":
		if u.Host == "" {
			return errors.New("clone URL has no host")
		}
		return nil
	case "file":
		if o.AllowFile || allowFileProtocol {
			return nil
		}
	}
	return fmt.Errorf("clone URL scheme %q is not allowed", u.Scheme)
}

// ErrRepoGone means the remote no longer serves the repository.
var ErrRepoGone = errors.New("repository not found")

// ErrRepoNotPublic means the host refused anonymous git for a repository its
// API listed: it exists but cannot be cloned without credentials (or HTTP git
// is turned off). It is a skip with a gap, not a deleted repo.
var ErrRepoNotPublic = errors.New("anonymous git refused")

// goneLines are the remote messages a forge prints for a missing or private
// repo on an anonymous fetch (forges SPEC 6.2).
var goneLines = []string{
	"Repository not found",          // github
	"HTTP Basic: Access denied",     // gitlab
	"remote: Unauthorized",          // codeberg, gitea, forgejo
	"or it no longer exists",        // bitbucket
	"Invalid username or password.", // huggingface
}

// authRefused reports git's own message for an anonymous fetch that the
// server answered with an authentication challenge.
func authRefused(msg string) bool {
	return strings.Contains(msg, "Authentication failed for") || strings.Contains(msg, "could not read Username")
}

// classifyFetch maps a failed fetch's message to ErrRepoGone, ErrRepoNotPublic
// or nil (a failure worth a retry: network, timeout, server error).
func classifyFetch(msg string) error {
	for _, l := range goneLines {
		if strings.Contains(msg, l) {
			return ErrRepoGone
		}
	}
	if strings.Contains(msg, "not found") && strings.Contains(msg, "remote:") {
		return ErrRepoGone
	}
	if authRefused(msg) {
		return ErrRepoNotPublic
	}
	return nil
}

// MirrorFull creates or refreshes a bare mirror with every blob, so scanners can
// read all history. A blobless mirror left by git_authors is replaced. refspecs
// are fetched besides branches and tags (the platform's PR or MR heads).
// defaultBranch is used for HEAD when the remote does not report it. opts
// tighten the transport (self-hosted hosts). A URL with credentials, or one
// that is not http(s), is refused. A missing repo is ErrRepoGone and an
// anonymous refusal ErrRepoNotPublic: neither is worth a retry.
func MirrorFull(ctx context.Context, dst, cloneURL string, refspecs []string, defaultBranch string, opts gitx.Opts) error {
	if err := checkRemoteURL(cloneURL, opts); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Minute)
	defer cancel()
	git := func(dir string, args ...string) error {
		cmd := gitCmdOpts(ctx, dir, opts, args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	// A blobless mirror (from git_authors) is replaced: converting one in place
	// with fetch --refetch left objects missing in practice.
	if _, err := os.Stat(filepath.Join(dst, "HEAD")); err == nil && (isPartial(ctx, dst) || hasPromisorPack(dst)) {
		if err := removeMirror(dst); err != nil {
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "HEAD")); err != nil {
		if err := removeMirror(dst); err != nil {
			return err
		}
		if err := os.MkdirAll(dst, 0o750); err != nil {
			return err
		}
		if err := git(dst, "init", "--quiet", "--bare"); err != nil {
			return err
		}
		if err := git(dst, "remote", "add", "origin", cloneURL); err != nil {
			return err
		}
	} else if err := git(dst, "remote", "set-url", "origin", cloneURL); err != nil {
		// The URL may have changed since the mirror was made (a rename, or
		// credentials stripped that an older version kept).
		return err
	}
	args := []string{"fetch", "--quiet", "--prune", "--no-tags"}
	args = append(args, "origin", "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*")
	args = append(args, refspecs...)
	if err := git(dst, args...); err != nil {
		if kind := classifyFetch(err.Error()); kind != nil {
			_ = removeMirror(dst)
			return fmt.Errorf("%w: %v", kind, err)
		}
		return err
	}
	// Point HEAD at the remote default branch so HEAD-based checks work.
	head := ""
	if b, err := gitCmdOpts(ctx, dst, opts, "ls-remote", "--symref", "origin", "HEAD").Output(); err == nil {
		// Only the "ref: <target>\tHEAD" line: a non-bare source also lists
		// refs/remotes/origin/HEAD, which must not win.
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(strings.TrimPrefix(l, "ref: ")); strings.HasPrefix(l, "ref: ") && len(f) == 2 && f[1] == "HEAD" {
				head = f[0]
				break
			}
		}
	}
	if head == "" && defaultBranch != "" {
		head = "refs/heads/" + defaultBranch
	}
	if head != "" && strings.HasPrefix(head, "refs/heads/") {
		_ = git(dst, "symbolic-ref", "HEAD", head)
	}
	return nil
}

func hasPromisorPack(dir string) bool {
	m, _ := filepath.Glob(filepath.Join(dir, "objects", "pack", "*.promisor"))
	return len(m) > 0
}

func isPartial(ctx context.Context, dir string) bool {
	b, _ := gitCmd(ctx, dir, "config", "--get", "remote.origin.partialclonefilter").Output()
	return strings.TrimSpace(string(b)) != ""
}

// mirrorHooks are the per-platform steps around a mirror. A platform without
// hooks mirrors from clone_url or its trait template with no API calls.
type mirrorHooks struct {
	// meta reads the platform API before mirroring (existence, fork, size,
	// visibility, default branch, wiki) into data. stop means data already
	// holds the outcome (a skip): CodeMirror saves it and returns.
	meta func(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any) (stop bool, err error)
	// after runs on a company repo once its full mirror is in place.
	after func(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any, dst string)
}

// platformHooks is keyed by platform. Other forges add theirs here.
var platformHooks = map[string]mirrorHooks{
	"github": {meta: githubMeta, after: githubAfter},
	// The other forges (forges.go): confirm the repo through the API, read
	// fork, size, emptiness and gating, and skip what must not be cloned.
	"gitlab":      {meta: gitlabMeta},
	"codeberg":    {meta: codebergMeta},
	"bitbucket":   {meta: bitbucketMeta},
	"huggingface": {meta: hfMeta},
}

// transportOpts returns the git transport options for a repo's remote.
// Self-hosted remotes never follow redirects or use a proxy. Pinning the
// checked IP is added where self-hosted repos are created (it needs the
// resolved address), so this is a variable.
var transportOpts = func(_ context.Context, _ *engine.Env, e store.Entity) (gitx.Opts, error) {
	if t, _ := PlatformTraits(e.Platform); t.SelfHosted {
		return gitx.Opts{NoRedirects: true, NoProxy: true}, nil
	}
	return gitx.Opts{}, nil
}

// githubMeta is the GitHub metadata step: the /repos call, privacy, size and
// the fork compare.
func githubMeta(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any) (bool, error) {
	subject := "repo:" + e.Platform + ":" + e.Key
	var r struct {
		Size          float64 `json:"size"`
		Fork          bool    `json:"fork"`
		DefaultBranch string  `json:"default_branch"`
		Archived      bool    `json:"archived"`
		HasWiki       bool    `json:"has_wiki"`
		Private       bool    `json:"private"`
		Visibility    string  `json:"visibility"`
		CreatedAt     string  `json:"created_at"`
		Parent        *struct {
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
		} `json:"parent"`
	}
	if _, err := env.GitHub.GetJSON(ctx, "/repos/"+e.Key, &r); errors.Is(err, github.ErrNotFound) {
		data["exists"] = false
		return true, nil
	} else if err != nil {
		return false, err
	}
	data["size_kb"], data["fork"], data["default_branch"], data["archived"], data["has_wiki"] = r.Size, r.Fork, r.DefaultBranch, r.Archived, r.HasWiki
	if r.CreatedAt != "" {
		data["created_at"] = r.CreatedAt
	}
	if r.Private || (r.Visibility != "" && r.Visibility != "public") {
		// Readable only with the operator's token: not public exposure,
		// and never cloned.
		data["private"], data["mirror"], data["skip_reason"] = true, "skipped", "private repository (visible only to the scanning token)"
		return true, nil
	}
	if r.Size > maxRepoKB() {
		data["mirror"] = "skipped"
		out.Gap(subject, fmt.Sprintf("not mirrored: %.0f MB is over MUNCHER_MAX_REPO_MB", r.Size/1024))
		return true, nil
	}
	if r.Fork && r.Parent != nil {
		owner, _, _ := strings.Cut(e.Key, "/")
		path := "/repos/" + r.Parent.FullName + "/compare/" + url.PathEscape(r.Parent.DefaultBranch) + "..." + url.PathEscape(owner) + ":" + url.PathEscape(r.DefaultBranch)
		if aheadBy, err := forkCompare(ctx, env, path, data); err == nil {
			data["parent"], data["ahead_by"] = r.Parent.FullName, aheadBy
			if aheadBy == 0 {
				data["mirror"] = "skipped"
				data["skip_reason"] = "fork with no commits of its own"
				return true, nil
			}
		}
	}
	return false, nil
}

// maxAheadSHAs is how many commits the compare API lists at most.
const maxAheadSHAs = 250

// forkCompare reads a fork's compare against its parent and keeps the SHAs of
// the fork's own commits (data.ahead_shas, at most maxAheadSHAs). Only those
// commits may tie identities to the fork: the rest are the parent's history.
func forkCompare(ctx context.Context, env *engine.Env, path string, data map[string]any) (aheadBy int, err error) {
	var cmp struct {
		AheadBy int `json:"ahead_by"`
		Commits []struct {
			SHA string `json:"sha"`
		} `json:"commits"`
	}
	if _, err := env.GitHub.GetJSON(ctx, path, &cmp); err != nil {
		return 0, err
	}
	shas := make([]any, 0, min(len(cmp.Commits), maxAheadSHAs))
	for _, c := range cmp.Commits {
		if len(shas) == maxAheadSHAs {
			break
		}
		if sha := strings.ToLower(c.SHA); reSHA.MatchString(sha) {
			shas = append(shas, sha)
		}
	}
	data["ahead_shas"] = shas
	return cmp.AheadBy, nil
}

// githubAfter recovers force-pushed and deleted-branch history from the
// repository activity API.
func githubAfter(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any, dst string) {
	subject := "repo:" + e.Platform + ":" + e.Key
	rec, gone, truncated, err := recoverActivity(ctx, env, e, dst)
	if err != nil {
		out.Gap(subject, "activity API (force pushes, deleted branches): "+err.Error())
	}
	if truncated {
		out.Gap(subject, fmt.Sprintf("activity API: stopped at a cap (%d events per activity type, %d commits to recover): older force pushes and deleted branches were not checked", activityPages*100, maxRecoverSHAs))
	}
	data["recovered_commits"], data["unrecoverable_commits"] = rec, gone
}

// CodeMirror makes a full mirror of every in-scope repo, gist and wiki. For
// company repos it also fetches PR heads and recovers force-pushed and deleted
// branch history from the repository activity API. Forks without commits of
// their own are skipped. Synthetic artifact repos have no remote and are
// never fetched.
type CodeMirror struct{}

func (CodeMirror) Name() string { return "code_mirror" }

func (CodeMirror) Accepts(_ *engine.Env, e store.Entity) bool {
	if refuseArtifact(e) != nil {
		return false
	}
	switch RepoScope(e) {
	case ScopeCompany, ScopeEmployee, ScopeWorkEmail, ScopeGist, ScopeWiki:
		return true
	}
	return false
}

func (CodeMirror) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	if err := refuseArtifact(e); err != nil {
		return err
	}
	scope := RepoScope(e)
	subject := "repo:" + e.Platform + ":" + e.Key
	// mirrored_scope is recorded on every exit, skips included, so a later
	// scope change re-queues this job (rescope). The scope itself is never
	// written here: it may have been raised while this job ran.
	// skip_reason and copy_of start as null (json_patch removes them), so an
	// earlier skip never outlives this run's outcome.
	data := map[string]any{"mirrored_scope": scope, "skip_reason": nil, "copy_of": nil}
	// neverMirrored: no repo can be a copy of this one (copy_of names full
	// mirrors only), so there are no copies to re-queue.
	neverMirrored := false
	// saveLocked writes data; the caller holds scopeMu.
	saveLocked := func() error {
		cur, err := env.Store.Entity(e.ID)
		if err != nil {
			return err
		}
		if RepoScope(cur) != scope {
			if m, _ := data["mirror"].(string); holdsWork(m) {
				data["mirror"] = "stale"
			}
			if err := env.Store.ResetJobs(e.ID, mirrorJobsFor(cur)...); err != nil {
				return err
			}
		}
		if _, err = out.Entity(KRepo, e.Platform, e.Key, "", data); err != nil {
			return err
		}
		if !holdsAllWork(data) && !neverMirrored {
			return requeueCopies(env.Store, e.Key)
		}
		return nil
	}
	save := func() error {
		scopeMu.Lock()
		defer scopeMu.Unlock()
		return saveLocked()
	}
	skip := func(reason string) error {
		data["mirror"], data["skip_reason"] = "skipped", reason
		out.Gap(subject, "not mirrored: "+reason)
		return save()
	}
	hooks := platformHooks[e.Platform]
	if scope == ScopeWiki && e.Platform != "github" {
		// The meta hook, which refuses a forge the operator turned off, does
		// not run for a wiki. The switch still applies to it.
		if err := sourceOff(env, e.Platform); err != nil {
			return err
		}
	}
	if hooks.meta != nil && scope != ScopeWiki {
		stop, err := hooks.meta(ctx, env, e, out, data)
		if err != nil {
			return err
		}
		if stop {
			return save()
		}
	}
	if boolean(e.Data, "private") {
		data["mirror"], data["skip_reason"] = "skipped", "private repository (visible only to the scanning token)"
		return save()
	}
	if scope == ScopeWorkEmail && boolean(data, "fork") {
		data["mirror"], data["skip_reason"] = "skipped", "fork (commit search lists every fork holding a commit; the upstream is scanned)"
		return save()
	}
	if scope == ScopeWorkEmail {
		// Decide on the current commits and write the decision under the
		// lock GHCommitEmail holds while it adds commits, so a commit that
		// lands meanwhile either is seen here or re-queues this job.
		skipped, err := func() (bool, error) {
			scopeMu.Lock()
			defer scopeMu.Unlock()
			cur, err := env.Store.Entity(e.ID)
			if err != nil {
				return false, err
			}
			by, err := workCopyOf(env.Store, cur)
			if err != nil || by == "" {
				return false, err
			}
			data["mirror"], data["copy_of"] = "skipped", by
			data["skip_reason"] = "copy: every company-address commit found here is already mirrored in " + by
			return true, saveLocked()
		}()
		if err != nil || skipped {
			return err
		}
	}
	opts, err := transportOpts(ctx, env, e)
	if err != nil {
		return skip("transport: " + err.Error())
	}
	u, stripped := cloneURLChecked(e)
	if stripped {
		out.Gap(subject, "clone URL carried credentials: they were removed and never sent")
	}
	if err := checkRemoteURL(u, opts); err != nil {
		return skip(err.Error())
	}
	dst, err := MirrorPath(env, e.Platform, e.Key)
	if err != nil {
		return skip(err.Error())
	}
	release, err := reserveMirror(env.Store, e, scope, knownSizeKB(data, e))
	if errors.Is(err, engine.ErrOverBudget) {
		// Record this outcome so an earlier copy note does not outlive it.
		data["mirror"], data["skip_reason"] = "skipped", err.Error()
		// reserveMirror refuses only a repo without a mirror_path.
		neverMirrored = true
		if serr := save(); serr != nil {
			return serr
		}
	}
	if err != nil {
		return err
	}
	defer release()
	defer lockMirror(dst)()
	// A work-email repo gets an author-only mirror (G10), unless a complete
	// mirror made before G10 is already there: that one stays full.
	if scope == ScopeWorkEmail && !legacyFullMirror(ctx, dst) {
		return authorsAndSave(ctx, env, e, out, data, dst, u, opts, save)
	}
	// A full mirror (also after a scope upgrade from authors) carries no
	// author-only keys.
	for _, k := range authorsKeys {
		data[k] = nil
	}
	return mirrorAndSave(ctx, env, e, out, scope, data, dst, u, opts, save)
}

// authorsAndSave makes the author-only mirror of a work-email repo and
// records the outcome. A remote that will not serve blobs by id gets a full
// mirror instead, with a gap. When the allowed authors changed since the last
// mirror, gitleaks is queued again: it may have run meanwhile with the old set.
func authorsAndSave(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, data map[string]any,
	dst, u string, opts gitx.Opts, save func() error) error {
	subject := "repo:" + e.Platform + ":" + e.Key
	allowed, err := allowedAuthors(env.Store, e.ID)
	if err != nil {
		return err
	}
	authors := sortedSet(allowed)
	// Every saved outcome other than an authors mirror (a skip, a full
	// fallback) carries none of the keys of an earlier authors mirror.
	for _, k := range authorsKeys {
		data[k] = nil
	}
	prev, _ := e.Data["mirror_authors"].([]any)
	prevKB := 0.0
	if isBareRepo(dst) {
		prevKB, _ = e.Data["authors_fetched_kb"].(float64)
	}
	res, err := MirrorAuthors(ctx, dst, u, authorsOpts{
		Authors: authors, DefaultBranch: str(data, "default_branch"), Transport: opts,
		MaxCommits: maxAuthorCommits(), MaxBlobKB: maxAuthorBlobKB(), PrevBlobKB: prevKB,
	})
	data["disk_kb"] = dirKB(dst)
	switch {
	case errors.Is(err, errBlobFetch):
		out.Gap(subject, "author-only mirror: the remote did not serve blobs by id, mirrored in full instead ("+err.Error()+")")
		// gitleaks may have run on the authors mirror this replaces, or been
		// dropped while it waited because the mirror changed: the full mirror
		// is scanned again. The scan waits for this job's mirror lock.
		if err := env.Store.ResetJobs(e.ID, "scan_gitleaks"); err != nil {
			return err
		}
		return mirrorAndSave(ctx, env, e, out, ScopeWorkEmail, data, dst, u, opts, save)
	case errors.Is(err, errFilterIgnored):
		data["mirror"], data["mirror_path"], data["disk_kb"] = "skipped", nil, 0.0
		data["skip_reason"] = "author-only mirror: " + err.Error()
		out.Gap(subject, "not mirrored: "+str(data, "skip_reason")+" (deleted after the fetch)")
		return save()
	case errors.Is(err, ErrRepoGone) || errors.Is(err, ErrRepoNotPublic):
		// MirrorAuthors deleted the directory.
		data["mirror_path"], data["disk_kb"] = nil, 0.0
		data["mirror"], data["skip_reason"] = "skipped", "repository deleted or made private"
		if t, _ := PlatformTraits(e.Platform); errors.Is(err, ErrRepoNotPublic) || (t.SelfHosted && authRefused(err.Error())) {
			data["skip_reason"] = "anonymous git refused (repository not public, or HTTP git disabled)"
			out.Gap(subject, "not mirrored: anonymous git refused")
		} else {
			data["exists"] = false
		}
		return save()
	case err != nil:
		if _, serr := out.Entity(KRepo, e.Platform, e.Key, "", map[string]any{"disk_kb": data["disk_kb"]}); serr != nil {
			return errors.Join(err, serr)
		}
		return err
	}
	if kb := data["disk_kb"].(float64); kb > maxRepoKB() {
		if err := removeMirror(dst); err != nil {
			return err
		}
		data["mirror"], data["mirror_path"], data["disk_kb"] = "skipped", nil, 0.0
		data["skip_reason"] = fmt.Sprintf("author-only mirror is %.0f MB, over MUNCHER_MAX_REPO_MB", kb/1024)
		out.Gap(subject, "not mirrored: "+str(data, "skip_reason")+" (deleted after the fetch)")
		return save()
	}
	list := make([]any, len(authors))
	for i, a := range authors {
		list[i] = a
	}
	data["mirror"], data["mirror_path"], data["mirror_authors"] = mirrorAuthorsState, dst, list
	data["authors_commits"], data["authors_scanned"], data["authors_capped"] = res.Commits, res.Scanned, res.CappedBy != ""
	data["authors_merges"], data["authors_committer_only"] = res.Merges, res.CommitterOnly
	data["authors_fetched_kb"], data["authors_filter_ignored"] = prevKB+res.FetchedKB, res.FilterIgnored
	if res.CappedBy != "" {
		out.Gap(subject, fmt.Sprintf("author-only mirror: scanned %d of %d company-address commits (newest first); commits older than %s not scanned (%s)",
			res.Scanned, res.Commits, dateOnly(res.OldestScanned), res.CappedBy))
	}
	if res.FilterIgnored {
		out.Gap(subject, "author-only mirror: the remote ignored the blob filter and sent every blob (kept: under MUNCHER_MAX_AUTHOR_BLOBS_MB)")
	}
	// Re-queued before the save: after a crash between the two, the rerun
	// still sees the old mirror_authors and re-queues again. The other order
	// would lose the rescan. The scan waits for this job's mirror lock.
	if !sameAuthors(prev, authors) {
		if err := env.Store.ResetJobs(e.ID, "scan_gitleaks"); err != nil {
			return err
		}
	}
	return save()
}

// sameAuthors compares a stored mirror_authors list with a sorted set.
func sameAuthors(prev []any, authors []string) bool {
	if len(prev) != len(authors) {
		return false
	}
	for i, a := range authors {
		if s, _ := prev[i].(string); s != a {
			return false
		}
	}
	return true
}

// dateOnly cuts an ISO 8601 time to its date.
func dateOnly(s string) string {
	if d, _, ok := strings.Cut(s, "T"); ok {
		return d
	}
	return s
}

// mirrorAndSave fetches the mirror and records the outcome. disk_kb is
// measured on every exit, so the disk budget counts what is really there.
func mirrorAndSave(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out, scope string, data map[string]any,
	dst, u string, opts gitx.Opts, save func() error) error {
	subject := "repo:" + e.Platform + ":" + e.Key
	traits, _ := PlatformTraits(e.Platform)
	var refspecs []string
	if scope == ScopeCompany && traits.PRRefspec != "" {
		refspecs = []string{traits.PRRefspec}
	}
	err := MirrorFull(ctx, dst, u, refspecs, str(data, "default_branch"), opts)
	data["disk_kb"] = dirKB(dst)
	if errors.Is(err, ErrRepoGone) || errors.Is(err, ErrRepoNotPublic) {
		// MirrorFull deleted the directory, so an older mirror_path would
		// point at nothing and keep counting against the budget.
		data["mirror_path"] = nil
	}
	switch {
	case errors.Is(err, ErrRepoNotPublic) || (traits.SelfHosted && errors.Is(err, ErrRepoGone) && authRefused(err.Error())):
		// A host whose API listed the repo: it exists, but not for anonymous git.
		data["mirror"], data["skip_reason"] = "skipped", "anonymous git refused (repository not public, or HTTP git disabled)"
		out.Gap(subject, "not mirrored: anonymous git refused")
		return save()
	case errors.Is(err, ErrRepoGone):
		data["exists"], data["mirror"], data["skip_reason"] = false, "skipped", "repository deleted or made private"
		return save()
	case err != nil:
		if _, serr := out.Entity(KRepo, e.Platform, e.Key, "", map[string]any{"disk_kb": data["disk_kb"]}); serr != nil {
			return errors.Join(err, serr)
		}
		return err
	}
	if kb := data["disk_kb"].(float64); kb > maxRepoKB() {
		if err := removeMirror(dst); err != nil {
			return err
		}
		data["mirror"], data["mirror_path"], data["disk_kb"] = "skipped", nil, 0.0
		data["skip_reason"] = fmt.Sprintf("mirror is %.0f MB, over MUNCHER_MAX_REPO_MB", kb/1024)
		out.Gap(subject, "not mirrored: "+str(data, "skip_reason")+" (deleted after the fetch)")
		return save()
	}
	data["mirror"], data["mirror_path"] = "full", dst
	if scope == ScopeCompany {
		if h := platformHooks[e.Platform]; h.after != nil {
			h.after(ctx, env, e, out, data, dst)
			// The hook may have fetched more (recovered commits).
			data["disk_kb"] = dirKB(dst)
		}
		if b, _ := data["has_wiki"].(bool); b && traits.WikiURL != nil {
			if err := addWiki(ctx, out, e, opts); err != nil {
				return err
			}
		}
	}
	return save()
}

// WikiSuffix marks a wiki's entity key. A repo name cannot contain '#'.
const WikiSuffix = "#wiki"

// addWiki records a company repo's wiki as its own repo when it has commits.
func addWiki(ctx context.Context, out *engine.Out, e store.Entity, opts gitx.Opts) error {
	t, _ := PlatformTraits(e.Platform)
	if t.WikiURL == nil {
		return nil
	}
	u := t.WikiURL(cloneURL(e))
	if checkRemoteURL(u, opts) != nil {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if gitCmdOpts(lctx, "", opts, "ls-remote", "--heads", u).Run() != nil {
		return nil // wiki enabled but never written
	}
	id, err := out.Entity(KRepo, e.Platform, e.Key+WikiSuffix, e.Label+" (wiki)", map[string]any{"scope": ScopeWiki, "clone_url": u})
	if err != nil {
		return err
	}
	return out.Edge(e.ID, id, "wiki")
}
