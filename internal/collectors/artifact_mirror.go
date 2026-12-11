package collectors

// artifact_mirror turns a collected npm package or PyPI project into a
// synthetic git repository, so the scanners, context capture and triage that
// read mirrors read published packages too (artifacts SPEC design 1).
//
// packages.go chooses the versions (data.versions, oldest first, each with
// its files and digests). This collector downloads each version's file from
// the registry's own file hosts with fetch.Client.Download, reads it in
// memory through artifact.Extract, and adds one commit per version at
// MirrorPath. Nothing from an archive is written to disk under its own name.
//
// Commit ids depend on the whole chain, so the chain only grows: a version
// newer than the newest built one is appended, and the commits already built
// keep their ids, so a rerun adds no findings. A version older than the
// newest one (a wider selection, a backfill) cannot be appended: the chain is
// rebuilt from scratch, the repo's findings are deleted and its scans run
// again. A version built earlier that the registry no longer offers
// (unpublished, or out of the newest-N window) stays in the chain.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/panterasbook29/secretMuncher/internal/artifact"
	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/fetch"
	"github.com/panterasbook29/secretMuncher/internal/people"
	"github.com/panterasbook29/secretMuncher/internal/registry"
	"github.com/panterasbook29/secretMuncher/internal/registry/npm"
	"github.com/panterasbook29/secretMuncher/internal/registry/pypi"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

func init() { register(ArtifactMirror{}) }

// Per-file download cap (CONVENTIONS: MUNCHER_PKG_MB, 50 per file).
const (
	amPkgMBVar = "MUNCHER_PKG_MB"
	amPkgMBDef = 50
	// amMaxSkippedPaths is how many skipped archive paths are kept per version.
	amMaxSkippedPaths = 20
	// amMetaMax bounds the PKG-INFO or METADATA bytes read for the author.
	amMetaMax = 64 << 10
)

// amKinds are the artifact kinds this collector builds. Actions logs and
// self-hosted artifacts have their own intake.
var amKinds = map[string]bool{SrcNPM: true, SrcPyPI: true}

// ArtifactMirror builds the synthetic repo of a collected npm package or PyPI
// project from the versions packages.go chose.
type ArtifactMirror struct{}

func (ArtifactMirror) Name() string { return "artifact_mirror" }

// Source is empty: one collector serves both registries, and each repo's own
// source (data.artifact, npm or pypi) is checked in Run, so --disable npm
// stops npm builds and leaves PyPI builds alone. A disabled source is a
// skipped job with a gap, never a silent stop.
func (ArtifactMirror) Source() string { return "" }

func (ArtifactMirror) Accepts(_ *engine.Env, e store.Entity) bool {
	kind := str(e.Data, "artifact")
	if e.Kind != KRepo || !amKinds[kind] || e.Platform != kind {
		return false
	}
	switch RepoScope(e) {
	case ScopeCompany, ScopeEmployee, ScopeWorkEmail:
	default:
		return false
	}
	vs, _ := e.Data["versions"].([]any)
	return len(vs) > 0
}

func (ArtifactMirror) Run(ctx context.Context, env *engine.Env, e store.Entity, out *engine.Out) error {
	kind := str(e.Data, "artifact")
	if !env.Run.Config.SourceEnabled(kind) {
		return fmt.Errorf("%w: source %s is disabled (--enable %s to build it)", engine.ErrNotConfigured, kind, kind)
	}
	b := &amBuild{env: env, e: e, out: out, kind: kind, scope: RepoScope(e), subject: "repo:" + e.Platform + ":" + e.Key,
		data: map[string]any{"mirrored_scope": RepoScope(e), "skip_reason": nil}}
	return b.run(ctx)
}

// amFile is one file of a version, as packages.go recorded it.
type amFile struct {
	URL, Filename, Digest, Kind string
	Size                        int64
}

// amVersion is one version to build: what packages.go chose, or what an
// earlier build recorded in data.commits.
type amVersion struct {
	Name      string
	Time      time.Time
	Publisher string // npm "login <address>", "" for PyPI
	Files     []amFile
}

// amBuild is the state of one artifact_mirror job.
type amBuild struct {
	env     *engine.Env
	e       store.Entity
	out     *engine.Out
	kind    string
	scope   string
	subject string
	dst     string
	want    []amVersion // data.versions, parsed once

	data    map[string]any            // written to the entity when the job ends
	info    map[string]map[string]any // version -> data.commits entry
	skipped map[string]any            // version -> skip counts (data.skipped)
	paths   map[string]any            // version -> first skipped paths (data.skipped_paths)
	failed  map[string]any            // version -> why it was not built this run (nil = built)
	gone    map[string]bool           // versions a retry cannot build (refused, removed, unreadable)

	built    artifact.Built // the chain at dst (the old one until a rebuild commits)
	haveRepo bool           // dst holds a chain
	fresh    bool           // the next commit starts a new chain (Build, not Append)
	changed  bool           // the chain at dst changed in this job
	rebuilt  bool           // the chain is being, or was, rebuilt from scratch
	complete bool           // the rebuild went through every version
	restore  string         // the "latest" restore commit the chain had when the job started
}

func (b *amBuild) run(ctx context.Context) error {
	dst, err := MirrorPath(b.env, b.e.Platform, b.e.Key)
	if err != nil {
		return b.skip(err.Error())
	}
	b.dst = dst
	b.info, b.skipped, b.paths, b.failed = map[string]map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}
	b.gone = map[string]bool{}
	var bad int
	b.want, bad = amParseVersions(b.e.Data["versions"])
	if bad > 0 {
		b.out.Gap(b.subject, fmt.Sprintf("%d version records without a name or file skipped", bad))
	}
	if len(b.want) == 0 {
		if str(b.e.Data, "mirror_path") != "" {
			return nil // the chain built earlier stays as it is
		}
		return b.skip("no version with a usable file to build")
	}
	release, err := reserveMirror(b.env.Store, b.e, b.scope, amEstimateKB(b.want))
	if errors.Is(err, engine.ErrOverBudget) {
		b.data["mirror"], b.data["skip_reason"] = "skipped", err.Error()
		if serr := b.save(); serr != nil {
			return serr
		}
	}
	if err != nil {
		return err
	}
	defer release()
	defer lockMirror(dst)()

	cur, err := artifact.Read(ctx, dst)
	switch {
	case err == nil:
		b.haveRepo, b.built = true, cur
		if cur.Head != cur.Commits[cur.Latest] {
			b.restore = cur.Head
		}
	case errors.Is(err, artifact.ErrRebuild):
	default:
		return err
	}
	stopErr := b.grow(ctx)
	if ctx.Err() != nil {
		// Interrupted: what was appended is on disk and is read back on the
		// next run, and a rebuild in progress starts over (rebuild_pending).
		if !errors.Is(stopErr, ctx.Err()) {
			stopErr = errors.Join(stopErr, ctx.Err())
		}
		return errors.Join(stopErr, b.save())
	}
	if err := b.finish(); err != nil {
		return errors.Join(stopErr, err)
	}
	return stopErr
}

// grow brings the chain at dst up to the wanted versions: appended one at a
// time, or rebuilt from scratch when that is the only way. It returns the
// error that stopped it early (a spent budget, a failed download worth a
// retry, the run ending), after keeping whatever was built.
func (b *amBuild) grow(ctx context.Context) error {
	old := amOldVersions(b.e.Data)
	rebuild := boolean(b.e.Data, "rebuild_pending") || (!b.haveRepo && (len(old) > 0 || amDirExists(b.dst)))
	if b.haveRepo && !rebuild {
		// old holds versions a rebuild that stopped early has not put back
		// yet. They join the chain like new ones.
		var todo []amVersion
		for _, v := range amUnion(b.want, old) {
			if _, ok := b.built.Commits[v.Name]; ok {
				continue
			}
			if why := b.failedForGood(v); why != "" {
				b.out.Gap(b.subject, "version "+clipKey(v.Name)+" not built: "+why+" (an earlier run, not asked for again)")
				continue
			}
			todo = append(todo, v)
		}
		amSortChain(todo)
		// Append refuses a version older than the newest built one.
		if len(todo) == 0 || todo[0].Time.IsZero() || !todo[0].Time.UTC().Truncate(time.Second).Before(b.built.Tip) {
			err := b.addAll(ctx, todo)
			if !errors.Is(err, artifact.ErrRebuild) {
				return err
			}
		}
	}
	return b.rebuild(ctx, old)
}

// amNotYet prefixes a versions_failed reason a retry may change (a spent
// budget, a server error, the run ending).
const amNotYet = "not built yet: "

// failedForGood is the reason an earlier run gave up on v for good (gone,
// refused, unreadable) when v is older than the chain's newest version, ""
// otherwise. Asking for such a version again would rebuild the chain, drop
// the repo's findings and download every version again on each rerun, only
// to fail the same way. A newer version is cheap to retry (an append).
func (b *amBuild) failedForGood(v amVersion) string {
	failed, _ := b.e.Data["versions_failed"].(map[string]any)
	why := str(failed, v.Name)
	if why == "" || strings.HasPrefix(why, amNotYet) || v.Time.IsZero() ||
		!v.Time.UTC().Truncate(time.Second).Before(b.built.Tip) {
		return ""
	}
	return why
}

// rebuild builds the chain from scratch from the wanted versions plus the
// ones an earlier build recorded, so versions only ever join the chain.
func (b *amBuild) rebuild(ctx context.Context, old []amVersion) error {
	todo := amUnion(b.want, old)
	amSortChain(todo)
	if b.haveRepo {
		for _, n := range b.built.Versions {
			if !slices.ContainsFunc(todo, func(v amVersion) bool { return v.Name == n }) {
				b.out.Gap(b.subject, "version "+clipKey(n)+" built earlier has no file record: dropped by the rebuild")
			}
		}
	}
	if b.haveRepo || len(old) > 0 {
		b.rebuilt = true
		// Marked before the old chain is replaced, so a crash before its
		// findings are dropped makes the next run rebuild and drop them.
		if _, err := b.out.Entity(KRepo, b.e.Platform, b.e.Key, "", map[string]any{"rebuild_pending": true}); err != nil {
			return err
		}
	}
	b.fresh = true
	if err := b.addAll(ctx, todo); err != nil {
		return err
	}
	b.complete = true
	return nil
}

// addAll downloads, extracts and commits each version in chain order, one
// archive in memory at a time. The first commit of a fresh chain is a Build,
// every later one an Append.
func (b *amBuild) addAll(ctx context.Context, todo []amVersion) error {
	prev := b.built.Tip
	if b.fresh {
		prev = time.Time{}
	}
	for i, v := range todo {
		av, err := b.fetchVersion(ctx, v)
		var skip *amSkipError
		switch {
		case errors.As(err, &skip):
			b.failed[v.Name], b.gone[v.Name] = skip.reason, true
			b.out.Gap(b.subject, "version "+clipKey(v.Name)+" not built: "+skip.reason)
			continue
		case err != nil:
			b.failed[v.Name] = amNotYet + err.Error()
			if errors.Is(err, fetch.ErrBudgetExhausted) {
				b.out.Gap(b.subject, fmt.Sprintf("%d of %d versions left for the next run: %v", len(todo)-i, len(todo), err))
			}
			return err
		}
		av.Date = amDateOf(v, prev)
		if err := b.commit(ctx, av); err != nil {
			return err
		}
		prev = av.Date
		b.failed[v.Name] = nil
	}
	return b.moveHead(ctx)
}

// commit adds one version to the chain.
func (b *amBuild) commit(ctx context.Context, v artifact.Version) error {
	head := b.headFor(v.Name)
	var built artifact.Built
	var err error
	if b.fresh {
		built, err = artifact.Build(ctx, b.dst, []artifact.Version{v}, head)
	} else {
		built, err = artifact.Append(ctx, b.dst, []artifact.Version{v}, head)
	}
	if err != nil {
		return fmt.Errorf("version %s: %w", clipKey(v.Name), err)
	}
	for ver, d := range built.Dropped {
		b.out.Gap(b.subject, fmt.Sprintf("version %s: %d files dropped: a file and a directory share the path (%s)", clipKey(ver), len(d), clipKey(strings.Join(d, ", "))))
	}
	b.built, b.haveRepo, b.changed, b.fresh = built, true, true, false
	return nil
}

// moveHead points HEAD at the registry's latest version when only the
// latest tag moved (no new version to commit).
func (b *amBuild) moveHead(ctx context.Context) error {
	if !b.haveRepo || b.fresh {
		return nil
	}
	want := b.headFor("")
	if want == "" {
		want = b.built.Versions[len(b.built.Versions)-1]
	}
	if want == b.built.Latest {
		return nil
	}
	built, err := artifact.Append(ctx, b.dst, nil, b.headFor(""))
	if err != nil {
		return err
	}
	b.built, b.changed = built, true
	return nil
}

// headFor is the head argument when adding a version: the registry's latest
// when it is in the chain being extended or is the version being added, ""
// (the newest) otherwise.
func (b *amBuild) headFor(adding string) string {
	latest := str(b.e.Data, "latest")
	if latest == "" {
		return ""
	}
	if _, ok := b.built.Commits[latest]; (ok && b.haveRepo && !b.fresh) || latest == adding {
		return latest
	}
	return ""
}

// finish drops findings that point at commits that no longer exist, queues
// the scans again when the chain changed, and records the outcome.
func (b *amBuild) finish() error {
	if !b.haveRepo {
		return b.skip("no version could be downloaded and read")
	}
	if b.restore != "" && b.built.Head != b.restore && !b.rebuilt {
		gone, err := b.findingsAt(b.restore)
		if err != nil {
			return err
		}
		b.rebuilt = gone
	}
	if b.rebuilt {
		if err := b.env.Store.DeleteFindings(b.e.ID); err != nil {
			return err
		}
		b.data["rebuild_pending"] = nil
	}
	if b.changed || b.rebuilt {
		if err := b.env.Store.ResetJobs(b.e.ID, amScanJobs(b.e)...); err != nil {
			return err
		}
	}
	return b.save()
}

// findingsAt reports whether a finding points at commit. The store can only
// drop a repo's findings all at once, so the caller then rescans the repo.
func (b *amBuild) findingsAt(commit string) (bool, error) {
	fs, err := b.env.Store.Findings(b.e.ID)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(fs, func(f store.Finding) bool { return f.Commit == commit }), nil
}

// skip records a repo that was not built.
func (b *amBuild) skip(reason string) error {
	b.data["mirror"], b.data["skip_reason"], b.data["mirror_path"] = "skipped", reason, nil
	b.out.Gap(b.subject, "not built: "+reason)
	return b.save()
}

// save writes the outcome. Like CodeMirror, the scope is checked again under
// scopeMu: a repo rescoped while this job ran is marked stale and queued again.
func (b *amBuild) save() error {
	if b.haveRepo {
		b.recordChain()
	}
	scopeMu.Lock()
	defer scopeMu.Unlock()
	cur, err := b.env.Store.Entity(b.e.ID)
	if err != nil {
		return err
	}
	if RepoScope(cur) != b.scope {
		if b.data["mirror"] == "full" {
			b.data["mirror"] = "stale"
		}
		if err := b.env.Store.ResetJobs(b.e.ID, mirrorJobsFor(cur)...); err != nil {
			return err
		}
	}
	if b.rebuilt {
		// json_patch merges objects: entries of the old chain are removed
		// before the new ones are written. recordChain removes the old
		// commit ids itself, keeping those a rebuild has not reached yet.
		clear := map[string]any{"skipped": nil, "skipped_paths": nil, "versions_failed": nil}
		if _, err := b.out.Entity(KRepo, b.e.Platform, b.e.Key, "", clear); err != nil {
			return err
		}
	}
	_, err = b.out.Entity(KRepo, b.e.Platform, b.e.Key, "", b.data)
	return err
}

// recordChain fills data from the chain at dst.
func (b *amBuild) recordChain() {
	commits := b.staleCommits()
	if b.restore != "" && b.restore != b.built.Head {
		commits[b.restore] = nil
	}
	for _, v := range b.built.Versions {
		info := b.info[v]
		if info == nil {
			info = amCommitInfo(b.e.Data, v)
		}
		commits[b.built.Commits[v]] = info
	}
	if b.built.Head != b.built.Commits[b.built.Latest] {
		commits[b.built.Head] = map[string]any{"v": b.built.Latest, "latest_restore": true}
	}
	listed := map[string]bool{}
	for _, v := range b.want {
		listed[v.Name] = true
	}
	var unlisted []string
	for _, v := range b.built.Versions {
		if !listed[v] {
			unlisted = append(unlisted, v)
		}
	}
	b.data["mirror"], b.data["mirror_path"], b.data["disk_kb"] = "full", b.dst, dirKB(b.dst)
	b.data["built"], b.data["versions_built"], b.data["latest_built"] = b.built.Versions, len(b.built.Versions), b.built.Latest
	b.data["commits"], b.data["unlisted"] = commits, unlisted
	b.data["skipped"], b.data["skipped_paths"], b.data["versions_failed"] = b.skipped, b.paths, b.failed
}

// staleCommits removes the recorded commit ids that are no longer in the
// chain. The record of a version that is not in the chain is kept while a
// rebuild has not reached it (stopped early or interrupted), so the next run
// still knows where to download it and the version is not lost. A finished
// rebuild, or a version a retry cannot build, drops it.
func (b *amBuild) staleCommits() map[string]any {
	out := map[string]any{}
	cs, _ := b.e.Data["commits"].(map[string]any)
	for sha, x := range cs {
		c, _ := x.(map[string]any)
		v := str(c, "v")
		if _, inChain := b.built.Commits[v]; c != nil && v != "" && !boolean(c, "latest_restore") &&
			!inChain && !b.gone[v] && !(b.rebuilt && b.complete) {
			continue
		}
		out[sha] = nil
	}
	return out
}

// amScanJobs are the jobs that read the chain: every mirror job except this
// one (resetting a running job's own row would loop it).
func amScanJobs(e store.Entity) []string {
	var out []string
	for _, j := range mirrorJobsFor(e) {
		if j != (ArtifactMirror{}).Name() {
			out = append(out, j)
		}
	}
	return out
}

// --- one version ---

// amSkipError is a version that cannot be built, for a reason a retry does
// not change (refused URL, digest mismatch, over the cap, gone, unreadable).
type amSkipError struct{ reason string }

func (e *amSkipError) Error() string { return e.reason }

func amSkip(format string, a ...any) error { return &amSkipError{fmt.Sprintf(format, a...)} }

// fetchVersion downloads and reads every file of v into one commit.
func (b *amBuild) fetchVersion(ctx context.Context, v amVersion) (artifact.Version, error) {
	if err := amCheckName(v.Name); err != nil {
		return artifact.Version{}, amSkip("%v", err)
	}
	info := map[string]any{"v": v.Name}
	if !v.Time.IsZero() {
		info["time"] = v.Time.UTC().Format(time.RFC3339)
	}
	if v.Publisher != "" {
		info["publisher"] = v.Publisher
	}
	var files []artifact.File
	for i, f := range v.Files {
		fs, top, err := b.fetchFile(ctx, v.Name, f)
		if err != nil {
			return artifact.Version{}, err
		}
		dir := ""
		if i > 0 {
			// A second file of the same version (a wheel next to an sdist)
			// goes under its kind, so the trees do not overwrite each other.
			dir = f.Kind + "/"
		}
		for _, x := range fs {
			x.Path = dir + x.Path
			if c, why := artifact.CleanPath(x.Path, artifact.Limits{MaxDepth: 256, MaxPath: 4096}); why != "" || c != x.Path {
				b.countSkip(v.Name, x.Path, "unsafe path after normalization")
				continue
			}
			files = append(files, x)
		}
		if i == 0 {
			info["src"], info["filename"], info["kind"] = f.URL, f.Filename, f.Kind
			if f.Digest != "" {
				info["digest"] = f.Digest
			}
			if top != "" {
				info["prefix"] = top
			}
		}
	}
	b.info[v.Name] = info
	b.noteSkips(v.Name)
	return artifact.Version{
		Name: v.Name, Tag: amTag(v.Name), Author: b.author(v, files),
		Message: b.kind + " " + clipKey(amPkgName(b.e)) + " " + v.Name, Files: files,
	}, nil
}

// fetchFile downloads one file and returns its files, normalized for
// diffing across versions, and the top directory it stripped.
func (b *amBuild) fetchFile(ctx context.Context, version string, f amFile) ([]artifact.File, string, error) {
	body, err := b.download(ctx, version, f)
	if err != nil {
		return nil, "", err
	}
	var fs []artifact.File
	res, err := artifact.Extract(body, artifact.DefaultLimits, func(x artifact.File) error {
		fs = append(fs, x)
		return nil
	})
	b.extractGaps(version, res)
	if err != nil {
		if len(fs) == 0 {
			return nil, "", amSkip("unreadable archive: %v", err)
		}
		// The bytes are what the registry serves (digest checked when it
		// gave one), so the same damage gives the same files every time.
		b.out.Gap(b.subject, fmt.Sprintf("version %s: archive damaged after %d files, kept what was read: %v", clipKey(version), len(fs), err))
	}
	return amNormalize(f.Kind, fs)
}

// amNormalize lines paths up across versions: an npm tarball's or an sdist's
// top directory ("package/", "name-1.2.3/") is stripped, and a wheel's
// versioned metadata directories get stable names.
func amNormalize(kind string, fs []artifact.File) ([]artifact.File, string, error) {
	switch kind {
	case "wheel":
		return artifact.Wheel(fs), "", nil
	case "tgz", "sdist":
		out, top := artifact.StripTop(fs)
		return out, top, nil
	}
	return fs, "", nil
}

// download fetches one file under the size cap from the registry's own file
// hosts, checking the digest. No redirect is followed: npm and PyPI serve
// their files directly, and a hop elsewhere would leave those hosts.
func (b *amBuild) download(ctx context.Context, version string, f amFile) ([]byte, error) {
	if err := b.policy().CheckURL(f.URL); err != nil {
		return nil, amSkip("%v", err)
	}
	maxBytes := int64(envInt(amPkgMBVar, amPkgMBDef)) << 20
	if f.Kind != "tgz" && f.Size > maxBytes {
		// PyPI states the file size. npm states the unpacked size, an upper
		// bound only, so its cap is checked on the download itself.
		return nil, amSkip("file is %d MB, over %s", f.Size>>20, amPkgMBVar)
	}
	digest := fetch.Digest(f.Digest)
	if err := digest.Validate(); err != nil {
		return nil, amSkip("unusable digest from the registry")
	}
	if f.Digest == "" {
		b.out.Gap(b.subject, "version "+clipKey(version)+": download not verified: the registry gave no sha256 or sha512 digest")
	}
	if err := registryBudget(b.env).Take(1); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if _, err := b.env.HTTP.Download(fetch.WithoutRedirects(ctx), f.URL, &buf, maxBytes, digest); err != nil {
		return nil, amDownloadErr(ctx, err)
	}
	return buf.Bytes(), nil
}

// policy is the registry's own file hosts (and its base host, so a test
// registry can serve its own files).
func (b *amBuild) policy() registry.URLPolicy {
	if b.kind == SrcNPM {
		return registry.URLPolicy{Hosts: npm.DefaultTarballHosts, Base: RegistryBases.NPM}
	}
	return registry.URLPolicy{Hosts: pypi.DefaultFileHosts, Base: RegistryBases.PyPI}
}

// amDownloadErr sorts a download error into a version skip (a retry cannot
// change it) or an error that ends the job (spent budget, guard, the run
// ending, a server that keeps failing: the job is retried later).
func amDownloadErr(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil, errors.Is(err, fetch.ErrGuard), errors.Is(err, fetch.ErrGiveUp), errors.Is(err, fetch.ErrStalled):
		return err
	case errors.Is(err, fetch.ErrDigestMismatch):
		return amSkip("digest mismatch: the downloaded file is not the one the registry lists, nothing stored")
	case errors.Is(err, fetch.ErrTooLarge):
		return amSkip("download over %s", amPkgMBVar)
	case errors.Is(err, fetch.ErrCredentialURL), errors.Is(err, fetch.ErrRedirectRefused):
		return amSkip("%v", err)
	}
	var he *fetch.HTTPError
	if !errors.As(err, &he) {
		return err
	}
	code := he.Status
	switch {
	case code >= 300 && code < 400:
		return amSkip("the file host answered HTTP %d (a redirect): not followed, only the registry's own file hosts are used", code)
	case code == 404 || code == 410:
		return amSkip("file gone from the registry (HTTP %d): unpublished or removed", code)
	case code >= 400 && code < 500:
		return amSkip("file refused by the registry (HTTP %d)", code)
	}
	return err
}

// extractGaps records what Extract left out: counts by reason and the first
// paths in data, and one gap per version when anything was skipped or a
// limit stopped the extraction.
func (b *amBuild) extractGaps(version string, res artifact.Result) {
	for _, s := range res.Skipped {
		b.countSkip(version, s.Path, s.Reason)
	}
	// Counts keeps counting past the first MaxSkipped entries.
	if m, _ := b.skipped[version].(map[string]any); m != nil {
		for r, n := range res.Counts {
			if n > pkgInt(m[r]) {
				m[r] = n
			}
		}
	}
	if res.Truncated {
		b.out.Gap(b.subject, fmt.Sprintf("version %s: extraction stopped at the %s limit after %d files: later files were not read", clipKey(version), res.Limit, res.Files))
	}
}

func (b *amBuild) countSkip(version, p, reason string) {
	m, _ := b.skipped[version].(map[string]any)
	if m == nil {
		m = map[string]any{}
		b.skipped[version] = m
	}
	m[reason] = pkgInt(m[reason]) + 1
	ps, _ := b.paths[version].([]string)
	if len(ps) < amMaxSkippedPaths {
		b.paths[version] = append(ps, clipKey(p)+" ("+reason+")")
	}
}

// noteSkips writes one gap per version that lost entries.
func (b *amBuild) noteSkips(version string) {
	m, _ := b.skipped[version].(map[string]any)
	if len(m) == 0 {
		return
	}
	reasons := make([]string, 0, len(m))
	total := 0
	for r, n := range m {
		reasons = append(reasons, fmt.Sprintf("%s %d", r, pkgInt(n)))
		total += pkgInt(n)
	}
	sort.Strings(reasons)
	b.out.Gap(b.subject, fmt.Sprintf("version %s: %d archive entries not kept (%s)", clipKey(version), total, strings.Join(reasons, ", ")))
}

// author is the commit author of a version. npm: the publisher npm
// authenticated, named by the registry login, so report.aff.isFor can match
// the account. PyPI does not say who uploaded a file: the author is the
// address the version's own metadata declares (self-declared, which triage
// R-A3 weighs lower). Nobody known: the fixed committer.
func (b *amBuild) author(v amVersion, files []artifact.File) artifact.Ident {
	if b.kind == SrcNPM {
		return amParsePublisher(v.Publisher)
	}
	return amPyPIAuthor(files)
}

// amParsePublisher splits "login <address>".
func amParsePublisher(s string) artifact.Ident {
	s = strings.TrimSpace(s)
	i := strings.LastIndex(s, "<")
	if i < 0 || !strings.HasSuffix(s, ">") {
		return artifact.Ident{Name: s}
	}
	return artifact.Ident{Name: strings.TrimSpace(s[:i]), Email: strings.TrimSpace(s[i+1 : len(s)-1])}
}

// amPyPIAuthor reads the core metadata of an sdist (PKG-INFO at the top) or
// a wheel (<dist>.dist-info/METADATA) for the first usable author or
// maintainer address.
func amPyPIAuthor(files []artifact.File) artifact.Ident {
	var meta []byte
	for _, f := range files {
		dir, base := path.Split(f.Path)
		if (f.Path == "PKG-INFO") || (base == "METADATA" && strings.Count(dir, "/") == 1 && strings.HasSuffix(dir, ".dist-info/")) {
			meta = f.Data
			if f.Path == "PKG-INFO" {
				break
			}
		}
	}
	return amMetadataAuthor(meta)
}

// amMetadataAuthor parses the RFC 822 header block of core metadata.
func amMetadataAuthor(meta []byte) artifact.Ident {
	h := amHeaders(meta)
	for _, field := range []string{"author-email", "maintainer-email"} {
		for _, v := range h[field] {
			for _, a := range pypi.ExtractAddresses(v) {
				addr, ok := people.NormAddr(a.Email)
				if !ok {
					continue
				}
				name := strings.TrimSpace(a.Name)
				if name == "" && field == "author-email" && len(h["author"]) > 0 {
					name = strings.TrimSpace(h["author"][0])
				}
				return artifact.Ident{Name: name, Email: addr}
			}
		}
	}
	return artifact.Ident{}
}

// amHeaders reads header lines up to the first blank line: "Name: value",
// with continuation lines folded in. Field names are lower-cased.
func amHeaders(meta []byte) map[string][]string {
	h := map[string][]string{}
	if len(meta) > amMetaMax {
		meta = meta[:amMetaMax]
	}
	sc := bufio.NewScanner(bytes.NewReader(meta))
	sc.Buffer(make([]byte, 0, 4096), amMetaMax)
	last := ""
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && last != "" {
			vs := h[last]
			vs[len(vs)-1] += " " + strings.TrimSpace(line)
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			last = ""
			continue
		}
		last = strings.ToLower(strings.TrimSpace(k))
		h[last] = append(h[last], strings.TrimSpace(v))
	}
	return h
}

// --- version lists ---

func amParseVersions(raw any) (out []amVersion, bad int) {
	list, _ := raw.([]any)
	seen := map[string]bool{}
	for _, x := range list {
		m, _ := x.(map[string]any)
		v := amVersion{Name: str(m, "version"), Publisher: str(m, "publisher")}
		v.Time, _ = time.Parse(time.RFC3339, str(m, "time"))
		fl, _ := m["files"].([]any)
		for _, y := range fl {
			f, _ := y.(map[string]any)
			af := amFile{URL: str(f, "url"), Filename: str(f, "filename"), Digest: str(f, "digest"), Kind: str(f, "kind")}
			if n, ok := f["size"].(float64); ok && n > 0 {
				af.Size = int64(n)
			}
			if af.URL != "" {
				v.Files = append(v.Files, af)
			}
		}
		if v.Name == "" || len(v.Files) == 0 || seen[v.Name] {
			bad++
			continue
		}
		seen[v.Name] = true
		out = append(out, v)
	}
	return out, bad
}

// amOldVersions are the versions an earlier build recorded in data.commits,
// with what is needed to download them again for a rebuild.
func amOldVersions(data map[string]any) []amVersion {
	cs, _ := data["commits"].(map[string]any)
	var out []amVersion
	for _, x := range cs {
		c, _ := x.(map[string]any)
		if c == nil || boolean(c, "latest_restore") || str(c, "v") == "" || str(c, "src") == "" {
			continue
		}
		v := amVersion{Name: str(c, "v"), Publisher: str(c, "publisher"),
			Files: []amFile{{URL: str(c, "src"), Filename: str(c, "filename"), Digest: str(c, "digest"), Kind: str(c, "kind")}}}
		v.Time, _ = time.Parse(time.RFC3339, str(c, "time"))
		out = append(out, v)
	}
	return out
}

// amCommitInfo is the data.commits entry of a version this job did not
// fetch: the recorded one, else what data.versions says.
func amCommitInfo(data map[string]any, version string) map[string]any {
	cs, _ := data["commits"].(map[string]any)
	for _, x := range cs {
		if c, _ := x.(map[string]any); c != nil && str(c, "v") == version && !boolean(c, "latest_restore") {
			return c
		}
	}
	info := map[string]any{"v": version}
	vs, _ := amParseVersions(data["versions"])
	for _, v := range vs {
		if v.Name == version {
			info["src"], info["filename"], info["kind"] = v.Files[0].URL, v.Files[0].Filename, v.Files[0].Kind
		}
	}
	return info
}

// amUnion is wanted plus the old versions it does not list.
func amUnion(wanted, old []amVersion) []amVersion {
	out := slices.Clone(wanted)
	for _, o := range old {
		if !slices.ContainsFunc(out, func(v amVersion) bool { return v.Name == o.Name }) {
			out = append(out, o)
		}
	}
	return out
}

// amSortChain orders versions oldest first: by time, undated ones after the
// dated ones, ties by version number (the order packages.go uses).
func amSortChain(vs []amVersion) {
	sort.SliceStable(vs, func(i, j int) bool {
		ti, tj := vs[i].Time, vs[j].Time
		if ti.IsZero() != tj.IsZero() {
			return tj.IsZero()
		}
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		if c := registry.CompareVersions(vs[i].Name, vs[j].Name); c != 0 {
			return c < 0
		}
		return vs[i].Name < vs[j].Name
	})
}

// amDateOf is the commit date of v: its publish time, never before the
// version ahead of it (dates on the chain must not go back), so an undated
// version takes the date of the one before.
func amDateOf(v amVersion, prev time.Time) time.Time {
	d := v.Time.UTC().Truncate(time.Second)
	if v.Time.IsZero() || d.Before(prev) {
		return prev
	}
	return d
}

// amEstimateKB is the stated size of the versions, -1 when none is stated
// (reserveMirror then reserves MUNCHER_DEFAULT_REPO_MB).
func amEstimateKB(vs []amVersion) float64 {
	var n int64
	for _, v := range vs {
		for _, f := range v.Files {
			n += f.Size
		}
	}
	if n == 0 {
		return -1
	}
	return float64(n) / 1024
}

// amCheckName mirrors the builder's rule for version names (they go into a
// commit message line the builder parses back).
func amCheckName(n string) error {
	if n == "" || len(n) > 256 || strings.TrimSpace(n) != n || strings.ContainsFunc(n, func(r rune) bool {
		return r < 0x20 || (r >= 0x7f && r <= 0x9f)
	}) || !utf8.ValidString(n) {
		return fmt.Errorf("unusable version name %q", clipKey(n))
	}
	return nil
}

var amReTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,199}$`)

// amTag is the tag of a version, "" when the version is not a plain git ref
// name (the commit is still on main, so on_branch holds).
func amTag(v string) string {
	if !amReTag.MatchString(v) || strings.Contains(v, "..") || strings.HasSuffix(v, ".") || strings.HasSuffix(v, ".lock") {
		return ""
	}
	return v
}

// amPkgName is the registry name of the package.
func amPkgName(e store.Entity) string {
	if n := str(e.Data, "name"); n != "" {
		return n
	}
	return e.Key
}

func amDirExists(p string) bool {
	_, err := os.Lstat(p)
	return !errors.Is(err, fs.ErrNotExist)
}
