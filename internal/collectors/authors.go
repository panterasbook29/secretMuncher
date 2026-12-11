package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/gitx"
)

// G10 phase A: author-only mirrors of third-party repos (scope
// work_email_commits). Only the commits of the company's allowed authors are
// in scope there, so the mirror holds every commit and tree (blobless) plus
// exactly the blobs git log -p reads to show those commits' diffs, the HEAD
// version of every file they added or modified (in_head), and next to the
// private keys among those files, the sibling scripts and certificates that
// finding context reads. After each fetch the promisor settings are removed:
// no later git command can fetch a blob, and a blob that is not local reads
// as unknown, never as absent.
//
// gitleaks scans the mirror with its usual author filter. TruffleHog and
// Kingfisher cannot filter by author and skip these mirrors until the view
// repository of phase B.

// mirrorAuthorsState is data.mirror for a G10 partial mirror.
const mirrorAuthorsState = "authors"

// holdsWork reports a mirror state whose commits are all local and whose
// company-author commits were scanned (full, or a G10 partial mirror).
func holdsWork(state string) bool { return state == "full" || state == mirrorAuthorsState }

// authorBatchCommits is how many commits one blob fetch covers. Blob sizes
// are unknown before they arrive, so the byte cap is checked between batches.
// Tests lower it.
var authorBatchCommits = 500

func maxAuthorCommits() int { return envInt("MUNCHER_MAX_AUTHOR_COMMITS", 2000) }

func maxAuthorBlobKB() float64 { return float64(envInt("MUNCHER_MAX_AUTHOR_BLOBS_MB", 1024)) * 1024 }

// authorsKeys are the data keys an authors mirror writes. A full mirror nulls
// them (json_patch removes a null), so a scope upgrade leaves none behind.
var authorsKeys = []string{"mirror_authors", "authors_commits", "authors_scanned", "authors_capped", "authors_merges",
	"authors_committer_only", "authors_fetched_kb", "authors_filter_ignored", "view_path"}

// errBlobFetch means the remote would not serve blobs by id (or served fewer
// than asked). The caller falls back to a full mirror.
var errBlobFetch = errors.New("blob fetch by id failed")

// errFilterIgnored means the remote ignored --filter=blob:none and sent more
// blob bytes than MUNCHER_MAX_AUTHOR_BLOBS_MB. The partial mirror is deleted.
var errFilterIgnored = errors.New("the remote ignored the blob filter")

type authorsOpts struct {
	Authors       []string // allowed addresses, normalized and sorted
	DefaultBranch string
	Transport     gitx.Opts
	MaxCommits    int
	MaxBlobKB     float64
	PrevBlobKB    float64 // blob bytes earlier runs fetched into this mirror
}

type authorsResult struct {
	Commits       int     // non-merge commits the author filter selects
	Scanned       int     // the newest of those, whose blobs are local
	Merges        int     // merges by those authors: git log -p shows no diff for them
	CommitterOnly int     // committed, not authored, by an allowed address
	CappedBy      string  // the variable that stopped the blob fetch, "" if none
	OldestScanned string  // committer date of the oldest scanned commit
	FetchedKB     float64 // blob bytes fetched in this run (pack growth)
	FilterIgnored bool    // the remote sent blobs with the blobless fetch
}

// authorCommit is one commit by an allowed author.
type authorCommit struct {
	SHA     string
	Parents []string
	Time    int64
	Date    string
	scan    []string          // blobs git log -p reads for its diff
	added   map[string]string // path -> new blob, for what it adds or modifies
}

// rawChange is one record of git diff-tree --raw.
type rawChange struct {
	OldMode, NewMode, OldOID, NewOID, Status, Path string
}

// lsEntry is one record of git ls-tree.
type lsEntry struct {
	Mode, Type, OID, Path string
}

// treeItem is one entry of a binary tree object.
type treeItem struct {
	Mode, Name, OID string
}

// mirrorGit runs git in a mirror with the transport options and returns
// stdout. The error carries git's stderr.
func mirrorGit(ctx context.Context, dir string, o gitx.Opts, stdin []byte, args ...string) ([]byte, error) {
	cmd := gitCmdOpts(ctx, dir, o, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("git %s: %v: %s", subcommand(args), err, clipStderr(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// subcommand is the git subcommand in args, after any "-c key=value" pairs.
func subcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-c":
			i++
		case !strings.HasPrefix(args[i], "-"):
			return args[i]
		}
	}
	return "?"
}

func clipStderr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = s[len(s)-400:]
	}
	return s
}

// fetchConfig keeps a fetch from starting background work on a repo whose
// blobs are mostly missing.
var fetchConfig = []string{"-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.writeCommitGraph=false"}

// MirrorAuthors creates or refreshes the author-only mirror of a third-party
// repo at dst: every branch and tag without blobs (no PR heads), then the
// blobs of the allowed authors' commits, newest first, in batches until
// o.MaxCommits commits or o.MaxBlobKB of fetched packs. dst must be empty or
// a partial mirror. A missing repo is ErrRepoGone, an anonymous refusal
// ErrRepoNotPublic, a remote that refuses blobs by id errBlobFetch.
func MirrorAuthors(ctx context.Context, dst, cloneURL string, o authorsOpts) (authorsResult, error) {
	var res authorsResult
	if err := checkRemoteURL(cloneURL, o.Transport); err != nil {
		return res, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Minute)
	defer cancel()
	if err := initPartialMirror(ctx, dst, cloneURL, o.Transport); err != nil {
		return res, err
	}
	if err := setPromisor(ctx, dst, true); err != nil {
		return res, err
	}
	done := false
	defer func() {
		// Best effort on error paths: a removed mirror has nothing to reset.
		if !done && isBareRepo(dst) {
			_ = setPromisor(context.WithoutCancel(ctx), dst, false)
		}
	}()
	blobsBefore, err := countBlobs(ctx, dst)
	if err != nil {
		return res, err
	}
	kbBefore := packKB(ctx, dst)
	args := append(append([]string{}, fetchConfig...), "fetch", "--quiet", "--prune", "--no-tags", "--filter=blob:none",
		"origin", "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*")
	if _, err := mirrorGit(ctx, dst, o.Transport, nil, args...); err != nil {
		if kind := classifyFetch(err.Error()); kind != nil {
			_ = removeMirror(dst)
			return res, fmt.Errorf("%w: %v", kind, err)
		}
		return res, err
	}
	blobsAfter, err := countBlobs(ctx, dst)
	if err != nil {
		return res, err
	}
	if blobsAfter > blobsBefore {
		// blob:none sends no blob at all: this remote sent them anyway.
		res.FilterIgnored = true
		if grown := packKB(ctx, dst) - kbBefore; grown > o.MaxBlobKB {
			if err := removeMirror(dst); err != nil {
				return res, err
			}
			return res, fmt.Errorf("%w: it sent %.0f MB, over MUNCHER_MAX_AUTHOR_BLOBS_MB", errFilterIgnored, grown/1024)
		}
	}
	pointHead(ctx, dst, o.Transport, o.DefaultBranch)
	head, err := headEntries(ctx, dst)
	if err != nil {
		return res, err
	}
	start := packKB(ctx, dst)
	// git log reads HEAD:.mailmap and the HEAD .gitattributes files of a bare
	// repo. They come first: the author filter itself applies the mailmap.
	if err := fetchMissing(ctx, dst, o.Transport, repoBlobs(head)); err != nil {
		return res, err
	}
	if err := fetchAuthorBlobs(ctx, dst, o, head, start, &res); err != nil {
		return res, err
	}
	res.FetchedKB = max(0, packKB(ctx, dst)-start)
	if err := setPromisor(ctx, dst, false); err != nil {
		return res, err
	}
	done = true
	return res, nil
}

// fetchAuthorBlobs selects the authors' commits and fetches their blobs in
// batches, newest first, under the commit and byte caps. The byte cap counts
// every run's blob fetches (o.PrevBlobKB plus growth since start): a batch
// with blobs to fetch is not started once it is passed, and a batch already
// local costs nothing. One batch can overshoot the cap, since blob sizes are
// unknown until they arrive.
func fetchAuthorBlobs(ctx context.Context, dst string, o authorsOpts, head map[string]lsEntry, start float64, res *authorsResult) error {
	commits, merges, err := authorCommits(ctx, dst, o.Authors)
	if err != nil {
		return err
	}
	res.Commits, res.Merges = len(commits), merges
	if res.CommitterOnly, err = committerOnly(ctx, dst, o.Authors); err != nil {
		return err
	}
	todo := commits
	if o.MaxCommits > 0 && len(todo) > o.MaxCommits {
		todo, res.CappedBy = todo[:o.MaxCommits], "MUNCHER_MAX_AUTHOR_COMMITS"
	}
	for i := 0; i < len(todo); i += authorBatchCommits {
		batch := todo[i:min(i+authorBatchCommits, len(todo))]
		diffs, heads, err := batchBlobs(ctx, dst, batch, head)
		if err != nil {
			return err
		}
		missing, err := missingObjects(ctx, dst, diffs)
		if err != nil {
			return err
		}
		if len(missing) > 0 && o.PrevBlobKB+packKB(ctx, dst)-start > o.MaxBlobKB {
			res.CappedBy = "MUNCHER_MAX_AUTHOR_BLOBS_MB"
			break
		}
		// HEAD versions change when the remote moves: fetched even for a
		// batch whose diffs are local, and never a reason to stop.
		if err := fetchMissing(ctx, dst, o.Transport, append(missing, heads...)); err != nil {
			return err
		}
		if len(missing) > 0 {
			// Sibling files matter only next to private keys (locctx), which
			// are known once the new sides are local. A batch that was local
			// already got its siblings in the run that fetched it.
			sib, err := keySiblings(ctx, dst, batch)
			if err != nil {
				return err
			}
			if err := fetchMissing(ctx, dst, o.Transport, sib); err != nil {
				return err
			}
		}
		res.Scanned = i + len(batch)
		res.OldestScanned = batch[len(batch)-1].Date
	}
	return nil
}

// batchBlobs returns what a batch of commits needs: the blobs of their diffs
// and the HEAD version of each path they added or modified (in_head).
func batchBlobs(ctx context.Context, dir string, batch []authorCommit, head map[string]lsEntry) (diffs, heads []string, err error) {
	if err := authorChanges(ctx, dir, batch); err != nil {
		return nil, nil, err
	}
	d, h := map[string]bool{}, map[string]bool{}
	for _, c := range batch {
		for _, b := range c.scan {
			d[b] = true
		}
		for p := range c.added {
			if e, ok := head[p]; ok && e.Type == "blob" {
				h[e.OID] = true
			}
		}
	}
	return sortedSet(d), sortedSet(h), nil
}

// keySiblings returns the sibling blobs finding context reads next to the
// files of a batch whose new version holds a private key: scripts in the same
// directory (keygen) and same-stem certificates, as the commit has them.
func keySiblings(ctx context.Context, dir string, batch []authorCommit) ([]string, error) {
	var oids []string
	for _, c := range batch {
		for _, oid := range c.added {
			oids = append(oids, oid)
		}
	}
	keys, err := blobsWith(ctx, dir, oids, "private key")
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	var at []commitPath
	for _, c := range batch {
		for p, oid := range c.added {
			if keys[oid] {
				at = append(at, commitPath{c.SHA, p})
			}
		}
	}
	sort.Slice(at, func(i, j int) bool { return at[i].commit+at[i].path < at[j].commit+at[j].path })
	return siblingBlobs(ctx, dir, at)
}

// blobsWith returns the blobs among oids whose content holds needle (lower
// case ASCII), ignoring case. One cat-file process streams them, so a large
// blob is never held in memory whole.
func blobsWith(ctx context.Context, dir string, oids []string, needle string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(oids) == 0 {
		return out, nil
	}
	cmd := gitCmd(ctx, dir, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(strings.Join(oids, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	scanErr := scanBatch(bufio.NewReaderSize(pipe, 64<<10), []byte(needle), out)
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git cat-file: %v: %s", err, clipStderr(stderr.String()))
	}
	return out, scanErr
}

// scanBatch reads cat-file --batch output and marks each object whose
// content holds needle (case-insensitive).
func scanBatch(r *bufio.Reader, needle []byte, out map[string]bool) error {
	buf := make([]byte, 64<<10)
	for {
		hdr, err := r.ReadString('\n')
		if err == io.EOF && hdr == "" {
			return nil
		}
		if err != nil {
			return fmt.Errorf("cat-file: %w", err)
		}
		f := strings.Fields(hdr)
		if len(f) != 3 {
			continue // "<id> missing"
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return errors.New("cat-file: bad object size")
		}
		var tail []byte
		for left := size; left > 0; {
			n, err := io.ReadFull(r, buf[:min(int64(len(buf)), left)])
			if err != nil {
				return fmt.Errorf("cat-file: %w", err)
			}
			left -= int64(n)
			chunk := append(tail, bytes.ToLower(buf[:n])...)
			if bytes.Contains(chunk, needle) {
				out[f[0]] = true
			}
			// Keep the end of the chunk: the needle may straddle two reads.
			tail = append([]byte{}, chunk[max(0, len(chunk)-len(needle)+1):]...)
		}
		if _, err := r.ReadByte(); err != nil { // the newline after the contents
			return fmt.Errorf("cat-file: %w", err)
		}
	}
}

// commitPath is a path as one commit has it.
type commitPath struct{ commit, path string }

// initPartialMirror creates dst as an empty bare repo with origin, or points
// an existing one at cloneURL.
func initPartialMirror(ctx context.Context, dst, cloneURL string, o gitx.Opts) error {
	if _, err := os.Stat(filepath.Join(dst, "HEAD")); err == nil {
		_, err := mirrorGit(ctx, dst, o, nil, "remote", "set-url", "origin", cloneURL)
		return err
	}
	if err := removeMirror(dst); err != nil { // leftovers of an interrupted init
		return err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	if _, err := mirrorGit(ctx, dst, o, nil, "init", "--quiet", "--bare"); err != nil {
		return err
	}
	_, err := mirrorGit(ctx, dst, o, nil, "remote", "add", "origin", cloneURL)
	return err
}

// setPromisor marks origin as a promisor remote (on) for a fetch, or removes
// every partial clone setting (off) so that nothing can fetch a missing blob
// later. git then reports a missing blob as unreadable.
func setPromisor(ctx context.Context, dir string, on bool) error {
	if on {
		for _, kv := range [][2]string{{"remote.origin.promisor", "true"}, {"remote.origin.partialclonefilter", "blob:none"}} {
			if _, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, "config", kv[0], kv[1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, k := range []string{"remote.origin.promisor", "remote.origin.partialclonefilter", "extensions.partialclone"} {
		// Exit 5: the key was not set.
		if err := gitCmd(ctx, dir, "config", "--unset-all", k).Run(); err != nil {
			var ee interface{ ExitCode() int }
			if !errors.As(err, &ee) || ee.ExitCode() != 5 {
				return fmt.Errorf("unset %s: %w", k, err)
			}
		}
	}
	if promisorSet(ctx, dir) {
		return errors.New("partial clone settings still present after removal")
	}
	return nil
}

// promisorSet reports any setting that would let git fetch a missing object.
func promisorSet(ctx context.Context, dir string) bool {
	b, _ := gitCmd(ctx, dir, "config", "--get-regexp", `^(remote\..*\.(promisor|partialclonefilter)|extensions\.partialclone)$`).Output()
	return len(bytes.TrimSpace(b)) > 0
}

// pointHead sets HEAD to the remote's default branch, else defaultBranch.
func pointHead(ctx context.Context, dst string, o gitx.Opts, defaultBranch string) {
	head := ""
	if b, err := gitCmdOpts(ctx, dst, o, "ls-remote", "--symref", "origin", "HEAD").Output(); err == nil {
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
	if strings.HasPrefix(head, "refs/heads/") {
		_ = gitCmd(ctx, dst, "symbolic-ref", "HEAD", head).Run()
	}
}

// countBlobs counts the blobs present locally.
func countBlobs(ctx context.Context, dir string) (int, error) {
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, "cat-file", "--batch-all-objects", "--unordered", "--batch-check=%(objecttype)")
	if err != nil {
		return 0, err
	}
	return bytes.Count(b, []byte("blob\n")), nil
}

// packKB is the on-disk size of the object store in KB (packs and loose).
func packKB(ctx context.Context, dir string) float64 {
	b, err := gitCmd(ctx, dir, "count-objects", "-v").Output()
	if err != nil {
		return 0
	}
	kb := 0.0
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ": ")
		if k == "size" || k == "size-pack" {
			n, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
			kb += n
		}
	}
	return kb
}

// fetchMissing fetches the blobs of oids that are not local, in one request,
// and fails unless all of them are local afterwards.
func fetchMissing(ctx context.Context, dir string, o gitx.Opts, oids []string) error {
	missing, err := missingObjects(ctx, dir, oids)
	if err != nil || len(missing) == 0 {
		return err
	}
	args := append(append([]string{}, fetchConfig...), "-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet", "--no-tags",
		"--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin", "origin")
	if _, err := mirrorGit(ctx, dir, o, []byte(strings.Join(missing, "\n")+"\n"), args...); err != nil {
		if kind := classifyFetch(err.Error()); kind != nil {
			return fmt.Errorf("%w: %v", kind, err)
		}
		if refusedWant(err.Error()) {
			return fmt.Errorf("%w: %v", errBlobFetch, err)
		}
		// A network or server failure: retried on the next run, never a
		// reason to fetch the whole repo.
		return fmt.Errorf("blob fetch: %w", err)
	}
	still, err := missingObjects(ctx, dir, missing)
	if err != nil {
		return err
	}
	if len(still) > 0 {
		return fmt.Errorf("%w: %d of %d blobs still missing after the fetch", errBlobFetch, len(still), len(missing))
	}
	return nil
}

// refusedWant reports git's messages for a server that will not send an
// object asked for by id.
func refusedWant(msg string) bool {
	for _, s := range []string{"not our ref", "unadvertised object", "Server does not allow request"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// missingObjects returns the ids of oids that are not in the local store. It
// reads object headers only (cat-file never fetches under GIT_NO_LAZY_FETCH).
func missingObjects(ctx context.Context, dir string, oids []string) ([]string, error) {
	if len(oids) == 0 {
		return nil, nil
	}
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, []byte(strings.Join(oids, "\n")+"\n"), "cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == "missing" {
			out = append(out, f[0])
		}
	}
	return out, nil
}

// authorFilter is the commit filter gitleaks applies (scan.Gitleaks): a
// case-insensitive substring of "Name <address>", after the mailmap. The
// commits it selects must be exactly the commits whose blobs are fetched,
// or gitleaks fails on a missing blob.
func authorFilter(flag string, authors []string) []string {
	args := []string{"--fixed-strings", "--regexp-ignore-case"}
	for _, a := range authors {
		args = append(args, flag+a)
	}
	return args
}

// authorCommits lists the non-merge commits of every ref that the author
// filter selects, newest first by committer date, and counts the merges it
// selects. No authors selects nothing.
func authorCommits(ctx context.Context, dir string, authors []string) ([]authorCommit, int, error) {
	if len(authors) == 0 {
		return nil, 0, nil
	}
	args := append([]string{"log", "--all", "--no-color", "--format=%H%x1f%P%x1f%ct%x1f%cI"}, authorFilter("--author=", authors)...)
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, args...)
	if err != nil {
		return nil, 0, err
	}
	all := parseAuthorLog(b)
	var cs []authorCommit
	merges := 0
	for _, c := range all {
		if len(c.Parents) > 1 {
			merges++
			continue
		}
		cs = append(cs, c)
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].Time != cs[j].Time {
			return cs[i].Time > cs[j].Time
		}
		return cs[i].SHA < cs[j].SHA
	})
	return cs, merges, nil
}

// parseAuthorLog reads lines of %H US %P US %ct US %cI.
func parseAuthorLog(b []byte) []authorCommit {
	var out []authorCommit
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\x1f")
		if len(f) != 4 || !reObjectID.MatchString(f[0]) {
			continue
		}
		t, _ := strconv.ParseInt(f[2], 10, 64)
		c := authorCommit{SHA: f[0], Time: t, Date: f[3]}
		for _, p := range strings.Fields(f[1]) {
			if reObjectID.MatchString(p) {
				c.Parents = append(c.Parents, p)
			}
		}
		out = append(out, c)
	}
	return out
}

// committerOnly counts commits an allowed address committed but did not
// author (a maintainer applying someone's patch). They are out of scope.
func committerOnly(ctx context.Context, dir string, authors []string) (int, error) {
	if len(authors) == 0 {
		return 0, nil
	}
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, append([]string{"log", "--all", "--no-color", "--format=%H"}, authorFilter("--committer=", authors)...)...)
	if err != nil {
		return 0, err
	}
	by, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, append([]string{"log", "--all", "--no-color", "--format=%H"}, authorFilter("--author=", authors)...)...)
	if err != nil {
		return 0, err
	}
	authored := map[string]bool{}
	for _, s := range strings.Fields(string(by)) {
		authored[s] = true
	}
	n := 0
	for _, s := range strings.Fields(string(b)) {
		if !authored[s] {
			n++
		}
	}
	return n, nil
}

// zeroOID reports git's all-zero id (no object on that side).
func zeroOID(s string) bool { return strings.Trim(s, "0") == "" }

// authorChanges fills in, for each (non-merge) commit, the blobs git log -p
// reads for its diff and the files it adds or modifies. It reads trees only:
// one diff-tree process for all commits, without rename detection. git log -p
// reads both sides of every change: a deletion prints the removed lines, and
// rename detection compares deleted and added files. A submodule (mode
// 160000) has no blob.
func authorChanges(ctx context.Context, dir string, cs []authorCommit) error {
	if len(cs) == 0 {
		return nil
	}
	var in strings.Builder
	for _, c := range cs {
		in.WriteString(c.SHA + "\n")
	}
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, []byte(in.String()), "diff-tree", "--stdin", "-r", "--root", "--no-renames", "--raw", "-z")
	if err != nil {
		return err
	}
	byCommit := parseDiffTree(b)
	for i := range cs {
		cs[i].scan, cs[i].added = diffBlobs(byCommit[cs[i].SHA])
	}
	return nil
}

// diffBlobs applies the rules of authorChanges to one commit's changes.
func diffBlobs(chs []rawChange) (scan []string, added map[string]string) {
	set := map[string]bool{}
	added = map[string]string{}
	for _, ch := range chs {
		if !zeroOID(ch.NewOID) && ch.NewMode != "160000" {
			set[ch.NewOID] = true
			added[ch.Path] = ch.NewOID
		}
		if !zeroOID(ch.OldOID) && ch.OldMode != "160000" {
			set[ch.OldOID] = true
		}
	}
	return sortedSet(set), added
}

// parseDiffTree reads git diff-tree --stdin -r --raw -z output: a commit id
// field, then for each change a ":<modes> <ids> <status>" field and a path
// field (no renames, so one path).
func parseDiffTree(b []byte) map[string][]rawChange {
	out := map[string][]rawChange{}
	fields := strings.Split(string(b), "\x00")
	cur := ""
	for i := 0; i < len(fields); i++ {
		f := strings.TrimLeft(fields[i], "\n")
		if !strings.HasPrefix(f, ":") {
			if reObjectID.MatchString(f) {
				cur = f
			}
			continue
		}
		m := strings.Fields(f[1:])
		if len(m) < 5 || i+1 >= len(fields) || cur == "" {
			continue
		}
		i++
		out[cur] = append(out[cur], rawChange{OldMode: m[0], NewMode: m[1], OldOID: m[2], NewOID: m[3], Status: m[4], Path: fields[i]})
	}
	return out
}

// headEntries lists every path of the HEAD tree (trees only, no blob read).
// An unborn HEAD gives an empty map.
func headEntries(ctx context.Context, dir string) (map[string]lsEntry, error) {
	if gitCmd(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{tree}").Run() != nil {
		return map[string]lsEntry{}, nil
	}
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
	if err != nil {
		return nil, err
	}
	m := map[string]lsEntry{}
	for _, e := range parseLsTree(b) {
		m[e.Path] = e
	}
	return m, nil
}

// parseLsTree reads git ls-tree -z output ("<mode> <type> <id>\t<path>").
func parseLsTree(b []byte) []lsEntry {
	var out []lsEntry
	for _, rec := range strings.Split(string(b), "\x00") {
		meta, p, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) < 3 || p == "" {
			continue
		}
		out = append(out, lsEntry{Mode: f[0], Type: f[1], OID: f[2], Path: p})
	}
	return out
}

// repoBlobs are the blobs plain git log reads in a bare repo: HEAD:.mailmap
// and every .gitattributes of the HEAD tree (attributes come from HEAD).
func repoBlobs(head map[string]lsEntry) []string {
	var out []string
	for p, e := range head {
		if e.Type == "blob" && (p == ".mailmap" || path.Base(p) == ".gitattributes") {
			out = append(out, e.OID)
		}
	}
	sort.Strings(out)
	return out
}

// reSiblingScript is locctx's keygen script pattern (compute.go reScript).
var reSiblingScript = regexp.MustCompile(`(?i)\.(sh|bash|ps1|bat|cmd|py|mk)$|^Makefile$`)

// siblingExts are the certificate extensions locctx reads next to a key.
var siblingExts = []string{".crt", ".pem", ".cer"}

// siblingBlobs returns the blobs finding context may read next to each
// (commit, path): scripts in the same directory and same-stem certificates.
// The directory listings come from one cat-file process.
func siblingBlobs(ctx context.Context, dir string, at []commitPath) ([]string, error) {
	type want struct {
		stems map[string]bool
	}
	var specs []string
	wants := map[string]want{}
	for _, cp := range at {
		d, base := splitPath(cp.path)
		if strings.ContainsAny(d, "\n\r") {
			continue // cat-file --batch input is one name per line
		}
		spec := cp.commit + ":" + d
		if d == "" {
			spec = cp.commit + "^{tree}"
		}
		w, ok := wants[spec]
		if !ok {
			w = want{stems: map[string]bool{}}
			wants[spec] = w
			specs = append(specs, spec)
		}
		w.stems[strings.TrimSuffix(base, path.Ext(base))] = true
	}
	if len(specs) == 0 {
		return nil, nil
	}
	n, err := oidLen(ctx, dir)
	if err != nil {
		return nil, err
	}
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, []byte(strings.Join(specs, "\n")+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	trees, err := parseTreeBatch(b, n)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for i, items := range trees {
		if i >= len(specs) {
			break
		}
		w := wants[specs[i]]
		for _, it := range items {
			if !strings.HasPrefix(it.Mode, "10") { // blobs and executables, not trees, links or submodules
				continue
			}
			stem, ext := strings.TrimSuffix(it.Name, path.Ext(it.Name)), path.Ext(it.Name)
			if reSiblingScript.MatchString(it.Name) || (w.stems[stem] && slices.Contains(siblingExts, ext)) {
				set[it.OID] = true
			}
		}
	}
	return sortedSet(set), nil
}

// oidLen is the raw length of an object id in this repo (SHA-1 or SHA-256).
func oidLen(ctx context.Context, dir string) (int, error) {
	b, err := mirrorGit(ctx, dir, gitx.Opts{}, nil, "rev-parse", "--show-object-format")
	if err != nil {
		return 0, err
	}
	switch strings.TrimSpace(string(b)) {
	case "sha1":
		return 20, nil
	case "sha256":
		return 32, nil
	}
	return 0, fmt.Errorf("unknown object format %q", strings.TrimSpace(string(b)))
}

// parseTreeBatch reads git cat-file --batch output, one tree per input line.
// An input that is missing or not a tree gives a nil entry.
func parseTreeBatch(b []byte, oidLen int) ([][]treeItem, error) {
	var out [][]treeItem
	for len(b) > 0 {
		nl := bytes.IndexByte(b, '\n')
		if nl < 0 {
			return out, errors.New("cat-file: truncated header")
		}
		hdr := strings.Fields(string(b[:nl]))
		b = b[nl+1:]
		if len(hdr) != 3 {
			// "<input> missing" or "<input> ambiguous": no contents follow.
			out = append(out, nil)
			continue
		}
		size, err := strconv.Atoi(hdr[2])
		if err != nil || size < 0 || size+1 > len(b) {
			return out, errors.New("cat-file: bad object size")
		}
		body := b[:size]
		b = b[size+1:]
		if hdr[1] != "tree" {
			out = append(out, nil)
			continue
		}
		items, err := parseTree(body, oidLen)
		if err != nil {
			return out, err
		}
		out = append(out, items)
	}
	return out, nil
}

// parseTree reads a raw tree object: "<mode> <name>\0<raw id>" repeated.
func parseTree(b []byte, oidLen int) ([]treeItem, error) {
	var out []treeItem
	for len(b) > 0 {
		sp := bytes.IndexByte(b, ' ')
		if sp <= 0 {
			return nil, errors.New("tree: bad mode")
		}
		nul := bytes.IndexByte(b[sp+1:], 0)
		if nul < 0 || sp+1+nul+1+oidLen > len(b) {
			return nil, errors.New("tree: truncated entry")
		}
		name := string(b[sp+1 : sp+1+nul])
		id := b[sp+1+nul+1 : sp+1+nul+1+oidLen]
		out = append(out, treeItem{Mode: string(b[:sp]), Name: name, OID: hex.EncodeToString(id)})
		b = b[sp+1+nul+1+oidLen:]
	}
	return out, nil
}

// legacyFullMirror reports a complete mirror of a work-email repo made before
// G10 (no promisor pack, at least one ref). It stays full: no automatic
// migration (CONVENTIONS).
func legacyFullMirror(ctx context.Context, dir string) bool {
	if !isBareRepo(dir) || hasPromisorPack(dir) || isPartial(ctx, dir) || promisorSet(ctx, dir) {
		return false
	}
	b, _ := gitCmd(ctx, dir, "for-each-ref", "--count=1", "--format=%(refname)").Output()
	return len(bytes.TrimSpace(b)) > 0
}

// authorsScanDir returns the repo gitleaks should scan for the authors'
// commits of an authors mirror: the mirror itself when the blobs of every
// commit the filter selects are local, else a scan repo under work that
// exposes only the scanned commits (cleanup removes it), "" when no commit
// can be scanned. scanned is the mirror's authors_scanned (newest first), < 0
// for all. n is how many commits the returned repo exposes.
func authorsScanDir(ctx context.Context, mirror, work string, authors []string, scanned int) (dir string, n int, cleanup func(), err error) {
	cleanup = func() {}
	cs, _, err := authorCommits(ctx, mirror, authors)
	if err != nil || len(cs) == 0 {
		return "", 0, cleanup, err // merges alone show no diff: nothing to scan
	}
	cand := cs
	if scanned >= 0 && scanned < len(cand) {
		cand = cand[:scanned]
	}
	if err := authorChanges(ctx, mirror, cand); err != nil {
		return "", 0, cleanup, err
	}
	var need []string
	for _, c := range cand {
		need = append(need, c.scan...)
	}
	missing, err := missingObjects(ctx, mirror, need)
	if err != nil {
		return "", 0, cleanup, err
	}
	gone := map[string]bool{}
	for _, m := range missing {
		gone[m] = true
	}
	var local []authorCommit
	for _, c := range cand {
		ok := true
		for _, b := range c.scan {
			if gone[b] {
				ok = false
				break
			}
		}
		if ok {
			local = append(local, c)
		}
	}
	if len(local) == len(cs) {
		return mirror, len(local), cleanup, nil
	}
	if len(local) == 0 {
		return "", 0, cleanup, nil
	}
	dst := filepath.Join(work, "capped.git")
	if err := buildCapRepo(ctx, mirror, dst, local); err != nil {
		_ = removeMirror(dst)
		return "", 0, cleanup, err
	}
	return dst, len(local), func() { _ = removeMirror(dst) }, nil
}

// checkDiffsReadable runs the git log -p that gitleaks will run, discarding
// the output. gitleaks exits 0 with no findings when its git log fails (a
// missing blob), so a failure must be caught before it is read as clean.
func checkDiffsReadable(ctx context.Context, dir string, authors []string) error {
	cmd := gitCmd(ctx, dir, append([]string{"log", "-p", "-U0", "--all"}, authorFilter("--author=", authors)...)...)
	cmd.Stdout = io.Discard
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git log -p: %v: %s", err, clipStderr(stderr.String()))
	}
	for _, l := range strings.Split(stderr.String(), "\n") {
		// gitleaks also fails on any stderr line it does not know.
		if l = strings.TrimSpace(l); l != "" && !gitleaksToleratedStderr(l) {
			return fmt.Errorf("git log -p wrote to stderr: %s", clipStderr(l))
		}
	}
	return nil
}

// gitleaksTolerated are the git log warnings gitleaks logs and scans past
// (its git source, listenForStdErr): rename detection skipped in a big commit,
// and background auto-packing.
var gitleaksTolerated = []string{
	"exhaustive rename detection was skipped",
	"inexact rename detection was skipped",
	"you may want to set your diff.renameLimit",
	`See "git help gc" for manual housekeeping`,
	"Auto packing the repository in background for optimum performance",
}

func gitleaksToleratedStderr(line string) bool {
	for _, s := range gitleaksTolerated {
		if strings.Contains(line, s) {
			return true
		}
	}
	return false
}

// buildCapRepo makes a bare repo at dst that reads the mirror's objects
// (alternates) and in which git log --all reaches exactly the commits of
// keep and their parents:
//   - a branch per kept commit;
//   - every parent outside keep is shallow (its own parents hidden), so the
//     walk stops there while the kept commit's diff is still taken against it;
//   - each such parent is replaced by a commit with the same tree and an
//     author no filter matches, so an older commit by the same author (beyond
//     the cap, its blobs never fetched) is not shown.
//
// mailmap.blob and attr.tree point at the mirror's HEAD, which the cap repo
// lacks, so git reads the same mailmap and attributes as in the mirror.
func buildCapRepo(ctx context.Context, mirror, dst string, keep []authorCommit) error {
	if err := removeMirror(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	run := func(stdin []byte, args ...string) ([]byte, error) {
		return mirrorGit(ctx, dst, gitx.Opts{}, stdin, args...)
	}
	if _, err := run(nil, "init", "--quiet", "--bare"); err != nil {
		return err
	}
	objs, err := filepath.Abs(filepath.Join(mirror, "objects"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dst, "objects", "info", "alternates"), []byte(objs+"\n"), 0o600); err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, c := range keep {
		kept[c.SHA] = true
	}
	edge := map[string]bool{}
	for _, c := range keep {
		for _, p := range c.Parents {
			if !kept[p] {
				edge[p] = true
			}
		}
	}
	bounds := sortedSet(edge)
	var refs strings.Builder
	for _, c := range keep {
		fmt.Fprintf(&refs, "update refs/heads/c/%s %s\n", c.SHA, c.SHA)
	}
	if len(bounds) > 0 {
		if err := os.WriteFile(filepath.Join(dst, "shallow"), []byte(strings.Join(bounds, "\n")+"\n"), 0o600); err != nil {
			return err
		}
		repl, err := boundaryReplacements(ctx, dst, bounds)
		if err != nil {
			return err
		}
		for i, b := range bounds {
			fmt.Fprintf(&refs, "update refs/replace/%s %s\n", b, repl[i])
		}
	}
	if _, err := run([]byte(refs.String()), "update-ref", "--stdin"); err != nil {
		return err
	}
	if t, err := mirrorGit(ctx, mirror, gitx.Opts{}, nil, "rev-parse", "--verify", "--quiet", "HEAD^{tree}"); err == nil {
		if _, err := run(nil, "config", "attr.tree", strings.TrimSpace(string(t))); err != nil {
			return err
		}
	}
	if m, err := mirrorGit(ctx, mirror, gitx.Opts{}, nil, "rev-parse", "--verify", "--quiet", "HEAD:.mailmap"); err == nil {
		if _, err := run(nil, "config", "mailmap.blob", strings.TrimSpace(string(m))); err != nil {
			return err
		}
	}
	return nil
}

// boundaryReplacements writes, for each boundary commit, a parentless commit
// with the same tree by an identity no author filter matches, and returns
// their ids in order. One hash-object process writes them all.
func boundaryReplacements(ctx context.Context, dst string, bounds []string) ([]string, error) {
	var in strings.Builder
	for _, b := range bounds {
		in.WriteString(b + "^{tree}\n")
	}
	out, err := mirrorGit(ctx, dst, gitx.Opts{}, []byte(in.String()), "cat-file", "--batch-check=%(objectname)")
	if err != nil {
		return nil, err
	}
	trees := strings.Fields(string(out))
	if len(trees) != len(bounds) {
		return nil, fmt.Errorf("cap repo: %d trees for %d boundary commits", len(trees), len(bounds))
	}
	tmp, err := os.MkdirTemp(dst, "replace-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	var paths strings.Builder
	for i, t := range trees {
		if !reObjectID.MatchString(t) {
			return nil, fmt.Errorf("cap repo: boundary %s has no tree", bounds[i])
		}
		p := filepath.Join(tmp, strconv.Itoa(i))
		body := "tree " + t + "\nauthor muncher-cap <cap@muncher.invalid> 0 +0000\ncommitter muncher-cap <cap@muncher.invalid> 0 +0000\n\nboundary of an author-only scan\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			return nil, err
		}
		paths.WriteString(p + "\n")
	}
	out, err = mirrorGit(ctx, dst, gitx.Opts{}, []byte(paths.String()), "hash-object", "-t", "commit", "-w", "--stdin-paths")
	if err != nil {
		return nil, err
	}
	ids := strings.Fields(string(out))
	if len(ids) != len(bounds) {
		return nil, fmt.Errorf("cap repo: %d replacements for %d boundary commits", len(ids), len(bounds))
	}
	return ids, nil
}

// holdsAllWork reports a mirror whose company-author commits were all
// scanned: a full mirror, or an authors mirror that no cap cut short (a
// capped one skipped the oldest commits, which may be the ones a copy holds).
func holdsAllWork(data map[string]any) bool {
	return holdsWork(str(data, "mirror")) && !boolean(data, "authors_capped")
}
