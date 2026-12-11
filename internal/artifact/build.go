package artifact

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Ident is a git identity.
type Ident struct{ Name, Email string }

// Version is one commit of a synthetic repository: a published version of a
// package, or one workflow run's logs.
type Version struct {
	Name    string // version ("4.18.2") or run id; unique within the repo
	Tag     string // tag name under refs/tags/ ("" = no tag)
	Author  Ident  // publisher or run actor; empty means Committer
	Date    time.Time
	Message string // commit message; Trailer lines and the version marker follow it
	Trailer []string
	Files   []File
	// Dir, when set, replaces only that directory of the previous commit's
	// tree (Actions: one workflow's latest run), and Files are relative to it.
	// Otherwise the tree is exactly Files.
	Dir string
}

// Committer is the fixed committer of every synthetic commit, and the author
// of a version that names none, so commit ids depend only on the artifact's
// content, publisher and date.
var Committer = Ident{"secretMuncher", "artifact@muncher.invalid"}

// Built describes a synthetic repository.
type Built struct {
	Versions []string          // version names in chain order, oldest first (data.built)
	Commits  map[string]string // version name -> commit id
	Head     string            // commit HEAD points at
	Latest   string            // version whose tree HEAD holds
	Tip      time.Time         // date of the newest version in the chain
	Added    []string          // versions written by this call
	// Dropped lists, per version, files left out because another file of the
	// same version sits below a directory of the same path ("a" and "a/b").
	Dropped map[string][]string
	// Replaced lists commits that were on refs/heads/main before an Append
	// and no longer are: the old "latest" restore commit, which is rewritten
	// whenever the chain grows or HEAD moves. Version commits are never in
	// it. The caller drops findings recorded at these ids.
	Replaced []string
}

// ErrRebuild means the repository at dst cannot be extended without changing
// commit ids: it is missing or not a synthetic repo, or a version older than
// its newest one arrived. The caller rebuilds from scratch with Build and
// drops the findings that pointed at the old commits.
var ErrRebuild = errors.New("artifact: synthetic repo must be rebuilt")

// Commit message markers. The builder writes one as the last line of every
// commit it makes, and Read relies on nothing else to recover the chain.
const (
	markVersion = "Artifact-Version: "
	markLatest  = "Artifact-Latest: "
)

// Build writes vs (oldest first, dates never decreasing) as a linear history
// on refs/heads/main of a new bare repository at dst, replacing what is there.
// head names the version HEAD must hold (the registry's "latest", "" for the
// newest). When it is not the newest, one more commit restores its tree on
// top, so in_head means "still in the latest version". The same input always
// yields the same commit ids.
//
// The repository is built in a temporary sibling directory and renamed into
// place, so a crash never leaves a half-built repo at dst. The caller must
// not run two builds of one dst at once (collectors hold lockMirror).
func Build(ctx context.Context, dst string, vs []Version, head string) (Built, error) {
	dst, err := checkDst(dst)
	if err != nil {
		return Built{}, err
	}
	if len(vs) == 0 {
		return Built{}, errors.New("artifact: no versions to build")
	}
	if err := checkVersions(vs, nil, time.Time{}); err != nil {
		return Built{}, err
	}
	if err := recoverLeftovers(dst); err != nil {
		return Built{}, err
	}
	tmp, err := stageDir(dst)
	if err != nil {
		return Built{}, err
	}
	defer os.RemoveAll(tmp)
	if err := git(ctx, tmp, nil, nil, "init", "--quiet", "--bare", "--template=", "--initial-branch=main", "--object-format=sha1"); err != nil {
		return Built{}, err
	}
	out, err := write(ctx, tmp, &chain{}, vs, head)
	if err != nil {
		return Built{}, err
	}
	if err := git(ctx, tmp, nil, nil, "symbolic-ref", "HEAD", "refs/heads/main"); err != nil {
		return Built{}, err
	}
	return out, swap(tmp, dst)
}

// Append adds vs on top of the synthetic repo at dst without changing any
// existing commit id. Versions already in the chain are left as they are, so
// a rerun after a crash is harmless. head works as in Build. A new version
// dated before the chain's newest one, or a dst that is missing or was not
// built here, gives ErrRebuild.
//
// The repo is copied (objects hard-linked) to a temporary sibling, extended
// there and swapped in, so a crash leaves either the old or the new repo.
func Append(ctx context.Context, dst string, vs []Version, head string) (Built, error) {
	dst, err := checkDst(dst)
	if err != nil {
		return Built{}, err
	}
	if err := recoverLeftovers(dst); err != nil {
		return Built{}, err
	}
	old, err := readChain(ctx, dst)
	if err != nil {
		return Built{}, err
	}
	var fresh []Version
	for _, v := range vs {
		if _, ok := old.Commits[v.Name]; !ok {
			fresh = append(fresh, v)
		}
	}
	if err := checkVersions(fresh, old.tags, old.Tip); err != nil {
		return Built{}, err
	}
	want := head
	if want == "" {
		want = old.Versions[len(old.Versions)-1]
		if len(fresh) > 0 {
			want = fresh[len(fresh)-1].Name
		}
	}
	if len(fresh) == 0 && want == old.Latest {
		return old.Built, nil
	}
	tmp, err := stageDir(dst)
	if err != nil {
		return Built{}, err
	}
	defer os.RemoveAll(tmp)
	if err := copyRepo(dst, tmp); err != nil {
		return Built{}, err
	}
	out, err := write(ctx, tmp, old, fresh, head)
	if err != nil {
		return Built{}, err
	}
	if old.Head != old.tipSHA() {
		out.Replaced = []string{old.Head}
	}
	return out, swap(tmp, dst)
}

// Read describes the synthetic repo at dst. A missing repo, or one this
// package did not build, gives ErrRebuild.
func Read(ctx context.Context, dst string) (Built, error) {
	dst, err := checkDst(dst)
	if err != nil {
		return Built{}, err
	}
	c, err := readChain(ctx, dst)
	if err != nil {
		return Built{}, err
	}
	return c.Built, nil
}

// checkVersions validates what goes into the fast-import stream: every name,
// tag, path and directory is checked here, so none of them can end a command
// early or start another one. Dates must not go back, and none may be older
// than after (the existing chain's newest).
func checkVersions(vs []Version, tags map[string]bool, after time.Time) error {
	names, seen := map[string]bool{}, map[string]bool{}
	prev := after
	for _, v := range vs {
		if err := checkName(v.Name); err != nil {
			return err
		}
		if names[v.Name] {
			return fmt.Errorf("artifact: duplicate version %q", v.Name)
		}
		names[v.Name] = true
		if v.Tag != "" {
			if err := checkTag(v.Tag); err != nil {
				return fmt.Errorf("artifact: version %q: %w", v.Name, err)
			}
			if seen[v.Tag] || tags[v.Tag] {
				return fmt.Errorf("artifact: version %q: tag %q already used", v.Name, v.Tag)
			}
			seen[v.Tag] = true
		}
		if v.Dir != "" && !treePath(v.Dir) {
			return fmt.Errorf("artifact: version %q: unsafe directory %q", v.Name, printable(v.Dir))
		}
		for _, f := range v.Files {
			if !treePath(f.Path) || (v.Dir != "" && !treePath(v.Dir+"/"+f.Path)) {
				return fmt.Errorf("artifact: version %q: unsafe path %q", v.Name, printable(f.Path))
			}
		}
		d := unixDate(v.Date)
		if d.Before(prev) {
			if !after.IsZero() && d.Before(after) {
				return fmt.Errorf("%w: version %q (%s) is older than the newest built version (%s)",
					ErrRebuild, v.Name, d.Format(time.RFC3339), after.Format(time.RFC3339))
			}
			return fmt.Errorf("artifact: version %q is dated before the version listed ahead of it", v.Name)
		}
		prev = d
	}
	return nil
}

// checkName: a version name ends up in a commit message line that Read parses.
func checkName(n string) error {
	if n == "" || len(n) > 256 || !utf8.ValidString(n) || strings.ContainsFunc(n, isControl) ||
		strings.TrimSpace(n) != n {
		return fmt.Errorf("artifact: invalid version name %q", printable(n))
	}
	return nil
}

// checkTag applies git's ref name rules (check-ref-format), restricted to
// printable ASCII.
func checkTag(t string) error {
	bad := len(t) > 200 || strings.HasPrefix(t, "/") || strings.HasSuffix(t, "/") ||
		strings.HasSuffix(t, ".") || strings.Contains(t, "..") || strings.Contains(t, "@{") || t == "@" ||
		strings.ContainsAny(t, " ~^:?*[\\")
	for i := 0; i < len(t) && !bad; i++ {
		bad = t[i] <= 0x20 || t[i] >= 0x7f
	}
	for _, c := range strings.Split(t, "/") {
		bad = bad || c == "" || strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock")
	}
	if bad {
		return fmt.Errorf("invalid tag %q", printable(t))
	}
	return nil
}

// treePath accepts only paths CleanPath leaves unchanged (with room for the
// nested and Dir prefixes Extract and Build add).
func treePath(p string) bool {
	c, why := CleanPath(p, Limits{MaxDepth: 256, MaxPath: 4096})
	return why == "" && c == p
}

// unixDate is the date as git stores it: whole seconds, UTC, never before 1970.
func unixDate(t time.Time) time.Time {
	s := t.Unix()
	if t.IsZero() || s < 0 {
		s = 0
	}
	return time.Unix(s, 0).UTC()
}

type entry struct {
	mark int    // blob written in this stream, or
	sha  string // blob already in the repo
	exec bool
}

type tree map[string]entry

// stream writes a fast-import command stream.
type stream struct {
	w     *bufio.Writer
	next  int
	blobs map[[32]byte]int
}

func (s *stream) mark() int { s.next++; return s.next }

func (s *stream) blob(b []byte) int {
	k := sha256.Sum256(b)
	if m, ok := s.blobs[k]; ok {
		return m
	}
	m := s.mark()
	s.blobs[k] = m
	fmt.Fprintf(s.w, "blob\nmark :%d\ndata %d\n", m, len(b))
	s.w.Write(b)
	s.w.WriteString("\n")
	return m
}

// commit writes one commit on refs/heads/main with the full tree t. parent
// is a mark (":3"), a commit id, or "" for the root.
func (s *stream) commit(author Ident, date time.Time, msg, parent string, t tree) int {
	m := s.mark()
	ts := date.Unix()
	fmt.Fprintf(s.w, "commit refs/heads/main\nmark :%d\n", m)
	fmt.Fprintf(s.w, "author %s %d +0000\ncommitter %s %d +0000\n", ident(author), ts, ident(Committer), ts)
	fmt.Fprintf(s.w, "data %d\n%s\n", len(msg), msg)
	if parent != "" {
		fmt.Fprintf(s.w, "from %s\n", parent)
	}
	s.w.WriteString("deleteall\n")
	paths := make([]string, 0, len(t))
	for p := range t {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		e := t[p]
		mode := "100644"
		if e.exec {
			mode = "100755"
		}
		ref := e.sha
		if ref == "" {
			ref = fmt.Sprintf(":%d", e.mark)
		}
		fmt.Fprintf(s.w, "M %s %s %s\n", mode, ref, quotePath(p))
	}
	s.w.WriteString("\n")
	return m
}

// write streams the new versions onto the chain base into the repo at dir
// with one fast-import run. Refs move only when the whole stream was read
// (--done), and dir is a private copy until swap.
func write(ctx context.Context, dir string, base *chain, vs []Version, head string) (Built, error) {
	out := Built{Commits: map[string]string{}, Dropped: map[string][]string{}}
	out.Versions = append(out.Versions, base.Versions...)
	for k, v := range base.Commits {
		out.Commits[k] = v
	}
	newest := base.newest()
	if len(vs) > 0 {
		newest = vs[len(vs)-1]
	}
	// Trees the stream needs from the existing repo are read before
	// fast-import starts.
	var prev, headTree tree
	if base.tipSHA() != "" && slices.ContainsFunc(vs, func(v Version) bool { return v.Dir != "" }) {
		t, err := lsTree(ctx, dir, base.tipSHA())
		if err != nil {
			return out, err
		}
		prev = t
	}
	var hv Version
	if head != "" && head != newest.Name {
		i := slices.IndexFunc(vs, func(v Version) bool { return v.Name == head })
		switch sha, ok := base.Commits[head]; {
		case i >= 0:
			hv = vs[i]
		case ok:
			t, err := lsTree(ctx, dir, sha)
			if err != nil {
				return out, err
			}
			hv, headTree = Version{Name: head, Author: base.authors[head]}, t
		default:
			return out, fmt.Errorf("artifact: head version %q not built", printable(head))
		}
	}
	marks := map[string]int{}
	restore := 0
	gen := func(w io.Writer) error {
		s := &stream{w: bufio.NewWriterSize(w, 1<<16), blobs: map[[32]byte]int{}}
		parent := base.tipSHA()
		for _, v := range vs {
			t := tree{}
			if v.Dir != "" {
				for p, e := range prev {
					if p != v.Dir && !strings.HasPrefix(p, v.Dir+"/") {
						t[p] = e
					}
				}
			}
			for _, f := range v.Files { // a later duplicate path wins, as in tar
				p := f.Path
				if v.Dir != "" {
					p = v.Dir + "/" + p
				}
				t[p] = entry{mark: s.blob(f.Data), exec: f.Exec}
			}
			if d := dropShadowed(t); len(d) > 0 {
				out.Dropped[v.Name] = d
			}
			m := s.commit(authorOf(v.Author), unixDate(v.Date), message(v.Message, v.Trailer, markVersion+v.Name), parent, t)
			if v.Tag != "" {
				fmt.Fprintf(s.w, "reset refs/tags/%s\nfrom :%d\n\n", v.Tag, m)
			}
			marks[v.Name], parent, prev = m, fmt.Sprintf(":%d", m), t
			if v.Name == hv.Name {
				headTree = t
			}
		}
		switch {
		case hv.Name != "":
			msg := message("latest: "+head, []string{"Restores the tree of " + head + " (the registry's latest) over " + newest.Name + "."}, markLatest+head)
			restore = s.commit(authorOf(hv.Author), unixDate(newest.Date), msg, parent, headTree)
		case len(vs) == 0:
			// Append only moved HEAD from a restore commit back to the
			// newest version: no commit is written, so the ref is reset.
			fmt.Fprintf(s.w, "reset refs/heads/main\nfrom %s\n\n", parent)
		}
		// get-mark answers on stdout, in this order, once the commits exist.
		for _, v := range vs {
			fmt.Fprintf(s.w, "get-mark :%d\n", marks[v.Name])
		}
		if restore != 0 {
			fmt.Fprintf(s.w, "get-mark :%d\n", restore)
		}
		s.w.WriteString("done\n")
		return s.w.Flush()
	}
	var shas bytes.Buffer
	if err := gitStream(ctx, dir, gen, &shas, "fast-import", "--quiet", "--done", "--force", "--date-format=raw"); err != nil {
		return out, err
	}
	got := strings.Fields(shas.String())
	if want := len(vs) + min(restore, 1); len(got) != want {
		return out, fmt.Errorf("artifact: fast-import returned %d commit ids, want %d", len(got), want)
	}
	for i, v := range vs {
		out.Commits[v.Name] = got[i]
		out.Versions = append(out.Versions, v.Name)
		out.Added = append(out.Added, v.Name)
	}
	out.Latest, out.Tip, out.Head = newest.Name, unixDate(newest.Date), out.Commits[newest.Name]
	if restore != 0 {
		out.Latest, out.Head = head, got[len(got)-1]
	}
	if len(out.Dropped) == 0 {
		out.Dropped = nil
	}
	return out, nil
}

// dropShadowed removes files that are also a directory of another file in
// the same tree (git cannot hold both) and returns them, sorted. The result
// does not depend on the order the files came in.
func dropShadowed(t tree) []string {
	var out []string
	for p := range t {
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			if _, ok := t[d]; ok {
				out = append(out, d)
			}
		}
	}
	for _, d := range out {
		delete(t, d)
	}
	sort.Strings(out)
	return compact(out)
}

func compact(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func authorOf(a Ident) Ident {
	if strings.TrimSpace(a.Name) == "" && strings.TrimSpace(a.Email) == "" {
		return Committer
	}
	return a
}

// message builds a commit message: the caller's text and trailers with
// control characters removed (they cannot reach the stream, which is length
// prefixed, but Read splits on them), then the marker as the last line.
func message(msg string, trailers []string, marker string) string {
	var b strings.Builder
	b.WriteString(strings.TrimRight(cleanText(msg), "\n"))
	b.WriteString("\n\n")
	for _, t := range trailers {
		if t = strings.TrimSpace(cleanText(t)); t != "" {
			b.WriteString(t + "\n")
		}
	}
	b.WriteString(marker + "\n")
	return b.String()
}

func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && isControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// ident formats a git identity. '<', '>' and control characters cannot
// appear in it.
func ident(i Ident) string {
	clean := func(s string) string {
		return strings.TrimSpace(strings.Map(func(r rune) rune {
			if r == '<' || r == '>' || isControl(r) {
				return -1
			}
			return r
		}, strings.ToValidUTF8(s, "?")))
	}
	n, e := clean(i.Name), clean(i.Email)
	if n == "" {
		n = "unknown"
	}
	return fmt.Sprintf("%s <%s>", n, e)
}

// quotePath C-quotes every path for fast-import, so no path can be read as
// anything but a path.
func quotePath(p string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&b, "\\%03o", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// chain is a synthetic repo's state as Read recovers it.
type chain struct {
	Built
	authors map[string]Ident
	dates   map[string]time.Time
	tags    map[string]bool
}

func (c *chain) tipSHA() string {
	if len(c.Versions) == 0 {
		return ""
	}
	return c.Commits[c.Versions[len(c.Versions)-1]]
}

// newest is the chain's newest version as a Version (name, author, date).
func (c *chain) newest() Version {
	if len(c.Versions) == 0 {
		return Version{}
	}
	n := c.Versions[len(c.Versions)-1]
	return Version{Name: n, Author: c.authors[n], Date: c.dates[n]}
}

// readChain recovers the chain from the commit markers on refs/heads/main.
// Anything unexpected gives ErrRebuild: a repo whose shape is not exactly
// what the builder writes is never extended.
func readChain(ctx context.Context, dst string) (*chain, error) {
	if fi, err := os.Lstat(dst); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%w: no repo at %s", ErrRebuild, dst)
	}
	if _, err := os.Lstat(filepath.Join(dst, "objects", "info", "alternates")); err == nil {
		return nil, fmt.Errorf("%w: %s borrows objects from another repo", ErrRebuild, dst)
	}
	var ref bytes.Buffer
	if err := git(ctx, dst, nil, &ref, "symbolic-ref", "HEAD"); err != nil || strings.TrimSpace(ref.String()) != "refs/heads/main" {
		return nil, fmt.Errorf("%w: %s: HEAD is not refs/heads/main", ErrRebuild, dst)
	}
	var log bytes.Buffer
	if err := git(ctx, dst, nil, &log, "log", "--first-parent", "-z", "--no-show-signature",
		"--format=%H%x01%P%x01%an%x01%ae%x01%at%x01%B", "refs/heads/main", "--"); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrRebuild, dst, err)
	}
	c, err := parseChain(log.String())
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrRebuild, dst, err)
	}
	var tags bytes.Buffer
	if err := git(ctx, dst, nil, &tags, "for-each-ref", "--format=%(refname:strip=2)", "refs/tags/"); err != nil {
		return nil, err
	}
	c.tags = map[string]bool{}
	for _, t := range strings.Split(strings.TrimSpace(tags.String()), "\n") {
		if t != "" {
			c.tags[t] = true
		}
	}
	return c, nil
}

// parseChain reads git log output (newest first, records split by NUL,
// fields by \x01, which cleanText keeps out of messages).
func parseChain(log string) (*chain, error) {
	c := &chain{Built: Built{Commits: map[string]string{}}, authors: map[string]Ident{}, dates: map[string]time.Time{}}
	recs := strings.Split(strings.Trim(log, "\x00\n"), "\x00")
	var rev []string
	for i, r := range recs {
		f := strings.SplitN(strings.TrimLeft(r, "\n"), "\x01", 6)
		if len(f) != 6 {
			return nil, errors.New("unreadable log")
		}
		sha, parents, body := f[0], strings.Fields(f[1]), strings.TrimRight(f[5], "\n")
		if !isSHA(sha) || slices.ContainsFunc(parents, func(p string) bool { return !isSHA(p) }) {
			return nil, errors.New("unreadable commit id")
		}
		last := body[strings.LastIndexByte(body, '\n')+1:]
		if i == 0 {
			c.Head = sha
			if n, ok := strings.CutPrefix(last, markLatest); ok {
				if len(parents) != 1 || len(recs) < 2 {
					return nil, errors.New("restore commit without a parent")
				}
				c.Latest = n
				continue
			}
		}
		n, ok := strings.CutPrefix(last, markVersion)
		if !ok || checkName(n) != nil {
			return nil, fmt.Errorf("commit %s has no version marker", sha)
		}
		if _, dup := c.Commits[n]; dup {
			return nil, fmt.Errorf("version %q appears twice", n)
		}
		root := i == len(recs)-1
		if (root && len(parents) != 0) || (!root && len(parents) != 1) {
			return nil, fmt.Errorf("commit %s is not on a linear chain", sha)
		}
		var at int64
		fmt.Sscan(f[4], &at)
		c.Commits[n] = sha
		c.authors[n] = Ident{f[2], f[3]}
		c.dates[n] = time.Unix(at, 0).UTC()
		rev = append(rev, n)
	}
	for i := len(rev) - 1; i >= 0; i-- {
		c.Versions = append(c.Versions, rev[i])
	}
	if len(c.Versions) == 0 {
		return nil, errors.New("empty chain")
	}
	newest := c.Versions[len(c.Versions)-1]
	c.Tip = c.dates[newest]
	if c.Latest == "" {
		c.Latest = newest
	} else if _, ok := c.Commits[c.Latest]; !ok {
		return nil, fmt.Errorf("HEAD restores unknown version %q", c.Latest)
	}
	return c, nil
}

// isSHA accepts a full SHA-1 commit id in lower-case hex, the only form the
// repos built here (--object-format=sha1) print.
func isSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

// lsTree reads a commit's full tree (only the modes the builder writes).
func lsTree(ctx context.Context, dir, commit string) (tree, error) {
	var out bytes.Buffer
	if err := git(ctx, dir, nil, &out, "ls-tree", "-r", "-z", "--full-tree", commit, "--"); err != nil {
		return nil, err
	}
	t := tree{}
	for _, rec := range strings.Split(strings.TrimRight(out.String(), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		meta, p, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 || f[1] != "blob" || (f[0] != "100644" && f[0] != "100755") || !treePath(p) {
			return nil, fmt.Errorf("%w: unexpected tree entry %q in %s", ErrRebuild, printable(rec), commit)
		}
		t[p] = entry{sha: f[2], exec: f[0] == "100755"}
	}
	return t, nil
}
