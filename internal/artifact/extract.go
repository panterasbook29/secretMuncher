// Package artifact turns published artifacts (npm tarballs, PyPI sdists and
// wheels, GitHub Actions log zips) into synthetic bare git repositories, so the
// scanners, context capture and triage that work on mirrors work on them too.
//
// Extraction never touches the file system: entries are read from the archive
// into memory under hard limits and handed to a callback. Nothing an archive
// says about paths, links, sizes or modes is trusted. The builder writes git
// objects only, through git fast-import, so no archive member is ever written
// to disk under its own name.
//
// The package depends on the standard library and the git binary only.
package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"
)

// Limits bound one extraction (the outer archive and everything nested in it).
// A zero field takes its DefaultLimits value, except NestDepth, where zero
// means nested archives are not opened.
type Limits struct {
	MaxTotal   int64 // bytes of all files kept
	MaxFile    int64 // bytes of one file; a larger file is skipped
	MaxFiles   int   // files kept
	MaxEntries int   // entries seen, kept or not (directories, links and refused names count too)
	MaxRead    int64 // bytes decompressed, kept or not: bounds the work a bomb can cause
	MaxDepth   int   // components of one path
	MaxPath    int   // bytes of one path
	MaxRatio   int64 // zip: an entry over 1 MiB whose uncompressed/compressed ratio is above this is skipped unread
	NestDepth  int   // levels of archives inside archives that are opened (0 = none)
}

// DefaultLimits are the defaults the collectors use (MUNCHER_* variables override them).
var DefaultLimits = Limits{
	MaxTotal: 200 << 20, MaxFile: 10 << 20, MaxFiles: 20000, MaxEntries: 100000, MaxRead: 1 << 30,
	MaxDepth: 32, MaxPath: 1024, MaxRatio: 200, NestDepth: 1,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.MaxTotal <= 0 {
		l.MaxTotal = d.MaxTotal
	}
	if l.MaxFile <= 0 {
		l.MaxFile = d.MaxFile
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxRead <= 0 {
		l.MaxRead = d.MaxRead
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxPath <= 0 {
		l.MaxPath = d.MaxPath
	}
	if l.MaxRatio <= 0 {
		l.MaxRatio = d.MaxRatio
	}
	if l.NestDepth < 0 {
		l.NestDepth = 0
	}
	return l
}

// Names of the limits that can truncate an extraction (Result.Limit).
const (
	LimitTotal   = "MaxTotal"
	LimitFiles   = "MaxFiles"
	LimitEntries = "MaxEntries"
	LimitRead    = "MaxRead"
)

// Reasons an entry is skipped (Skip.Reason and the keys of Result.Counts).
const (
	ReasonSymlink    = "symlink"
	ReasonHardLink   = "hard link"
	ReasonSpecial    = "special file"
	ReasonEmpty      = "empty name"
	ReasonUTF8       = "invalid UTF-8 in name"
	ReasonControl    = "control character in name"
	ReasonAbsolute   = "absolute path"
	ReasonParent     = "parent directory reference"
	ReasonGit        = "git metadata name"
	ReasonDeep       = "path too deep"
	ReasonLong       = "path too long"
	ReasonFileSize   = "over the per-file limit"
	ReasonRatio      = "compression ratio over the limit"
	ReasonUnreadable = "unreadable"
	ReasonCorrupt    = "corrupt nested archive"
)

// MaxSkipped caps Result.Skipped. Result.Counts keeps counting past it.
const MaxSkipped = 1000

// File is one regular file taken from an archive.
type File struct {
	Path string // clean, relative, '/'-separated
	Exec bool   // any execute bit was set
	Data []byte
}

// Skip records an entry that was not kept, and why. Path is made printable
// (control characters replaced, length capped) because it goes into reports.
type Skip struct {
	Path   string
	Reason string
}

// Result summarizes an extraction.
type Result struct {
	Files     int            // files passed to the callback
	Bytes     int64          // bytes of those files
	Entries   int            // archive entries seen, nested ones included
	Read      int64          // bytes decompressed or read, kept or not
	Skipped   []Skip         // the first MaxSkipped entries not kept
	Counts    map[string]int // every entry not kept, by reason
	Nested    int            // nested archives opened
	Unopened  int            // nested archives deeper than NestDepth, kept as plain files
	Truncated bool           // a limit stopped the extraction: later entries were not read
	Limit     string         // the limit that stopped it (LimitTotal, LimitFiles, LimitEntries, LimitRead)
}

func (r *Result) skip(p, why string) {
	if r.Counts == nil {
		r.Counts = map[string]int{}
	}
	r.Counts[why]++
	if len(r.Skipped) < MaxSkipped {
		r.Skipped = append(r.Skipped, Skip{Path: printable(p), Reason: why})
	}
}

// printable makes an untrusted name safe to show and store.
func printable(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if isControl(r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

func isControl(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }

// ErrStop is returned by a callback to end the extraction early without error.
var ErrStop = errors.New("stop")

// limitError ends an extraction at a whole-archive limit.
type limitError struct{ limit string }

func (e *limitError) Error() string { return "limit reached: " + e.limit }

// formatError is a malformed archive. At the top level it is returned. Inside
// a nested archive it is counted and what was read is kept.
type formatError struct{ err error }

func (e *formatError) Error() string { return e.err.Error() }
func (e *formatError) Unwrap() error { return e.err }

// Format of an archive.
type Format int

// Archive formats Sniff recognizes.
const (
	Unknown Format = iota
	TarGz
	Tar
	Zip
	TarBz2
)

// Sniff identifies an archive by its magic bytes (never by its name).
func Sniff(head []byte) Format {
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return TarGz
	case len(head) >= 4 && string(head[:4]) == "PK\x03\x04":
		return Zip
	case len(head) >= 4 && string(head[:3]) == "BZh" && head[3] >= '1' && head[3] <= '9':
		return TarBz2
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return Tar
	}
	return Unknown
}

// nestedSuffixes are the names of members opened as nested archives (their
// magic bytes must agree).
var nestedSuffixes = []string{".tgz", ".tar.gz", ".tar", ".tbz2", ".tar.bz2", ".zip", ".jar", ".war", ".ear", ".whl", ".egg", ".nupkg"}

func nestedFormat(name string, data []byte) Format {
	n := strings.ToLower(name)
	for _, s := range nestedSuffixes {
		if strings.HasSuffix(n, s) {
			return Sniff(data)
		}
	}
	return Unknown
}

// Extract reads an archive held in memory (the caller downloaded it under a
// size cap) and calls fn for every regular file kept, in archive order. fn
// sees duplicate paths as often as the archive holds them. Build keeps the
// last one.
//
// A malformed top-level archive is an error, but fn has already seen the
// files read before the damage. A limit that stops the extraction is not an
// error: Result.Truncated and Result.Limit report it.
func Extract(data []byte, lim Limits, fn func(File) error) (Result, error) {
	var res Result
	st := &state{lim: lim.withDefaults(), res: &res, fn: fn}
	err := st.archive(data, "", 0)
	var le *limitError
	switch {
	case errors.As(err, &le):
		res.Truncated, res.Limit = true, le.limit
		err = nil
	case errors.Is(err, ErrStop):
		err = nil
	}
	var fe *formatError
	if errors.As(err, &fe) {
		err = fmt.Errorf("artifact: %w", fe.err)
	}
	return res, err
}

type state struct {
	lim  Limits
	res  *Result
	fn   func(File) error
	over bool // the MaxRead counter tripped
}

// counted wraps a reader so every byte it yields counts against MaxRead.
type counted struct {
	r  io.Reader
	st *state
}

var errReadCap = errors.New("decompressed byte limit")

func (c *counted) Read(p []byte) (int, error) {
	left := c.st.lim.MaxRead - c.st.res.Read
	if left <= 0 {
		c.st.over = true
		return 0, errReadCap
	}
	if int64(len(p)) > left {
		p = p[:left]
	}
	n, err := c.r.Read(p)
	c.st.res.Read += int64(n)
	return n, err
}

func (st *state) archive(data []byte, prefix string, depth int) error {
	switch Sniff(data) {
	case TarGz:
		// Multistream stays on: npm and pip read every member of a
		// concatenated gzip, and a tar split at an entry boundary across
		// members would otherwise end early with no error. MaxRead bounds
		// the work.
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return &formatError{fmt.Errorf("gzip: %w", err)}
		}
		return st.tar(zr, prefix, depth)
	case TarBz2:
		return st.tar(bzip2.NewReader(bytes.NewReader(data)), prefix, depth)
	case Tar:
		return st.tar(bytes.NewReader(data), prefix, depth)
	case Zip:
		return st.zip(data, prefix, depth)
	}
	return &formatError{errors.New("not a tar, tar.gz, tar.bz2 or zip archive")}
}

// entryLimit counts one archive entry against MaxEntries.
func (st *state) entryLimit() error {
	if st.res.Entries >= st.lim.MaxEntries {
		return &limitError{LimitEntries}
	}
	st.res.Entries++
	return nil
}

func (st *state) tar(r io.Reader, prefix string, depth int) error {
	tr := tar.NewReader(&counted{r: r, st: st})
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if st.over {
			return &limitError{LimitRead}
		}
		// ErrInsecurePath comes with a valid header: the name is checked below.
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return &formatError{fmt.Errorf("tar: %w", err)}
		}
		if err := st.entryLimit(); err != nil {
			return err
		}
		name := prefix + h.Name
		// Unknown type flags (TypeCont, vendor letters) are read as regular
		// files, as POSIX asks and as Python's tarfile (pip) extracts them, so
		// a publisher cannot hide a file from the scan behind an odd flag.
		switch h.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader:
			continue
		case tar.TypeSymlink:
			st.res.skip(name, ReasonSymlink)
			continue
		case tar.TypeLink:
			st.res.skip(name, ReasonHardLink)
			continue
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			st.res.skip(name, ReasonSpecial)
			continue
		}
		if err := st.entry(prefix, h.Name, h.Size, h.Mode&0o111 != 0, tr, depth); err != nil {
			return err
		}
	}
}

// zipSig starts every central directory record. archive/zip reads every
// record it finds and allocates one File for each before returning, so the
// count is bounded here first. Counting the signature anywhere in the data
// can only overcount.
var zipSig = []byte("PK\x01\x02")

func (st *state) zip(data []byte, prefix string, depth int) error {
	if n := bytes.Count(data, zipSig); n > st.lim.MaxEntries-st.res.Entries {
		return &limitError{LimitEntries}
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return &formatError{fmt.Errorf("zip: %w", err)}
	}
	for _, f := range zr.File {
		if err := st.entryLimit(); err != nil {
			return err
		}
		name := prefix + f.Name
		mode := f.Mode()
		// A directory is a name ending in a separator. archive/zip also calls
		// an entry with the DOS directory attribute a directory, but pip's
		// zipfile extracts such an entry as a file when it holds data, so
		// it is read as one here.
		dirName := strings.HasSuffix(f.Name, "/") || strings.HasSuffix(f.Name, `\`)
		if mode.IsDir() && !dirName && f.UncompressedSize64 > 0 {
			mode = 0o644
		}
		switch {
		case dirName || mode.IsDir():
			continue
		case mode&fs.ModeSymlink != 0:
			st.res.skip(name, ReasonSymlink)
			continue
		case !mode.IsRegular():
			st.res.skip(name, ReasonSpecial)
			continue
		}
		if f.UncompressedSize64 > 1<<20 && f.UncompressedSize64/max(f.CompressedSize64, 1) > uint64(st.lim.MaxRatio) {
			st.res.skip(name, ReasonRatio)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			st.res.skip(name, ReasonUnreadable)
			continue
		}
		err = st.entry(prefix, f.Name, int64(min(f.UncompressedSize64, 1<<62)), mode&0o111 != 0, &counted{r: rc, st: st}, depth)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// entry validates one regular file and reads it under the limits. The declared
// size is only used to skip early: reads are capped at MaxFile+1 whatever the
// header says, and every byte read counts against MaxRead.
func (st *state) entry(prefix, name string, declared int64, exec bool, r io.Reader, depth int) error {
	p, why := CleanPath(name, st.lim)
	if why != "" {
		st.res.skip(prefix+name, why)
		return nil
	}
	full := prefix + p
	if prefix != "" {
		// The nested path as a whole must pass too (depth and length add up).
		if _, why := CleanPath(full, st.lim); why != "" {
			st.res.skip(full, why)
			return nil
		}
	}
	if st.res.Files >= st.lim.MaxFiles {
		return &limitError{LimitFiles}
	}
	if declared > st.lim.MaxFile {
		st.res.skip(full, ReasonFileSize)
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r, st.lim.MaxFile+1))
	if st.over {
		return &limitError{LimitRead}
	}
	if err != nil {
		st.res.skip(full, ReasonUnreadable)
		return nil
	}
	if int64(len(b)) > st.lim.MaxFile {
		st.res.skip(full, ReasonFileSize)
		return nil
	}
	if f := nestedFormat(full, b); f != Unknown {
		if depth >= st.lim.NestDepth {
			st.res.Unopened++
		} else if done, err := st.nested(b, full, depth); done || err != nil {
			return err
		}
	}
	if st.res.Bytes+int64(len(b)) > st.lim.MaxTotal {
		return &limitError{LimitTotal}
	}
	st.res.Files++
	st.res.Bytes += int64(len(b))
	return st.fn(File{Path: full, Exec: exec, Data: b})
}

// nested opens an archive found inside the archive. When it yields files they
// replace its blob (done), so TruffleHog's own archive handler does not report
// the same secret twice. A corrupt nested archive keeps whatever was read, and
// keeps its blob when nothing was.
func (st *state) nested(b []byte, full string, depth int) (done bool, err error) {
	before := st.res.Files
	st.res.Nested++
	err = st.archive(b, full+"!/", depth+1)
	var fe *formatError
	if errors.As(err, &fe) {
		st.res.skip(full, ReasonCorrupt)
		err = nil
	}
	return st.res.Files > before, err
}

// CleanPath validates an archive member name and returns its clean relative
// form, or a reason to skip it (one of the Reason constants). Backslashes are
// separators (zips made on Windows). Absolute paths, UNC paths, drive letters,
// "..", control characters, invalid UTF-8 and any component git treats
// specially (.git and its NTFS and HFS+ aliases) are refused. "." and empty
// components are dropped. Zero limits take their defaults.
func CleanPath(name string, lim Limits) (clean, whySkipped string) {
	lim = lim.withDefaults()
	n := strings.ReplaceAll(name, `\`, "/")
	if n == "" {
		return "", ReasonEmpty
	}
	if !utf8.ValidString(n) {
		return "", ReasonUTF8
	}
	for _, r := range n {
		if isControl(r) {
			return "", ReasonControl
		}
	}
	// "/x", "//server/share" (UNC) and "C:x" or "C:/x" (drive letters).
	if strings.HasPrefix(n, "/") || hasDrive(n) {
		return "", ReasonAbsolute
	}
	var out []string
	for _, c := range strings.Split(n, "/") {
		switch c {
		case "", ".":
			continue
		case "..":
			return "", ReasonParent
		}
		if gitSpecial(c) {
			return "", ReasonGit
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return "", ReasonEmpty
	}
	if hasDrive(out[0]) {
		return "", ReasonAbsolute // "./C:/x"
	}
	if len(out) > lim.MaxDepth {
		return "", ReasonDeep
	}
	p := path.Join(out...)
	if len(p) > lim.MaxPath {
		return "", ReasonLong
	}
	return p, ""
}

func hasDrive(s string) bool {
	return len(s) >= 2 && s[1] == ':' && (s[0]|0x20) >= 'a' && (s[0]|0x20) <= 'z'
}

// hfsIgnorable are the code points HFS+ drops when it compares names, so
// ".g\u200cit" is ".git" on a Mac (the list git's fsck uses).
var hfsIgnorable = strings.NewReplacer(
	"\u200c", "", "\u200d", "", "\u200e", "", "\u200f", "",
	"\u202a", "", "\u202b", "", "\u202c", "", "\u202d", "", "\u202e", "",
	"\u206a", "", "\u206b", "", "\u206c", "", "\u206d", "", "\u206e", "", "\u206f", "",
	"\ufeff", "")

// gitSpecial reports a component that names the git directory on some file
// system: ".git" in any case, with trailing dots or spaces or an NTFS stream
// suffix (".git::$INDEX_ALLOCATION"), the 8.3 short name GIT~1, and HFS+
// ignorable code points anywhere inside.
func gitSpecial(c string) bool {
	l := strings.ToLower(hfsIgnorable.Replace(c))
	if i := strings.IndexByte(l, ':'); i >= 0 {
		l = l[:i]
	}
	l = strings.TrimRight(l, ". ")
	return l == ".git" || l == "git~1"
}

// StripTop removes the single top-level directory every file shares (npm's
// "package/", an sdist's "name-1.2.3/", whatever its name) so paths line up
// across versions, and returns it ("" when the files do not share one).
// Nothing is stripped when a shorter path would not pass CleanPath unchanged
// ("package/C:/x" would become a drive path that Build refuses).
func StripTop(fs []File) ([]File, string) {
	top := ""
	for _, f := range fs {
		d, rest, ok := strings.Cut(f.Path, "/")
		if !ok || rest == "" || (top != "" && d != top) || !treePath(rest) {
			return fs, ""
		}
		top = d
	}
	if top == "" {
		return fs, ""
	}
	out := make([]File, len(fs))
	for i, f := range fs {
		out[i] = f
		out[i].Path = strings.TrimPrefix(f.Path, top+"/")
	}
	return out, top
}
