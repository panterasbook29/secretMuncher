package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type ent struct {
	name string
	typ  byte
	body string
	mode int64
}

func tarOf(t testing.TB, es []ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644, Size: int64(len(e.body)), Format: tar.FormatPAX}
		if e.mode != 0 {
			h.Mode = e.mode
		}
		if e.typ == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
			h.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func tgz(t testing.TB, es []ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(tarOf(t, es))
	zw.Close()
	return buf.Bytes()
}

// zipOf writes entries in the order given (names and bodies alternate).
func zipOf(t testing.TB, kv ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i+1 < len(kv); i += 2 {
		w, err := zw.Create(kv[i])
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(kv[i+1]))
	}
	zw.Close()
	return buf.Bytes()
}

func collect(t *testing.T, data []byte, lim Limits) (map[string]string, Result) {
	t.Helper()
	got := map[string]string{}
	res, err := Extract(data, lim, func(f File) error { got[f.Path] = string(f.Data); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return got, res
}

func reasons(res Result) map[string]string {
	m := map[string]string{}
	for _, s := range res.Skipped {
		m[s.Path] = s.Reason
	}
	return m
}

func keys[V any](m map[string]V) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func TestExtractRefusesUnsafeEntries(t *testing.T) {
	data := tgz(t, []ent{
		{name: "package/index.js", body: "ok"},
		{name: "package/bin/run", body: "#!/bin/sh", mode: 0o755},
		{name: "../evil", body: "x"},
		{name: "package/../../evil2", body: "x"},
		{name: "/etc/cron.d/x", body: "x"},
		{name: "C:/win.ini", body: "x"},
		{name: `C:\win.ini`, body: "x"},
		{name: "./c:/x", body: "x"},
		{name: `\\server\share\x`, body: "x"},
		{name: `\\?\C:\x`, body: "x"},
		{name: `..\evil3`, body: "x"},
		{name: "package/.git/config", body: "x"},
		{name: "package/.GIT./hooks/post-checkout", body: "x"},
		{name: "package/.git /hooks/x", body: "x"},
		{name: "package/.Git../x", body: "x"},
		{name: "package/git~1/x", body: "x"},
		{name: "package/GIT~1/x", body: "x"},
		{name: "package/.git::$INDEX_ALLOCATION/x", body: "x"},
		{name: "package/.g\u200cit/x", body: "x"},
		{name: "package/\ufeff.git/x", body: "x"},
		{name: "package/link", typ: tar.TypeSymlink},
		{name: "package/hard", typ: tar.TypeLink},
		{name: "package/dev", typ: tar.TypeChar},
		{name: "package/blk", typ: tar.TypeBlock},
		{name: "package/fifo", typ: tar.TypeFifo},
		{name: "package/bad\nname", body: "x"},
		{name: "package/./a//b.js", body: "clean"},
		{name: `package\win\path.txt`, body: "bs"},
		// A file "through" the skipped symlink is a plain path in the tree:
		// nothing follows the link, because nothing is written to disk.
		{name: "package/link/passwd", body: "through"},
		{name: "package/dup.txt", body: "first"},
		{name: "package/dup.txt", body: "second"},
		{name: "package/Case.txt", body: "upper"},
		{name: "package/case.txt", body: "lower"},
		{name: "package/.gitignore", body: "kept"},
		{name: "package/.github/x.yml", body: "kept"},
	})
	got, res := collect(t, data, DefaultLimits)
	want := map[string]string{
		"package/index.js": "ok", "package/bin/run": "#!/bin/sh", "package/a/b.js": "clean",
		"package/win/path.txt": "bs", "package/link/passwd": "through", "package/dup.txt": "second",
		"package/Case.txt": "upper", "package/case.txt": "lower", "package/.gitignore": "kept",
		"package/.github/x.yml": "kept",
	}
	if len(got) != len(want) {
		t.Fatalf("kept %v", keys(got))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	r := reasons(res)
	for p, why := range map[string]string{
		"../evil": ReasonParent, "package/../../evil2": ReasonParent, `..\evil3`: ReasonParent,
		"/etc/cron.d/x": ReasonAbsolute, "C:/win.ini": ReasonAbsolute, `C:\win.ini`: ReasonAbsolute,
		"./c:/x": ReasonAbsolute, `\\server\share\x`: ReasonAbsolute, `\\?\C:\x`: ReasonAbsolute,
		"package/.git/config": ReasonGit, "package/.GIT./hooks/post-checkout": ReasonGit,
		"package/.git /hooks/x": ReasonGit, "package/.Git../x": ReasonGit, "package/git~1/x": ReasonGit,
		"package/GIT~1/x": ReasonGit, "package/.git::$INDEX_ALLOCATION/x": ReasonGit,
		"package/.g\u200cit/x": ReasonGit, "package/\ufeff.git/x": ReasonGit,
		"package/link": ReasonSymlink, "package/hard": ReasonHardLink, "package/dev": ReasonSpecial,
		"package/blk": ReasonSpecial, "package/fifo": ReasonSpecial,
		"package/bad?name": ReasonControl,
	} {
		if r[p] != why {
			t.Errorf("%q skipped as %q, want %q", p, r[p], why)
		}
	}
	if len(res.Skipped) != 24 || res.Counts[ReasonGit] != 9 || res.Counts[ReasonSpecial] != 3 {
		t.Errorf("skipped %d, counts %v", len(res.Skipped), res.Counts)
	}
	if res.Files != 11 || res.Entries != 35 {
		t.Errorf("files %d entries %d", res.Files, res.Entries)
	}
}

func TestExtractZipSlip(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range []string{"ok.txt", "../evil", "/abs", `..\evil`, `C:\x`, ".GIT/config", "a/git~1/x", ".git./x", "sub/../../x"} {
		w, _ := zw.Create(n)
		w.Write([]byte("x"))
	}
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(fs.ModeSymlink | 0o777)
	w, _ := zw.CreateHeader(h)
	w.Write([]byte("/etc/passwd"))
	h = &zip.FileHeader{Name: "pipe"}
	h.SetMode(fs.ModeNamedPipe | 0o644)
	zw.CreateHeader(h)
	w, _ = zw.Create("link/through.txt")
	w.Write([]byte("y"))
	zw.Close()
	got, res := collect(t, buf.Bytes(), DefaultLimits)
	if len(got) != 2 || got["ok.txt"] != "x" || got["link/through.txt"] != "y" {
		t.Fatalf("kept %v", keys(got))
	}
	r := reasons(res)
	if r["link"] != ReasonSymlink || r["pipe"] != ReasonSpecial || r["../evil"] != ReasonParent || r[`C:\x`] != ReasonAbsolute || r[".GIT/config"] != ReasonGit {
		t.Fatalf("reasons %v", r)
	}
}

// With the insecure-path GODEBUG settings on, archive/zip and archive/tar
// report ErrInsecurePath. Extract still validates and keeps the safe entries.
func TestExtractInsecurePathGodebug(t *testing.T) {
	t.Setenv("GODEBUG", "zipinsecurepath=0,tarinsecurepath=0")
	got, res := collect(t, zipOf(t, "ok.txt", "x", "../evil", "y"), DefaultLimits)
	if got["ok.txt"] != "x" || len(got) != 1 || reasons(res)["../evil"] != ReasonParent {
		t.Fatalf("zip: %v %v", keys(got), res.Skipped)
	}
	got, res = collect(t, tgz(t, []ent{{name: "../evil", body: "y"}, {name: "ok.txt", body: "x"}}), DefaultLimits)
	if got["ok.txt"] != "x" || len(got) != 1 || reasons(res)["../evil"] != ReasonParent {
		t.Fatalf("tar: %v %v", keys(got), res.Skipped)
	}
}

func TestExtractLimits(t *testing.T) {
	big := strings.Repeat("A", 2000)
	data := tgz(t, []ent{{name: "a", body: big}, {name: "b", body: "small"}, {name: "c", body: big[:900]}, {name: "d", body: big[:900]}})
	lim := Limits{MaxTotal: 1500, MaxFile: 1000, MaxFiles: 10, MaxDepth: 4, MaxPath: 100, MaxRatio: 100}
	got, res := collect(t, data, lim)
	if _, ok := got["a"]; ok || got["b"] != "small" || len(got["c"]) != 900 {
		t.Fatalf("got %v", keys(got))
	}
	if !res.Truncated || res.Limit != LimitTotal || got["d"] != "" || res.Counts[ReasonFileSize] != 1 {
		t.Fatalf("d must stop the extraction at MaxTotal: %+v", res)
	}
	lim.MaxTotal, lim.MaxFiles = 1<<20, 2
	_, res = collect(t, data, lim)
	if !res.Truncated || res.Limit != LimitFiles || res.Files != 2 {
		t.Fatalf("MaxFiles: %+v", res)
	}
	lim.MaxFiles = 10
	got, res = collect(t, tgz(t, []ent{{name: "1/2/3/4/5/f", body: "x"}, {name: "1/2/3/f", body: "y"}, {name: strings.Repeat("n", 101), body: "z"}}), lim)
	if len(got) != 1 || got["1/2/3/f"] != "y" || res.Counts[ReasonDeep] != 1 || res.Counts[ReasonLong] != 1 {
		t.Fatalf("depth: %v %v", got, res.Counts)
	}
	// Entries: directories and refused names count, so a flood of them stops.
	var es []ent
	for range 300 {
		es = append(es, ent{name: "d/", typ: tar.TypeDir})
	}
	es = append(es, ent{name: "late", body: "x"})
	got, res = collect(t, tgz(t, es), Limits{MaxEntries: 100})
	if !res.Truncated || res.Limit != LimitEntries || res.Entries != 100 || len(got) != 0 {
		t.Fatalf("MaxEntries tar: %+v", res)
	}
	var kv []string
	for i := range 300 {
		kv = append(kv, strings.Repeat("d", i%7+1)+"/", "")
	}
	_, res = collect(t, zipOf(t, kv...), Limits{MaxEntries: 100})
	if !res.Truncated || res.Limit != LimitEntries || res.Entries != 0 {
		t.Fatalf("MaxEntries zip must refuse before parsing the directory: %+v", res)
	}
}

// Zero limits take the defaults (NestDepth excepted).
func TestLimitsDefaults(t *testing.T) {
	l := Limits{}.withDefaults()
	want := DefaultLimits
	want.NestDepth = 0
	if l != want {
		t.Fatalf("%+v", l)
	}
}

func TestExtractBombs(t *testing.T) {
	// tar bomb: 64 MiB of zeros is about 64 KiB compressed. The per-file cap
	// stops the read, whatever the header claims.
	zeros := strings.Repeat("\x00", 64<<20)
	data := tgz(t, []ent{{name: "bomb", body: zeros}, {name: "after", body: "kept"}})
	if len(data) > 1<<20 {
		t.Fatalf("test archive is %d bytes", len(data))
	}
	lim := DefaultLimits
	lim.MaxFile = 1 << 20
	got, res := collect(t, data, lim)
	if _, ok := got["bomb"]; ok || got["after"] != "kept" || res.Counts[ReasonFileSize] != 1 {
		t.Fatalf("got %v %+v", keys(got), res.Skipped)
	}
	// The same bomb under a name that is refused still costs decompression
	// to skip over: MaxRead bounds it.
	data = tgz(t, []ent{{name: "../bomb", body: zeros}, {name: "after", body: "kept"}})
	got, res = collect(t, data, Limits{MaxRead: 8 << 20})
	if !res.Truncated || res.Limit != LimitRead || res.Read > 8<<20 || len(got) != 0 {
		t.Fatalf("MaxRead: %v %+v", keys(got), res)
	}
	// zip bomb: the ratio guard skips before reading.
	z := zipOf(t, "bomb.bin", zeros[:8<<20], "ok.txt", "fine")
	got, res = collect(t, z, DefaultLimits)
	if _, ok := got["bomb.bin"]; ok || got["ok.txt"] != "fine" || reasons(res)["bomb.bin"] != ReasonRatio {
		t.Fatalf("zip bomb: %v %+v", keys(got), res.Skipped)
	}
	if res.Read > 1<<20 {
		t.Fatalf("the bomb was decompressed: read %d", res.Read)
	}
}

// rawZip writes one entry with header sizes that lie about the body.
func rawZip(t testing.TB, name string, body []byte, method uint16, declared uint64) []byte {
	t.Helper()
	var comp bytes.Buffer
	if method == zip.Deflate {
		fw, _ := flate.NewWriter(&comp, flate.BestCompression)
		fw.Write(body)
		fw.Close()
	} else {
		comp.Write(body)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: name, Method: method, CRC32: crc32.ChecksumIEEE(body),
		CompressedSize64: uint64(comp.Len()), UncompressedSize64: declared}
	w, err := zw.CreateRaw(h)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(comp.Bytes())
	w2, _ := zw.Create("ok.txt")
	w2.Write([]byte("fine"))
	zw.Close()
	return buf.Bytes()
}

func TestExtractLyingZipSizes(t *testing.T) {
	lim := Limits{MaxFile: 1 << 20}
	// A huge declared size with a small body: skipped on the declaration.
	got, res := collect(t, rawZip(t, "huge", []byte("tiny"), zip.Store, 1<<40), lim)
	if _, ok := got["huge"]; ok || got["ok.txt"] != "fine" {
		t.Fatalf("huge declared: %v %v", keys(got), res.Skipped)
	}
	// A small declared size with a large body: the read stops at the cap and
	// archive/zip rejects the size mismatch.
	body := bytes.Repeat([]byte("Z"), 4<<20)
	got, res = collect(t, rawZip(t, "liar", body, zip.Deflate, 10), lim)
	if _, ok := got["liar"]; ok || got["ok.txt"] != "fine" || res.Read > 2<<20 {
		t.Fatalf("small declared: %v %+v", keys(got), res)
	}
	if r := reasons(res)["liar"]; r != ReasonUnreadable && r != ReasonFileSize {
		t.Fatalf("liar skipped as %q", r)
	}
}

// Many central directory records: refused before archive/zip allocates one
// File per record.
func TestExtractZipRecordFlood(t *testing.T) {
	flood := bytes.Repeat([]byte("PK\x01\x02"), DefaultLimits.MaxEntries+1)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "f", Method: zip.Store})
	w.Write(flood)
	zw.Close()
	_, res := collect(t, buf.Bytes(), Limits{})
	if !res.Truncated || res.Limit != LimitEntries {
		t.Fatalf("%+v", res)
	}
}

func TestExtractNested(t *testing.T) {
	inner := zipOf(t, "creds.txt", "password=hunter2", "../escape", "x")
	innerTgz := tgz(t, []ent{{name: "deep/inner.zip", body: string(inner)}})
	corrupt := append([]byte("PK\x03\x04"), bytes.Repeat([]byte{0xff}, 64)...)
	data := tgz(t, []ent{
		{name: "package/fixtures/data.zip", body: string(inner)},
		{name: "package/nest.tgz", body: string(innerTgz)},
		{name: "package/broken.zip", body: string(corrupt)},
		{name: "package/notzip.zip", body: "plain text"},
	})
	got, res := collect(t, data, DefaultLimits)
	if got["package/fixtures/data.zip!/creds.txt"] != "password=hunter2" {
		t.Fatalf("nested zip not opened: %v", keys(got))
	}
	if _, ok := got["package/fixtures/data.zip"]; ok {
		t.Fatal("an opened archive's blob must not be kept as well")
	}
	// Depth 1 only: the zip inside nest.tgz stays a blob.
	if _, ok := got["package/nest.tgz!/deep/inner.zip"]; !ok || res.Unopened != 1 {
		t.Fatalf("second level should be kept as a blob: %v %+v", keys(got), res)
	}
	if reasons(res)["package/fixtures/data.zip!/../escape"] != ReasonParent {
		t.Fatalf("nested entries are validated too: %+v", res.Skipped)
	}
	// A corrupt nested archive is counted and kept as a file.
	if _, ok := got["package/broken.zip"]; !ok || res.Counts[ReasonCorrupt] != 1 {
		t.Fatalf("corrupt nested: %v %+v", keys(got), res.Counts)
	}
	if got["package/notzip.zip"] != "plain text" || res.Nested != 3 {
		t.Fatalf("by name only: %v nested=%d", keys(got), res.Nested)
	}
	// NestDepth 0 opens nothing.
	got, _ = collect(t, data, Limits{})
	if _, ok := got["package/fixtures/data.zip"]; !ok {
		t.Fatalf("NestDepth 0: %v", keys(got))
	}
	// The nested path as a whole obeys MaxDepth.
	deep := zipOf(t, "1/2/3/f", "x")
	got, res = collect(t, tgz(t, []ent{{name: "a/b/c.zip", body: string(deep)}}), Limits{MaxDepth: 5, NestDepth: 1})
	if len(got) != 1 || res.Counts[ReasonDeep] != 1 {
		t.Fatalf("nested depth: %v %+v", keys(got), res.Counts)
	}
}

func TestExtractFormats(t *testing.T) {
	plain := tarOf(t, []ent{{name: "pkg/a", body: "tar"}})
	if Sniff(plain) != Tar {
		t.Fatal("plain tar not sniffed")
	}
	got, _ := collect(t, plain, Limits{})
	if got["pkg/a"] != "tar" {
		t.Fatalf("tar: %v", got)
	}
	bz, _ := hex.DecodeString("425a68393141592653592bad13c3000078ff80ca9000404003fd802602100072ccde100808200054429ea068000d1ea034da6a092a68000000001f5920c4207dc42113f34c0531c2fa04340db0e35adda1a154f3010dc840b2c67836e6b232669b1d66c38930f5ca8f4073d560b6888807e2ee48a70a120575a27860")
	if Sniff(bz) != TarBz2 {
		t.Fatal("bz2 not sniffed")
	}
	got, _ = collect(t, bz, Limits{})
	if got["pkg-1.0/README"] != "hello bz2\n" {
		t.Fatalf("tar.bz2: %v", got)
	}
	if _, err := Extract([]byte("just text"), Limits{}, func(File) error { return nil }); err == nil {
		t.Fatal("unknown format must be an error")
	}
	// A truncated top-level archive is an error, but the files read before
	// the damage were delivered.
	full := tgz(t, []ent{{name: "first", body: "1"}, {name: "second", body: strings.Repeat("x", 100000)}})
	var seen []string
	_, err := Extract(full[:len(full)/2], Limits{}, func(f File) error { seen = append(seen, f.Path); return nil })
	if err == nil || len(seen) != 1 || seen[0] != "first" {
		t.Fatalf("truncated: %v %v", err, seen)
	}
}

// A tar split over concatenated gzip members at an entry boundary: npm and
// pip read every member, so every file must come out (not just the first
// member's, with no error and no truncation reported).
func TestExtractMultiMemberGzip(t *testing.T) {
	var buf bytes.Buffer
	for i, n := range []string{"a", "b"} {
		var tb bytes.Buffer
		tw := tar.NewWriter(&tb)
		tw.WriteHeader(&tar.Header{Name: n, Size: 1, Mode: 0o644, Typeflag: tar.TypeReg})
		tw.Write([]byte(n))
		if i == 0 {
			tw.Flush() // no end-of-archive blocks in the first member
		} else {
			tw.Close()
		}
		zw := gzip.NewWriter(&buf)
		zw.Write(tb.Bytes())
		zw.Close()
	}
	got, res := collect(t, buf.Bytes(), Limits{})
	if got["a"] != "a" || got["b"] != "b" || res.Truncated {
		t.Fatalf("multi-member gzip: %v %+v", keys(got), res)
	}
}

// A zip entry with the DOS directory attribute but a file name and data is a
// file to pip's zipfile, so it is read and not dropped without a trace.
func TestExtractZipDirAttribute(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: "secret.env", Method: zip.Store, CreatorVersion: 0, ExternalAttrs: 0x10}
	w, _ := zw.CreateHeader(h)
	w.Write([]byte("TOKEN=synthetic"))
	zw.CreateHeader(&zip.FileHeader{Name: "empty", Method: zip.Store, ExternalAttrs: 0x10})
	zw.Create(`win\dir\`)
	zw.Close()
	got, res := collect(t, buf.Bytes(), Limits{})
	if len(got) != 1 || got["secret.env"] != "TOKEN=synthetic" || len(res.Skipped) != 0 {
		t.Fatalf("dir attribute: %v %+v", keys(got), res)
	}
}

// Unknown tar type flags are regular files to POSIX and to Python's tarfile.
func TestExtractTarUnknownType(t *testing.T) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, e := range []struct {
		name string
		typ  byte
	}{{"vendor", 'Z'}, {"cont", tar.TypeCont}} {
		tw.WriteHeader(&tar.Header{Name: e.name, Size: 3, Mode: 0o644, Typeflag: e.typ, Format: tar.FormatGNU})
		tw.Write([]byte("abc"))
	}
	tw.Close()
	got, res := collect(t, tb.Bytes(), Limits{})
	if got["vendor"] != "abc" || got["cont"] != "abc" || len(res.Skipped) != 0 {
		t.Fatalf("unknown types: %v %+v", keys(got), res)
	}
}

func TestExtractCallbackStop(t *testing.T) {
	data := tgz(t, []ent{{name: "a", body: "1"}, {name: "b", body: "2"}})
	n := 0
	res, err := Extract(data, Limits{}, func(File) error { n++; return ErrStop })
	if err != nil || n != 1 || res.Truncated {
		t.Fatalf("stop: %v %d %+v", err, n, res)
	}
	boom := errors.New("boom")
	if _, err := Extract(data, Limits{}, func(File) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("callback error lost: %v", err)
	}
}

func TestExtractSkipList(t *testing.T) {
	var es []ent
	for range MaxSkipped + 50 {
		es = append(es, ent{name: "../x", body: "x"})
	}
	_, res := collect(t, tgz(t, es), Limits{})
	if len(res.Skipped) != MaxSkipped || res.Counts[ReasonParent] != MaxSkipped+50 {
		t.Fatalf("skipped %d counts %v", len(res.Skipped), res.Counts)
	}
	_, res = collect(t, tgz(t, []ent{{name: "/" + strings.Repeat("a", 5000), body: "x"}}), Limits{})
	if len(res.Skipped[0].Path) > 310 {
		t.Fatalf("skip path not capped: %d", len(res.Skipped[0].Path))
	}
}

func TestCleanPath(t *testing.T) {
	for _, c := range []struct{ in, out, why string }{
		{"a/b", "a/b", ""},
		{"./a//b/", "a/b", ""},
		{`a\b`, "a/b", ""},
		{"a/./b", "a/b", ""},
		{"", "", ReasonEmpty},
		{"./", "", ReasonEmpty},
		{"a/../b", "", ReasonParent},
		{"/a", "", ReasonAbsolute},
		{"//srv/share", "", ReasonAbsolute},
		{"C:", "", ReasonAbsolute},
		{"z:foo", "", ReasonAbsolute},
		{"1:foo", "1:foo", ""},
		{".git", "", ReasonGit},
		{"x/.GiT", "", ReasonGit},
		{".git.", "", ReasonGit},
		{".git . .", "", ReasonGit},
		{"git~1", "", ReasonGit},
		{".git:stream", "", ReasonGit},
		{".git\u200d", "", ReasonGit},
		{".gitx", ".gitx", ""},
		{"git", "git", ""},
		{"a\tb", "", ReasonControl},
		{"a\x00b", "", ReasonControl},
		{"a\x7fb", "", ReasonControl},
		{"a\u0085b", "", ReasonControl},
		{"\xff", "", ReasonUTF8},
		{"we\"ird name", "we\"ird name", ""},
	} {
		out, why := CleanPath(c.in, Limits{})
		if out != c.out || why != c.why {
			t.Errorf("CleanPath(%q) = %q, %q; want %q, %q", c.in, out, why, c.out, c.why)
		}
	}
}

func TestStripTop(t *testing.T) {
	fs := []File{{Path: "package/a"}, {Path: "package/b/c"}}
	out, top := StripTop(fs)
	if top != "package" || out[0].Path != "a" || out[1].Path != "b/c" || fs[0].Path != "package/a" {
		t.Fatalf("%q %v", top, out)
	}
	for _, in := range [][]File{
		{{Path: "package/a"}, {Path: "other/b"}},
		{{Path: "package/a"}, {Path: "README"}},
		{{Path: "README"}},
		nil,
	} {
		if _, top := StripTop(in); top != "" {
			t.Errorf("StripTop(%v) stripped %q", in, top)
		}
	}
	// A path that would turn into a drive path once stripped keeps the top
	// directory for every file, so Build still accepts the version.
	drive := []File{{Path: "package/C:/x"}, {Path: "package/b"}}
	if out, top := StripTop(drive); top != "" || out[0].Path != "package/C:/x" {
		t.Fatalf("drive: %q %v", top, out)
	}
	if _, err := Build(t.Context(), filepath.Join(t.TempDir(), "x.git"), []Version{{Name: "1", Date: day(1), Files: drive}}, ""); err != nil {
		t.Fatal(err)
	}
	// Old npm tarballs use arbitrary roots.
	if _, top := StripTop([]File{{Path: "1289345009202-0.32962723495438695/index.js"}}); top != "1289345009202-0.32962723495438695" {
		t.Fatalf("top %q", top)
	}
}
