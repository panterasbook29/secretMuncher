package artifact

import (
	"archive/tar"
	"bytes"
	"encoding/hex"
	"path"
	"strings"
	"testing"
	"unicode/utf8"
)

// fuzzLimits are small, so a fuzz worker stays light whatever the input
// claims about its sizes.
var fuzzLimits = Limits{
	MaxTotal: 64 << 10, MaxFile: 16 << 10, MaxFiles: 50, MaxEntries: 200, MaxRead: 1 << 20,
	MaxDepth: 8, MaxPath: 128, MaxRatio: 50, NestDepth: 1,
}

// FuzzExtract: whatever the bytes, every emitted path passes CleanPath
// unchanged (and so Build accepts it), and every total stays under its limit.
func FuzzExtract(f *testing.F) {
	inner := zipOf(f, "creds.txt", "password=x", "../escape", "x")
	es := []ent{
		{name: "package/index.js", body: "ok"},
		{name: "../evil", body: "x"},
		{name: "package/.GIT./x", body: "x"},
		{name: "package/link", typ: tar.TypeSymlink},
		{name: "package/hard", typ: tar.TypeLink},
		{name: "package/dev", typ: tar.TypeChar},
		{name: "package/run", body: "#!/bin/sh", mode: 0o755},
		{name: "package/data.zip", body: string(inner)},
		{name: "package/nest.tgz", body: string(tgz(f, []ent{{name: "a.zip", body: string(inner)}}))},
	}
	f.Add(tarOf(f, es))
	f.Add(tgz(f, es))
	f.Add(inner)
	f.Add(zipOf(f, "a/b.txt", "x", `C:\x`, "y", ".git/config", "z", "dir/", ""))
	f.Add(rawZip(f, "huge", []byte("tiny"), 0, 1<<40))
	bz, _ := hex.DecodeString("425a68393141592653592bad13c3000078ff80ca9000404003fd802602100072ccde100808200054429ea068000d1ea034da6a092a68000000001f5920c4207dc42113f34c0531c2fa04340db0e35adda1a154f3010dc840b2c67836e6b232669b1d66c38930f5ca8f4073d560b6888807e2ee48a70a120575a27860")
	f.Add(bz)
	f.Add(tgz(f, []ent{{name: "package/C:/x", body: "x"}, {name: "package/p-1.0.dist-info/C:x", body: "y"}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		var files int
		var total int64
		var kept []File
		defer func() {
			// The path rewrites callers apply before Build keep paths Build accepts.
			stripped, _ := StripTop(kept)
			for _, fl := range append(stripped, Wheel(kept)...) {
				if !treePath(fl.Path) {
					t.Fatalf("rewritten to %q, which Build refuses", fl.Path)
				}
			}
		}()
		res, _ := Extract(data, fuzzLimits, func(fl File) error {
			kept = append(kept, File{Path: fl.Path})
			if c, why := CleanPath(fl.Path, fuzzLimits); why != "" || c != fl.Path {
				t.Fatalf("emitted %q: CleanPath gives %q, %q", fl.Path, c, why)
			}
			if !treePath(fl.Path) {
				t.Fatalf("emitted %q, which Build refuses", fl.Path)
			}
			if int64(len(fl.Data)) > fuzzLimits.MaxFile {
				t.Fatalf("%q is %d bytes", fl.Path, len(fl.Data))
			}
			files++
			total += int64(len(fl.Data))
			return nil
		})
		switch {
		case files > fuzzLimits.MaxFiles || total > fuzzLimits.MaxTotal:
			t.Fatalf("emitted %d files, %d bytes", files, total)
		case res.Files != files || res.Bytes != total:
			t.Fatalf("result says %d files, %d bytes; saw %d, %d", res.Files, res.Bytes, files, total)
		case res.Entries > fuzzLimits.MaxEntries || res.Read > fuzzLimits.MaxRead:
			t.Fatalf("entries %d, read %d", res.Entries, res.Read)
		case res.Truncated != (res.Limit != ""):
			t.Fatalf("truncated %v, limit %q", res.Truncated, res.Limit)
		case len(res.Skipped) > MaxSkipped:
			t.Fatalf("skip list %d", len(res.Skipped))
		}
	})
}

// FuzzCleanPath: an accepted path is relative, clean, printable and free of
// every git alias, and cleaning it again changes nothing.
func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{
		"a/b", "./a//b/", `a\b`, "../x", "/abs", "//srv/share", `\\?\C:\x`, "C:x", "./c:/x",
		".git", ".GIT./x", ".git .", "git~1", ".git::$INDEX_ALLOCATION", ".g\u200cit", "\ufeff.git",
		"a\x00b", "a\nb", "\xff", `we"ird name`, strings.Repeat("a/", 40),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		lim := Limits{MaxDepth: 8, MaxPath: 128}
		c, why := CleanPath(name, lim)
		if why != "" {
			if c != "" {
				t.Fatalf("refused %q (%s) but returned %q", name, why, c)
			}
			return
		}
		if again, w := CleanPath(c, lim); w != "" || again != c {
			t.Fatalf("%q -> %q -> %q, %q", name, c, again, w)
		}
		if !utf8.ValidString(c) || strings.ContainsFunc(c, isControl) || strings.ContainsAny(c, `\`) ||
			strings.HasPrefix(c, "/") || len(c) > lim.MaxPath {
			t.Fatalf("%q -> unsafe %q", name, c)
		}
		parts := strings.Split(c, "/")
		if len(parts) > lim.MaxDepth || hasDrive(parts[0]) || path.Clean(c) != c {
			t.Fatalf("%q -> unsafe %q", name, c)
		}
		for _, p := range parts {
			if p == "" || p == "." || p == ".." || gitSpecial(p) {
				t.Fatalf("%q -> component %q", name, p)
			}
		}
		if q := quotePath(c); strings.ContainsAny(q, "\n\x00") || q[0] != '"' || q[len(q)-1] != '"' {
			t.Fatalf("quoted %q", q)
		}
	})
}

// FuzzNormalizeLog: no escape byte survives, no line break is lost or added,
// and nothing grows.
func FuzzNormalizeLog(f *testing.F) {
	for _, s := range []string{
		"\xef\xbb\xbf2024-05-01T10:00:00.1234567Z \x1b[36;1mecho hi\x1b[0m\n",
		"\x1b]8;;http://x\x07link\x1b]8;;\x07", "a\x1b[\nb", "a\x1b]x\nb", "cut\x1b", "\x1b(B",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out := NormalizeLog(in)
		if bytes.IndexByte(out, 0x1b) >= 0 || len(out) > len(in) || bytes.Count(out, []byte("\n")) != bytes.Count(in, []byte("\n")) {
			t.Fatalf("%q -> %q", in, out)
		}
	})
}

// FuzzActionsLogs: every log lands at a path Build accepts, system.txt never
// survives, and no escape byte reaches the tree.
func FuzzActionsLogs(f *testing.F) {
	f.Add(zipOf(f, "0_build.txt", "2024-05-01T10:00:00Z \x1b[1mx\n", "build/system.txt", "r",
		"lint/1_Set up.txt", "s", "5_1_y.txt", "a", "1_y.txt", "b", "2_y.txt", "c", "3_C:x.txt", "d"))
	f.Fuzz(func(t *testing.T, data []byte) {
		files, _, err := ActionsLogs(data, fuzzLimits)
		if err != nil {
			return
		}
		for _, fl := range files {
			if !treePath(fl.Path) || path.Base(fl.Path) == "system.txt" || bytes.IndexByte(fl.Data, 0x1b) >= 0 {
				t.Fatalf("emitted %q", fl.Path)
			}
		}
	})
}

// FuzzParseChain: the git log reader never panics, and what it accepts is a
// consistent chain.
func FuzzParseChain(f *testing.F) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	f.Add(a + "\x01\x01n\x01e\x011\x01msg\n\nArtifact-Version: 1.0\n\x00")
	f.Add(b + "\x01" + a + "\x01n\x01e\x012\x01latest\n\nArtifact-Latest: 1.0\n\x00" + a + "\x01\x01n\x01e\x011\x01m\n\nArtifact-Version: 1.0\n\x00")
	f.Fuzz(func(t *testing.T, log string) {
		c, err := parseChain(log)
		if err != nil {
			return
		}
		if len(c.Versions) == 0 || len(c.Commits) != len(c.Versions) || c.Commits[c.Latest] == "" {
			t.Fatalf("%+v", c.Built)
		}
	})
}
