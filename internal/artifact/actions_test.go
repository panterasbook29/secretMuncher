package artifact

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The C7 regression: on the current layout a root "<n>_<job>.txt" holds the
// whole job, and "<job>/system.txt" exists next to it. The combined file must
// be kept (it is the only real log) and system.txt dropped.
func TestActionsLogsSample(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "actions_run_logs_trimmed.zip"))
	if err != nil {
		t.Fatal(err)
	}
	files, res, err := ActionsLogs(data, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "check-dist.txt" {
		var ps []string
		for _, f := range files {
			ps = append(ps, f.Path)
		}
		t.Fatalf("files %v", ps)
	}
	raw := rawMember(t, data, "0_check-dist.txt")
	got := files[0].Data
	if !bytes.HasPrefix(raw, bom) || bytes.HasPrefix(got, bom) {
		t.Fatal("BOM not stripped")
	}
	if bytes.Count(got, []byte("\n")) != bytes.Count(raw, []byte("\n")) {
		t.Fatal("line count changed")
	}
	stamp := regexp.MustCompile(`(?m)^\d{4}-\d\d-\d\dT[0-9:.]+Z `)
	if !stamp.Match(raw) || stamp.Match(got) {
		t.Fatal("timestamps not stripped")
	}
	if !bytes.ContainsRune(raw, 0x1b) || bytes.ContainsRune(got, 0x1b) {
		t.Fatal("ANSI escapes not stripped")
	}
	if !bytes.HasPrefix(got, []byte("Current runner version:")) || !bytes.Contains(got, []byte("\n##[group]Runner Image Provisioner\n")) {
		t.Fatalf("content damaged: %q", got[:80])
	}
	if res.Files != 2 {
		t.Fatalf("both members are read: %+v", res)
	}
	// As a Version under its workflow directory, the path is stable.
	dir, ok := WorkflowDir(".github/workflows/check-dist.yml")
	if !ok || dir != "check-dist.yml" {
		t.Fatalf("WorkflowDir %q", dir)
	}
}

func rawMember(t *testing.T, zipData []byte, name string) []byte {
	t.Helper()
	var out []byte
	if _, err := Extract(zipData, Limits{}, func(f File) error {
		if f.Path == name {
			out = f.Data
		}
		return nil
	}); err != nil || out == nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

func TestActionsLogsLayouts(t *testing.T) {
	line := "\xef\xbb\xbf2024-05-01T10:00:00.1234567Z \x1b[36;1mecho hi\x1b[0m\n2024-05-01T10:00:01.0000000Z done"
	z := zipOf(t,
		"0_build.txt", line,
		"build/system.txt", "runner",
		"build/1_Set up job.txt", "dup of the root file",
		"1_test (ubuntu-latest).txt", "t",
		"test (ubuntu-latest)/system.txt", "runner",
		// An older layout: per-step files and no root file for this job.
		"lint/1_Set up job.txt", "step one",
		"lint/2_Run eslint.txt", "2024-05-01T10:00:00Z step two",
		"lint/system.txt", "runner",
		// Two root files naming one job keep their index.
		"2_dup.txt", "a",
		"3_dup.txt", "b",
		"notes.md", "not a log",
		"../escape.txt", "x",
		"README.TXT", "upper-case extension",
	)
	files, res, err := ActionsLogs(z, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Data)
	}
	want := map[string]string{
		"build.txt":                "echo hi\ndone",
		"test (ubuntu-latest).txt": "t",
		"lint/1_Set up job.txt":    "step one",
		"lint/2_Run eslint.txt":    "step two",
		"2_dup.txt":                "a",
		"3_dup.txt":                "b",
		"README.txt":               "upper-case extension",
	}
	if len(got) != len(want) {
		t.Fatalf("files %v", keys(got))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	r := reasons(res)
	if r["notes.md"] != ReasonNotLog || r["../escape.txt"] != ReasonParent {
		t.Fatalf("reasons %v", r)
	}
	// Nested archives are never opened in a logs zip.
	inner := zipOf(t, "x.txt", "y")
	files, _, _ = ActionsLogs(zipOf(t, "0_j.txt", "l", "a.zip", string(inner)), Limits{NestDepth: 3})
	for _, f := range files {
		if strings.Contains(f.Path, "!/") {
			t.Fatalf("nested opened: %s", f.Path)
		}
	}
	if _, _, err := ActionsLogs([]byte("not a zip"), Limits{}); err == nil {
		t.Fatal("garbage accepted")
	}
}

// A job whose short name equals another root file's name keeps its index, so
// no log overwrites another in the tree.
func TestActionsLogsNameClash(t *testing.T) {
	files, _, err := ActionsLogs(zipOf(t, "5_1_y.txt", "five", "1_y.txt", "one", "2_y.txt", "two"), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Data)
	}
	if len(got) != 3 || got["5_1_y.txt"] != "five" || got["1_y.txt"] != "one" || got["2_y.txt"] != "two" {
		t.Fatalf("files %v", got)
	}
}

// A job named like a drive ("C:x") keeps its index: the short name would be a
// path Build refuses, and Build refuses the whole run for it.
func TestActionsLogsDriveJobName(t *testing.T) {
	files, _, err := ActionsLogs(zipOf(t, "1_C:x.txt", "log", "2_ok.txt", "ok"), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "1_C:x.txt" || files[1].Path != "ok.txt" {
		t.Fatalf("files %+v", files)
	}
	v := Version{Name: "1", Date: day(1), Dir: "ci.yml", Files: files}
	if _, err := Build(t.Context(), filepath.Join(t.TempDir(), "x.git"), []Version{v}, ""); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeLog(t *testing.T) {
	for _, c := range []struct{ in, out string }{
		{"", ""},
		{"\xef\xbb\xbfplain", "plain"},
		{"2024-05-01T10:00:00.1234567Z x\n", "x\n"},
		{"2024-05-01T10:00:00Z x", "x"},
		{"2024-05-01T10:00:00.Z x", "2024-05-01T10:00:00.Z x"},
		{"2024-05-01 10:00:00Z x", "2024-05-01 10:00:00Z x"},
		{"x 2024-05-01T10:00:00Z y", "x 2024-05-01T10:00:00Z y"},
		{"2024-05-01T10:00:00Z\n", "\n"},
		{"\r\n2024-05-01T10:00:00Z a\r\n", "\r\na\r\n"},
		{"\x1b[1;31mred\x1b[0m", "red"},
		{"\x1b]8;;http://x\x07link\x1b]8;;\x07", "link"},
		{"\x1b]0;title\x1b\\t", "t"},
		{"\x1b(Bascii", "ascii"},
		{"cut\x1b", "cut"},
		{"a\x1b[\nb", "a\nb"},
		{"a\x1b]unterminated\nb", "a\nb"},
		{"a\x1b\nb", "a\nb"},
	} {
		if got := string(NormalizeLog([]byte(c.in))); got != c.out {
			t.Errorf("NormalizeLog(%q) = %q, want %q", c.in, got, c.out)
		}
	}
}

func TestWorkflowDir(t *testing.T) {
	for in, want := range map[string]string{
		".github/workflows/ci.yml":             "ci.yml",
		"ci.yaml":                              "ci.yaml",
		`.github\workflows\x.yml`:              "x.yml",
		"dynamic/pages/pages-build-deployment": "pages-build-deployment",
	} {
		if got, ok := WorkflowDir(in); !ok || got != want {
			t.Errorf("WorkflowDir(%q) = %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "../x.yml", "/abs.yml", ".github/workflows/.git", "a\nb.yml"} {
		if got, ok := WorkflowDir(bad); ok {
			t.Errorf("WorkflowDir(%q) = %q", bad, got)
		}
	}
}

func TestWheel(t *testing.T) {
	in := []File{
		{Path: "demo_pkg/__init__.py"},
		{Path: "demo_pkg-1.2.3.dist-info/METADATA"},
		{Path: "demo_pkg-1.2.3.dist-info/licenses/LICENSE"},
		{Path: "demo_pkg-1.2.3.data/scripts/run"},
		{Path: "other.dist-info/METADATA"},   // no version: unchanged
		{Path: "x-1.0.dist-info"},            // a file, not a directory
		{Path: "taken-2.0.dist-info/RECORD"}, // its new name exists already
		{Path: "taken.dist-info/RECORD"},
		{Path: "nested/y-1.0.dist-info/METADATA"}, // not at the top
	}
	got := Wheel(in)
	want := []string{
		"demo_pkg/__init__.py", "demo_pkg.dist-info/METADATA", "demo_pkg.dist-info/licenses/LICENSE",
		"demo_pkg.data/scripts/run", "other.dist-info/METADATA", "x-1.0.dist-info", "taken-2.0.dist-info/RECORD",
		"taken.dist-info/RECORD", "nested/y-1.0.dist-info/METADATA",
	}
	for i := range want {
		if got[i].Path != want[i] {
			t.Errorf("%s -> %s, want %s", in[i].Path, got[i].Path, want[i])
		}
	}
	if in[1].Path != "demo_pkg-1.2.3.dist-info/METADATA" {
		t.Fatal("input modified")
	}
	// Two versions of one wheel land on the same paths, so they diff.
	a := Wheel([]File{{Path: "p-1.0.dist-info/METADATA"}})
	b := Wheel([]File{{Path: "p-1.1.dist-info/METADATA"}})
	if a[0].Path != b[0].Path {
		t.Fatalf("%s != %s", a[0].Path, b[0].Path)
	}
	// Two versioned directories in one wheel: only the first is renamed.
	c := Wheel([]File{{Path: "p-1.0.dist-info/RECORD"}, {Path: "p-1.1.dist-info/RECORD"}})
	if c[0].Path != "p.dist-info/RECORD" || c[1].Path != "p-1.1.dist-info/RECORD" {
		t.Fatalf("clash: %s %s", c[0].Path, c[1].Path)
	}
}
