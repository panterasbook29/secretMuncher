package scan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Fixtures are Kingfisher v2.22.0 output on a synthetic repo (fake secrets,
// example.com/org/net authors), with the scan root rewritten to /tmp/mirror.git.
const fixtureRoot = "/tmp/mirror.git"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseKingfisherMirror(t *testing.T) {
	fs, a, err := ParseKingfisher(fixture(t, "kf_mirror_nodedup.jsonl"), fixtureRoot)
	if err != nil || len(fs) != 5 {
		t.Fatalf("%v: %d findings", err, len(fs))
	}
	if !a.Seen || a.incomplete() != "" {
		t.Errorf("audit %+v", a)
	}
	var rules []string
	for _, f := range fs {
		rules = append(rules, f.Rule)
		if f.Scanner != "kingfisher" || f.Commit == "" || f.File == "" || f.Line < 1 {
			t.Errorf("%s %s:%d %s", f.Rule, f.File, f.Line, f.Commit)
		}
		if f.Email != strings.ToLower(f.Email) || !strings.HasPrefix(f.Meta[MetaKFRule], "betterleaks.") {
			t.Errorf("%s: email %q meta %v", f.Rule, f.Email, f.Meta)
		}
		if f.Meta[MetaKFDate] != KFDateCommitterDay || len(f.Date) != len("2024-01-01") {
			t.Errorf("%s: date %q not marked day-only", f.Rule, f.Date)
		}
		if (f.RawV2 != "") != (f.Rule == "aws-access-token") {
			t.Errorf("%s: RawV2 set = %v", f.Rule, f.RawV2 != "")
		}
		if f.Meta[MetaConfidence] == "" || f.Meta[MetaKFPrint] == "" || f.Meta[MetaValidation] == "" {
			t.Errorf("%s: meta %v", f.Rule, f.Meta)
		}
	}
	if got := strings.Join(rules, ","); got != "aws-access-token,github-pat,private-key,github-pat,github-pat" {
		t.Errorf("rules %s", got)
	}
	aws := fs[0]
	if aws.RawV2 != aws.Secret+":wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" || aws.Email != "alice@example.com" || aws.Author != "Alice Tester" {
		t.Errorf("aws finding: %s %s %s", Redact(aws.RawV2), aws.Email, aws.Author)
	}
	if fs[2].Meta[MetaValidation] != "assumed" {
		t.Errorf("private key outcome %q", fs[2].Meta[MetaValidation])
	}
}

func TestParseKingfisherDanglingBlob(t *testing.T) {
	fs, _, err := ParseKingfisher(fixture(t, "kf_mirror_with_dangling_blob_and_unreferenced_commit.jsonl"), fixtureRoot)
	if err != nil || len(fs) != 6 {
		t.Fatalf("%v: %d findings", err, len(fs))
	}
	d := fs[0]
	if d.File != "" || d.Commit != "" || d.Email != "" || d.Meta[MetaKFBlob] != "43338665d46f481b2e50ee078e4757f191a55f14" {
		t.Errorf("dangling blob: file %q commit %q meta %v", d.File, d.Commit, d.Meta)
	}
	if _, ok := d.Meta[MetaKFDate]; ok {
		t.Error("a blob with no commit has no date to fix")
	}
	// Under another root the same line is outside the repo: dropped.
	fs, a, _ := ParseKingfisher(fixture(t, "kf_mirror_with_dangling_blob_and_unreferenced_commit.jsonl"), "/tmp/other.git")
	if len(fs) != 5 || a.Foreign != 1 {
		t.Errorf("other root: %d findings, %+v", len(fs), a)
	}
}

func TestParseKingfisherArchiveAndBase64(t *testing.T) {
	fs, _, err := ParseKingfisher(fixture(t, "kf_mirror_zip_and_base64.jsonl"), fixtureRoot)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v: %d findings", err, len(fs))
	}
	if fs[0].File != "b64.txt" || fs[0].Decoder != "BASE64" {
		t.Errorf("base64: %s %q", fs[0].File, fs[0].Decoder)
	}
	if fs[1].File != "bundle.zip" || fs[1].Meta[MetaKFMember] != "bundle.zip!inner/t.env" || fs[1].Decoder != "" {
		t.Errorf("zip: %s %v", fs[1].File, fs[1].Meta)
	}
}

func TestArchiveOuter(t *testing.T) {
	for in, want := range map[string]string{
		"a.zip!b/c.env":         "a.zip",
		"dir!x/b.jar!c.class":   "dir!x/b.jar",
		"weird!name":            "weird",
		"a.tgz!in.zip!deep.env": "a.tgz",
		"plain.env":             "",
		"!lead":                 "",
	} {
		got, ok := archiveOuter(in)
		if got != want || ok != (want != "") {
			t.Errorf("archiveOuter(%q) = %q %v", in, got, ok)
		}
	}
}

// The bounded look-back must agree with path.Ext, and a hostile path full of
// "!" (a long zip member or tree entry name) must cost linear time.
func TestArchiveOuterLinear(t *testing.T) {
	for ext := range archiveExts {
		if len(ext) > maxArchiveExt {
			t.Errorf("%s is longer than maxArchiveExt", ext)
		}
	}
	for _, p := range []string{"a.zip!x", "a.ZIP!x", "d.zip/b!x", "x.tar.gz!y", "abc.nupkg!x", "a.toolong!b.jar!c",
		".zip!x", "a/.git!b", "a.zi!b.whl!c", "n!o!p.7z!q", "a.b/c!d.e!f.jar!g"} {
		for i := 0; i < len(p); i++ {
			if p[i] == '!' && archiveExts[strings.ToLower(extBefore(p, i))] != archiveExts[strings.ToLower(path.Ext(p[:i]))] {
				t.Errorf("%q at %d: %q vs %q", p, i, extBefore(p, i), path.Ext(p[:i]))
			}
		}
	}
	p := "a!" + strings.Repeat("!", 1<<20)
	start := time.Now()
	if got, _ := archiveOuter(p); got != "a" {
		t.Errorf("got %.10q", got)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("1 MB of '!' took %v", d)
	}
}

// kfFindingLine builds a report line. Values are synthetic.
func kfFindingLine(path, gitMeta, outcome, snippet string) string {
	if outcome == "" {
		outcome = "not_attempted"
	}
	l := `{"rule":{"id":"betterleaks.github-pat","name":"github-pat"},"finding":{"snippet":"` + snippet +
		`","fingerprint":"123","confidence":"medium","entropy":"4.1","validation":{"outcome":"` + outcome +
		`","status":"x","response":""},"line":3,"column_start":0,"column_end":9,"path":"` + path + `"`
	if gitMeta != "" {
		l += `,"git_metadata":` + gitMeta
	}
	return l + `,"validate_command":"kingfisher validate '` + snippet + `'"}}`
}

const kfGitMeta = `{"commit":{"id":"17a060c3bb07784f0961f7d2e09740a1d38ceb90","date":"2024-01-01","author":{"name":"A","email":"A@Example.com"}},"file":{"path":"x"}}`
const kfAuditLine = `{"audit":{"summary":{"scan_partial":0,"scan_failed":0}}}`

func TestParseKingfisherDropsControlFiles(t *testing.T) {
	var lines []string
	for _, p := range []string{"description", "config", "packed-refs", "FETCH_HEAD", "HEAD", "hooks/pre-push.sample", "info/refs", "objects/pack/pack-1.idx", "objects/43/short"} {
		lines = append(lines, kfFindingLine(fixtureRoot+"/"+p, "", "", "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"))
	}
	lines = append(lines,
		kfFindingLine("/etc/elsewhere", "", "", "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"),
		kfFindingLine("relative.env", "", "", "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"),
		kfFindingLine("/tmp/mirror.gitx/objects/43/338665d46f481b2e50ee078e4757f191a55f14", "", "", "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"),
		kfFindingLine(fixtureRoot+"/objects/43/338665d46f481b2e50ee078e4757f191a55f14", "", "", "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7"),
		kfAuditLine)
	fs, a, err := ParseKingfisher([]byte(strings.Join(lines, "\n")), fixtureRoot)
	if err != nil || len(fs) != 1 || fs[0].Meta[MetaKFBlob] == "" {
		t.Fatalf("%v %d", err, len(fs))
	}
	if a.ControlFiles != 9 || a.Foreign != 3 {
		t.Errorf("audit %+v", a)
	}
}

func TestParseKingfisherValidated(t *testing.T) {
	// Unknown outcomes fail closed, like the ones only a live validator gives.
	for _, outcome := range []string{"verified_active", "verified_inactive", "unavailable", "some_future_outcome"} {
		b := kfFindingLine("a.env", kfGitMeta, "not_attempted", "ghp_aaaa1111") + "\n" +
			kfFindingLine("b.env", kfGitMeta, outcome, "ghp_bbbb2222") + "\n" + kfAuditLine
		fs, _, err := ParseKingfisher([]byte(b), fixtureRoot)
		if !errors.Is(err, ErrValidated) || fs != nil {
			t.Errorf("%s: %v %d", outcome, err, len(fs))
		}
	}
	for _, outcome := range []string{"not_attempted", "assumed", "locally_derived", "invalid_material", "skipped"} {
		fs, _, err := ParseKingfisher([]byte(kfFindingLine("a.env", kfGitMeta, outcome, "ghp_aaaa1111")), fixtureRoot)
		if err != nil || len(fs) != 1 {
			t.Errorf("%s: %v %d", outcome, err, len(fs))
		}
	}
	// A validated finding still counts when its rule or snippet is missing.
	for _, l := range []string{
		`{"finding":{"snippet":"ghp_dddd4444","validation":{"outcome":"verified_active"},"path":"a"}}`,
		`{"rule":{"id":"x"},"finding":{"snippet":"","validation":{"outcome":"verified_active"},"path":"a"}}`,
	} {
		if _, _, err := ParseKingfisher([]byte(l), fixtureRoot); !errors.Is(err, ErrValidated) {
			t.Errorf("%s: %v", l, err)
		}
	}
}

func TestParseKingfisherNoRule(t *testing.T) {
	b := `{"finding":{"snippet":"ghp_eeee5555","path":"a"}}` + "\n" +
		`{"rule":{"id":""},"finding":{"snippet":"ghp_eeee5555","path":"a"}}` + "\n" + kfAuditLine
	fs, a, err := ParseKingfisher([]byte(b), fixtureRoot)
	if err != nil || len(fs) != 0 || a.BadLines != 2 || a.incomplete() == "" {
		t.Errorf("%v %d %+v", err, len(fs), a)
	}
}

func TestParseKingfisherDanglingArchive(t *testing.T) {
	const blob = "43338665d46f481b2e50ee078e4757f191a55f14"
	for _, root := range []string{fixtureRoot, "/tmp/we!rd.git"} {
		b := kfFindingLine(root+"/objects/43/"+blob[2:]+"!inner/t.env", "", "", "ghp_ffff6666") + "\n" +
			kfFindingLine(root+"/objects/43/"+blob[2:]+"!../../../config", "", "", "ghp_ffff6666") + "\n" +
			kfFindingLine(root+"/config!x", "", "", "ghp_ffff6666") + "\n" + kfAuditLine
		fs, a, err := ParseKingfisher([]byte(b), root)
		if err != nil || len(fs) != 2 || a.ControlFiles != 1 {
			t.Fatalf("%s: %v %d %+v", root, err, len(fs), a)
		}
		if fs[0].Meta[MetaKFBlob] != blob || fs[0].Meta[MetaKFMember] != blob+"!inner/t.env" || fs[0].File != "" {
			t.Errorf("%s: %q %v", root, fs[0].File, fs[0].Meta)
		}
		if fs[1].Meta[MetaKFMember] != blob+"!../../../config" {
			t.Errorf("%s: member %v", root, fs[1].Meta)
		}
	}
}

func TestParseKingfisherHostileInput(t *testing.T) {
	big := "ghp_" + strings.Repeat("A", 20<<20)
	nonUTF8 := "tok\xff\xfeEND1"
	b := kfFindingLine("big.min.js", kfGitMeta, "", big) + "\n" +
		kfFindingLine("bin.dat", kfGitMeta, "", nonUTF8) + "\n" +
		kfFindingLine("blank.env", kfGitMeta, "", "   ") + "\n" +
		`not json at all` + "\n" +
		`{"rule":{"id":"x"},"finding":{"snippet":"ghp_cut`
	fs, a, err := ParseKingfisher([]byte(b), fixtureRoot)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %d", err, len(fs))
	}
	if len(fs[0].Secret) != len(big) || !strings.Contains(fs[1].Secret, "�") {
		t.Errorf("big %d, non-UTF-8 %q", len(fs[0].Secret), fs[1].Secret)
	}
	if a.BadLines != 2 || a.Seen {
		t.Errorf("audit %+v", a)
	}
	if why := a.incomplete(); !strings.Contains(why, "no audit line") || !strings.Contains(why, "2 unreadable") {
		t.Errorf("incomplete = %q", why)
	}

	// A line over the limit is skipped whole and the next one still parses.
	defer func(m int) { maxKFLine = m }(maxKFLine)
	maxKFLine = 1 << 20
	b = kfFindingLine("huge", kfGitMeta, "", strings.Repeat("B", 3<<20)) + "\n" + kfFindingLine("ok.env", kfGitMeta, "", "ghp_after1") + "\n" + kfAuditLine + "\n"
	fs, a, err = ParseKingfisher([]byte(b), fixtureRoot)
	if err != nil || len(fs) != 1 || fs[0].File != "ok.env" || a.LongLines != 1 || !a.Seen {
		t.Errorf("long line: %v %d %+v", err, len(fs), a)
	}
}

func TestParseKingfisherLenientScalars(t *testing.T) {
	l := `{"rule":{"id":"kingfisher.foo"},"finding":{"snippet":"s3cr3tvalue","fingerprint":17671359353570962434,"confidence":null,"line":"7","path":"a","git_metadata":` + kfGitMeta + `}}`
	fs, _, err := ParseKingfisher([]byte(l), fixtureRoot)
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %d", err, len(fs))
	}
	f := fs[0]
	if f.Rule != "kingfisher.foo" || f.Line != 7 || f.Meta[MetaKFPrint] != "17671359353570962434" || f.Meta[MetaConfidence] != "" {
		t.Errorf("%+v", f)
	}
}

// The report types must have no field that could receive validate_command,
// blast_radius_command or any other command. encoding/json matches keys to
// field names case-insensitively, so names are checked as well as tags.
func TestKingfisherNeverDecodesCommands(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(rt reflect.Type) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Map {
			if rt.Kind() == reflect.Map && rt.Elem().Kind() == reflect.Interface {
				t.Errorf("%v decodes arbitrary keys", rt)
			}
			rt = rt.Elem()
		}
		if rt.Kind() == reflect.Interface {
			t.Errorf("an interface field decodes arbitrary values")
		}
		if rt.Kind() != reflect.Struct || seen[rt] {
			return
		}
		seen[rt] = true
		for i := 0; i < rt.NumField(); i++ {
			fd := rt.Field(i)
			name := strings.ToLower(fd.Name + " " + fd.Tag.Get("json"))
			for _, bad := range []string{"command", "blast", "validate", "revoke"} {
				if strings.Contains(name, bad) {
					t.Errorf("%s.%s (%q) could decode a command", rt.Name(), fd.Name, fd.Tag.Get("json"))
				}
			}
			walk(fd.Type)
		}
	}
	walk(reflect.TypeOf(kfLine{}))
	if len(seen) < 5 {
		t.Errorf("walked only %d types", len(seen))
	}
}

func TestKingfisherArgs(t *testing.T) {
	defer func(j int) { KingfisherJobs = j }(KingfisherJobs)
	KingfisherJobs = 0
	for _, cache := range []string{"", "/c/-cache"} {
		args := kingfisherArgs("/r/-repo", "/w/-out.jsonl", cache)
		assertSafeArgs(t, args, "/r/-repo")
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "--jobs=1") || !strings.Contains(joined, "--no-dedup") || !strings.Contains(joined, "--no-ignore") {
			t.Errorf("args %v", args)
		}
		if (cache != "") != strings.Contains(joined, "--rule-cache-dir=/c/-cache") {
			t.Errorf("cache flag: %v", args)
		}
	}
}

// forbiddenKF are Kingfisher options that reach the network, change what is
// reported, or hide the secret.
var forbiddenKF = []string{"--self-update", "--access-map", "--blast-radius", "--alert-webhook", "--view-report",
	"--turbo", "--redact", "-r", "--config", "--git-url", "--only-valid", "--validation-filter", "--include-hidden-findings"}

func assertSafeArgs(t *testing.T, args []string, target string) {
	t.Helper()
	n := len(args)
	if n < 4 || args[0] != "scan" || args[n-2] != "--" || args[n-1] != target {
		t.Fatalf("argv shape %v", args)
	}
	opts := map[string]bool{}
	for _, a := range args[:n-2] {
		opts[strings.SplitN(a, "=", 2)[0]] = true
	}
	for _, want := range []string{"--no-validate", "--no-update-check"} {
		if !opts[want] {
			t.Errorf("argv lacks %s: %v", want, args)
		}
	}
	for _, bad := range forbiddenKF {
		if opts[bad] {
			t.Errorf("argv has %s", bad)
		}
	}
}

func TestScrubSecrets(t *testing.T) {
	fs := []Finding{{Secret: "AKIA" + "IOSFODNN7EXAMPLE", RawV2: "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}
	msg := scrubSecrets("boom AKIAIOSFODNN7EXAMPLE and wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY end", fs)
	if strings.Contains(msg, "IOSFODNN7") || strings.Contains(msg, "EXAMPLEKEY") || !strings.HasPrefix(msg, "boom AKIA…") {
		t.Errorf("scrubbed: %q", msg)
	}
}

// fakeKF writes a stand-in for the Kingfisher binary. It records its argv and
// environment, copies $FAKEKF_REPORT to the --output path, writes
// $FAKEKF_STDERR, writes a cache file if $FAKEKF_CACHE is set, sleeps
// $FAKEKF_SLEEP and exits $FAKEKF_EXIT.
func fakeKF(t *testing.T) (bin, argsFile, envFile string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "kingfisher")
	argsFile = filepath.Join(dir, "args")
	envFile = filepath.Join(dir, "env")
	script := `#!/bin/sh
printf '%s\n' "$@" >> "` + argsFile + `"
echo ---- >> "` + argsFile + `"
env > "` + envFile + `"
out=""
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}";; esac; done
if [ -n "$FAKEKF_REPORT" ] && [ -n "$out" ]; then cat "$FAKEKF_REPORT" > "$out"; fi
if [ -n "$FAKEKF_CACHE" ]; then for a in "$@"; do case "$a" in --rule-cache-dir=*) : > "${a#--rule-cache-dir=}/fake.vscdb";; esac; done; fi
if [ -n "$FAKEKF_STDERR" ]; then printf '%s' "$FAKEKF_STDERR" >&2; fi
if [ -n "$FAKEKF_SLEEP" ]; then sleep "$FAKEKF_SLEEP"; fi
exit "${FAKEKF_EXIT:-0}"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile, envFile
}

func invocations(t *testing.T, argsFile string) [][]string {
	t.Helper()
	b, err := os.ReadFile(argsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, block := range strings.Split(strings.TrimSuffix(string(b), "----\n"), "----\n") {
		out = append(out, strings.Split(strings.TrimSuffix(block, "\n"), "\n"))
	}
	return out
}

func gitT(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com")
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func bareRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "m.git")
	gitT(t, "", nil, "init", "-q", "--bare", dir)
	return dir
}

// writeReport writes a fixture with its scan root moved to root.
func writeReport(t *testing.T, root string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "report.jsonl")
	if err := os.WriteFile(p, bytes.ReplaceAll(b, []byte(fixtureRoot), []byte(root)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKingfisherExitCodes(t *testing.T) {
	bin, argsFile, _ := fakeKF(t)
	repo := bareRepo(t)
	good := writeReport(t, repo, fixture(t, "kf_mirror_nodedup.jsonl"))
	noAudit := writeReport(t, repo, bytes.SplitN(fixture(t, "kf_mirror_nodedup.jsonl"), []byte(`{"audit"`), 2)[0])
	partialAudit := writeReport(t, repo, bytes.Replace(fixture(t, "kf_mirror_nodedup.jsonl"), []byte(`"scan_partial":0`), []byte(`"scan_partial":1`), 1))
	if bytes.Equal(fixture(t, "kf_mirror_nodedup.jsonl"), mustRead(t, partialAudit)) {
		t.Fatal("partial audit fixture unchanged")
	}
	validatedOutcome := writeReport(t, repo, []byte(kfFindingLine("a.env", kfGitMeta, "verified_inactive", "ghp_cccc3333")+"\n"+kfAuditLine+"\n"))
	const secret = "AKIA" + "IOSFODNN7EXAMPLE"
	cases := []struct {
		name, exit, report, stderr string
		want                       int
		wantErr                    error // nil: no error expected
		anyErr                     bool
	}{
		{name: "no findings", exit: "0", report: good, want: 5},
		{name: "findings", exit: "200", report: good, want: 5},
		{name: "nothing to scan", exit: "3"},
		{name: "validated", exit: "205", report: good, wantErr: ErrValidated},
		{name: "validated outcome", exit: "200", report: validatedOutcome, wantErr: ErrValidated},
		{name: "fatal", exit: "1", report: good, stderr: "Error: boom near " + secret, anyErr: true},
		{name: "bad args", exit: "2", stderr: "error: unexpected argument", anyErr: true},
		{name: "unknown code", exit: "7", anyErr: true},
		{name: "no report", exit: "0", wantErr: ErrPartial},
		{name: "truncated report", exit: "200", report: noAudit, want: 5, wantErr: ErrPartial},
		{name: "audit partial", exit: "200", report: partialAudit, want: 5, wantErr: ErrPartial},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_ = os.Remove(argsFile)
			t.Setenv("FAKEKF_EXIT", c.exit)
			t.Setenv("FAKEKF_REPORT", c.report)
			t.Setenv("FAKEKF_STDERR", c.stderr)
			work := t.TempDir()
			fs, err := Kingfisher(context.Background(), bin, repo, work, filepath.Join(work, "cache"))
			if len(fs) != c.want {
				t.Errorf("%d findings, want %d", len(fs), c.want)
			}
			switch {
			case c.wantErr != nil && !errors.Is(err, c.wantErr):
				t.Errorf("err %v, want %v", err, c.wantErr)
			case c.anyErr && err == nil:
				t.Error("want an error")
			case c.wantErr == nil && !c.anyErr && err != nil:
				t.Errorf("unexpected error %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), "IOSFODNN7") || strings.Contains(err.Error(), "EXAMPLEKEY")) {
				t.Errorf("error holds a secret: %v", err)
			}
			if c.exit == "1" && !strings.Contains(err.Error(), "boom near AKIA…") {
				t.Errorf("stderr not kept in redacted form: %v", err)
			}
			if _, err := os.Stat(filepath.Join(work, "kingfisher.jsonl")); !errors.Is(err, os.ErrNotExist) {
				t.Error("report left on disk")
			}
			inv := invocations(t, argsFile)
			if len(inv) != 1 {
				t.Fatalf("%d invocations", len(inv))
			}
			assertSafeArgs(t, inv[0], repo)
		})
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKingfisherTimeout(t *testing.T) {
	bin, _, _ := fakeKF(t)
	repo := bareRepo(t)
	defer func(d time.Duration) { Timeout = d }(Timeout)
	Timeout = time.Second
	t.Setenv("FAKEKF_SLEEP", "30")

	t.Setenv("FAKEKF_REPORT", writeReport(t, repo, fixture(t, "kf_mirror_nodedup.jsonl")))
	fs, err := Kingfisher(context.Background(), bin, repo, t.TempDir(), "")
	if !errors.Is(err, ErrPartial) || !errors.Is(err, errTimedOut) || len(fs) != 5 {
		t.Errorf("with output: %v %d", err, len(fs))
	}

	// The caller's deadline counts as a timeout too.
	Timeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	fs, err = Kingfisher(ctx, bin, repo, t.TempDir(), "")
	cancel()
	if !errors.Is(err, ErrPartial) || len(fs) != 5 {
		t.Errorf("caller deadline: %v %d", err, len(fs))
	}

	// A cancelled run (shutdown) keeps nothing.
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(time.Second, cancel)
	fs, err = Kingfisher(ctx, bin, repo, t.TempDir(), "")
	if err == nil || errors.Is(err, ErrPartial) || fs != nil {
		t.Errorf("cancelled: %v %d", err, len(fs))
	}

	Timeout = time.Second
	t.Setenv("FAKEKF_REPORT", "")
	fs, err = Kingfisher(context.Background(), bin, repo, t.TempDir(), "")
	if err == nil || errors.Is(err, ErrPartial) || fs != nil {
		t.Errorf("without output: %v %d", err, len(fs))
	}
}

func TestKingfisherEnvAndDashPath(t *testing.T) {
	bin, argsFile, envFile := fakeKF(t)
	base := t.TempDir()
	gitT(t, base, nil, "init", "-q", "--bare", "--", "-repo")
	t.Chdir(base)
	t.Setenv("KF_RULE_CACHE_DIR", "/elsewhere")
	t.Setenv("KINGFISHER_ALERT_REPORT_URL", "http://127.0.0.1:9/hook")
	t.Setenv("FAKEKF_EXIT", "0")
	t.Setenv("FAKEKF_REPORT", writeReport(t, filepath.Join(base, "-repo"), []byte(kfAuditLine+"\n")))
	if _, err := Kingfisher(context.Background(), bin, "-repo", base, ""); err != nil {
		t.Fatal(err)
	}
	inv := invocations(t, argsFile)
	real, _ := filepath.EvalSymlinks(filepath.Join(base, "-repo"))
	assertSafeArgs(t, inv[0], real)
	env := string(mustRead(t, envFile))
	if strings.Contains(env, "KF_RULE_CACHE_DIR") || strings.Contains(env, "KINGFISHER_ALERT") || !strings.Contains(env, "GIT_NO_LAZY_FETCH=1") {
		t.Errorf("environment:\n%s", env)
	}
}

func TestKingfisherRefusesPartialClone(t *testing.T) {
	bin, argsFile, _ := fakeKF(t)
	t.Setenv("FAKEKF_EXIT", "0")
	setups := map[string]func(repo string){
		"extensions.partialclone": func(r string) { gitT(t, r, nil, "config", "extensions.partialClone", "origin") },
		"promisor remote":         func(r string) { gitT(t, r, nil, "config", "remote.origin.promisor", "true") },
		"filter remote":           func(r string) { gitT(t, r, nil, "config", "remote.Up.partialclonefilter", "blob:none") },
		"promisor pack": func(r string) {
			_ = os.WriteFile(filepath.Join(r, "objects", "pack", "pack-1.promisor"), nil, 0o600)
		},
	}
	for name, setup := range setups {
		repo := bareRepo(t)
		setup(repo)
		if _, err := Kingfisher(context.Background(), bin, repo, t.TempDir(), ""); !errors.Is(err, ErrPartialClone) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Kingfisher(context.Background(), bin, t.TempDir(), t.TempDir(), ""); err == nil {
		t.Error("a directory that is not a git repo cannot be checked, so it is refused")
	}
	if inv := invocations(t, argsFile); len(inv) != 0 {
		t.Errorf("binary ran %d times", len(inv))
	}
}

func TestWarmKingfisher(t *testing.T) {
	bin, argsFile, _ := fakeKF(t)
	work := t.TempDir()
	cache := filepath.Join(work, "cache")
	t.Setenv("FAKEKF_EXIT", "0")
	if err := WarmKingfisher(context.Background(), bin, work, cache); !errors.Is(err, ErrNoRuleCache) {
		t.Errorf("a run that leaves the cache empty: %v", err)
	}
	_ = os.Remove(argsFile)
	t.Setenv("FAKEKF_CACHE", "1")
	if err := WarmKingfisher(context.Background(), bin, work, cache); err != nil {
		t.Fatal(err)
	}
	inv := invocations(t, argsFile)
	if len(inv) != 1 {
		t.Fatalf("%d invocations", len(inv))
	}
	args := inv[0]
	assertSafeArgs(t, args, args[len(args)-1])
	if !strings.Contains(strings.Join(args, " "), "--rule-cache-dir="+cache) {
		t.Errorf("args %v", args)
	}
	// Same flags as a scan, so the cache key matches.
	if got, want := flagsOnly(args), flagsOnly(kingfisherArgs("/t", "/o", cache)); got != want {
		t.Errorf("warm-up flags differ from scan flags:\n%s\n%s", got, want)
	}
	if st, err := os.Stat(cache); err != nil || !st.IsDir() {
		t.Error("cache dir not created")
	}
	if ents, _ := os.ReadDir(work); len(ents) != 1 {
		t.Errorf("warm-up left files: %v", ents)
	}
	t.Setenv("FAKEKF_EXIT", "1")
	if err := WarmKingfisher(context.Background(), bin, work, cache); err == nil {
		t.Error("want an error")
	}
	if err := WarmKingfisher(context.Background(), bin, work, ""); err == nil {
		t.Error("want an error without a cache dir")
	}
}

// flagsOnly drops the target and the output path from an argv.
func flagsOnly(args []string) string {
	var keep []string
	for _, a := range args[:len(args)-1] {
		if !strings.HasPrefix(a, "--output=") {
			keep = append(keep, a)
		}
	}
	return strings.Join(keep, " ")
}

func TestRunCode(t *testing.T) {
	bin, _, _ := fakeKF(t)
	for _, c := range []struct {
		exit string
		code int
		err  bool
	}{{"0", 0, false}, {"200", 200, true}, {"3", 3, true}} {
		t.Setenv("FAKEKF_EXIT", c.exit)
		_, code, err := runCode(context.Background(), time.Minute, gitEnv(), bin)
		if code != c.code || (err != nil) != c.err {
			t.Errorf("exit %s: code %d err %v", c.exit, code, err)
		}
		if _, err := run(context.Background(), time.Minute, bin); (err != nil) != c.err {
			t.Errorf("run exit %s: %v", c.exit, err)
		}
	}
	if _, code, err := runCode(context.Background(), time.Minute, nil, "/nonexistent/kf"); code != -1 || err == nil {
		t.Errorf("missing binary: %d %v", code, err)
	}
}

func TestResolveAuthorDates(t *testing.T) {
	dir := t.TempDir()
	gitT(t, dir, nil, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, nil, "add", "a")
	gitT(t, dir, []string{"GIT_AUTHOR_DATE=2023-06-15T23:30:00-05:00", "GIT_COMMITTER_DATE=2023-07-20T01:02:03+09:00"}, "commit", "-q", "-m", "c1")
	sha := gitT(t, dir, nil, "rev-parse", "HEAD")
	day := func(c string) Finding {
		return Finding{Commit: c, Date: "2023-07-20", Meta: map[string]string{MetaKFDate: KFDateCommitterDay}}
	}
	fs := []Finding{day(sha), day(strings.Repeat("0", 40)), day("--all"), day(sha), {Commit: sha, Date: "kept"}}
	if err := ResolveAuthorDates(context.Background(), dir, fs); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"2023-06-15T23:30:00-05:00", "2023-07-20", "2023-07-20", "2023-06-15T23:30:00-05:00", "kept"} {
		if fs[i].Date != want {
			t.Errorf("%d: date %q, want %q", i, fs[i].Date, want)
		}
	}
	if _, ok := fs[0].Meta[MetaKFDate]; ok {
		t.Error("mark kept after the fix-up")
	}
	if fs[1].Meta[MetaKFDate] != KFDateCommitterDay {
		t.Error("unknown commit lost its mark")
	}
}

// TestKingfisherReal runs the pinned binary when MUNCHER_KINGFISHER points at
// it. Run it without network (unshare -rn): the scan must still succeed.
func TestKingfisherReal(t *testing.T) {
	bin := os.Getenv("MUNCHER_KINGFISHER")
	if st, err := os.Stat(bin); bin == "" || err != nil || st.IsDir() {
		t.Skip("MUNCHER_KINGFISHER not set to a Kingfisher binary")
	}
	const token = "ghp_Zx8kQ2vR7mN4pL1sT9wY3bC6dF0gH5jK2aE7" // synthetic
	work := t.TempDir()
	src := filepath.Join(work, "src")
	gitT(t, "", nil, "init", "-q", src)
	if err := os.WriteFile(filepath.Join(src, "ci.env"), []byte("GITHUB_TOKEN="+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, src, nil, "add", "ci.env")
	gitT(t, src, []string{"GIT_AUTHOR_DATE=2023-06-15T23:30:00-05:00"}, "commit", "-q", "-m", "c1")
	mirror := filepath.Join(work, "m.git")
	gitT(t, "", nil, "clone", "-q", "--mirror", src, mirror)
	// A planted control file must not come back as a finding.
	if err := os.WriteFile(filepath.Join(mirror, "description"), []byte("token: ghp_Qw3eR5tY7uI9oP1aS3dF5gH7jK9lZ1xC3vB5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(work, "cache")
	// Under unshare the cache dir's parents belong to an unmapped uid and
	// Kingfisher refuses the cache. The warm-up must say so, not fail silently.
	if err := WarmKingfisher(context.Background(), bin, work, cache); errors.Is(err, ErrNoRuleCache) {
		t.Logf("warm-up: %v", err)
	} else if err != nil {
		t.Errorf("warm-up: %v", err)
	}
	fs, err := Kingfisher(context.Background(), bin, mirror, work, cache)
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v: %d findings", err, len(fs))
	}
	f := fs[0]
	if f.Rule != "github-pat" || f.Secret != token || f.File != "ci.env" || f.Line != 1 || len(f.Commit) != 40 ||
		f.Email != "test@example.com" || f.Meta[MetaKFRule] != "betterleaks.github-pat" || f.Meta[MetaValidation] != "not_attempted" {
		t.Errorf("finding %s %s:%d %s %s %v", f.Rule, f.File, f.Line, f.Commit, f.Email, f.Meta)
	}
	if err := ResolveAuthorDates(context.Background(), mirror, fs); err != nil || fs[0].Date != "2023-06-15T23:30:00-05:00" {
		t.Errorf("author date %q %v", fs[0].Date, err)
	}

	// With --quiet and --output, nothing (and no secret) reaches stdout or stderr.
	real, _ := filepath.EvalSymlinks(mirror)
	cmd := exec.Command(bin, kingfisherArgs(real, filepath.Join(work, "direct.jsonl"), cache)...)
	cmd.Env = kingfisherEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	_ = cmd.Run()
	if code := cmd.ProcessState.ExitCode(); code != kfFindings {
		t.Errorf("direct run exit %d: %s", code, stderr.String())
	}
	for name, b := range map[string][]byte{"stdout": stdout.Bytes(), "stderr": stderr.Bytes()} {
		if bytes.Contains(b, []byte("ghp_")) {
			t.Errorf("%s holds a token", name)
		}
		// Offline, an enabled update check prints "Failed to check for updates".
		if bytes.Contains(bytes.ToLower(b), []byte("update")) {
			t.Errorf("%s mentions an update check: %s", name, b)
		}
	}

	// The JSONL audit line has no update-check field, but the summary printed
	// without --quiet does: it must say the check is off.
	var loud []string
	for _, a := range kingfisherArgs(real, filepath.Join(work, "loud.jsonl"), cache) {
		if a != "--quiet" {
			loud = append(loud, a)
		}
	}
	cmd = exec.Command(bin, loud...)
	cmd.Env = kingfisherEnv()
	stdout.Reset()
	stderr.Reset()
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	_ = cmd.Run()
	if !bytes.Contains(stdout.Bytes(), []byte(`"update_check_status":"disabled"`)) || bytes.Contains(stdout.Bytes(), []byte("ghp_")) {
		t.Errorf("summary without --quiet: %.300s", stdout.String())
	}
	if bytes.Contains(stderr.Bytes(), []byte("Failed to check for updates")) {
		t.Error("an update check ran")
	}
}

func FuzzParseKingfisher(f *testing.F) {
	for _, name := range []string{"kf_mirror_nodedup.jsonl", "kf_mirror_with_dangling_blob_and_unreferenced_commit.jsonl", "kf_mirror_zip_and_base64.jsonl"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(kfFindingLine(fixtureRoot+"/config", "", "", "ghp_x1234") + "\n" + kfAuditLine))
	f.Add([]byte(kfFindingLine("a.zip!b!c", kfGitMeta, "verified_active", "v") + "\n{\"rule\":"))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, a, err := ParseKingfisher(b, fixtureRoot)
		if a.Validated > 0 && (fs != nil || !errors.Is(err, ErrValidated)) {
			t.Fatal("validated findings returned")
		}
		for _, x := range fs {
			if x.Scanner != "kingfisher" || strings.TrimSpace(x.Secret) == "" {
				t.Fatalf("bad finding %q %q", x.Scanner, x.Rule)
			}
			// One prefix is stripped and the original id is kept beside it.
			if x.Rule != strings.TrimPrefix(x.Meta[MetaKFRule], "betterleaks.") {
				t.Fatalf("rule %q from original %q", x.Rule, x.Meta[MetaKFRule])
			}
			if x.Commit == "" && (x.File != "" || len(x.Meta[MetaKFBlob]) < 40) {
				t.Fatalf("finding with no commit is not a flagged blob: %q", x.File)
			}
			if x.Commit != "" && x.Meta[MetaKFBlob] != "" {
				t.Fatal("blob flag on a commit finding")
			}
		}
	})
}
