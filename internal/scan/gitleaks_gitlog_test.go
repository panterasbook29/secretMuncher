package scan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitleaksGitError(t *testing.T) {
	for _, c := range []struct{ name, stderr, want string }{
		{"clean", "", ""},
		{"tolerated warning", "11:45PM WRN [git] warning: exhaustive rename detection was skipped due to too many files.\n", ""},
		{"missing object", "\x1b[90m11:45PM\x1b[0m \x1b[31mERR\x1b[0m [git] fatal: unable to read b7e242c00cdad96cf88a626557eba4deab43b52f\n" +
			"11:45PM ERR error=\"stderr is not empty\"\n", "fatal: unable to read b7e242c00cdad96cf88a626557eba4deab43b52f"},
		{"mark only", "11:45PM ERR error=\"stderr is not empty\"\n", "git log wrote to stderr"},
		{"fatal without the mark", "ERR [git] fatal: bad object HEAD\n", "fatal: bad object HEAD"},
		{"warning then fatal", "WRN [git] warning: something\nERR [git] error: Could not read abc\nERR error=\"stderr is not empty\"\n", "error: Could not read abc"},
		{"long line is clipped", "ERR [git] fatal: " + strings.Repeat("x", 500) + "\n", "fatal: " + strings.Repeat("x", 193)},
	} {
		if got := gitleaksGitError([]byte(c.stderr)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A gitleaks whose git log failed exits 0 with an empty report. That is an
// error, never a clean repo, and the partial report is removed.
func TestGitleaksFailedGitLogIsAnError(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "gitleaks")
	script := `#!/bin/sh
while [ $# -gt 0 ]; do
  if [ "$1" = "--report-path" ]; then echo '[]' > "$2"; fi
  shift
done
echo '11:45PM ERR [git] fatal: unable to read 0123456789012345678901234567890123456789' >&2
echo '11:45PM ERR error="stderr is not empty"' >&2
exit 0
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := Gitleaks(context.Background(), stub, dir, dir, nil)
	if !errors.Is(err, ErrGitLog) || fs != nil {
		t.Fatalf("findings %v, err %v, want ErrGitLog", fs, err)
	}
	if !strings.Contains(err.Error(), "unable to read 0123456789") {
		t.Errorf("error lacks git's message: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "gitleaks.json")); !os.IsNotExist(err) {
		t.Errorf("partial report left behind: %v", err)
	}

	// The same stub without the error lines is a clean scan.
	clean := strings.Replace(script, "echo '11:45PM ERR [git] fatal: unable to read 0123456789012345678901234567890123456789' >&2\n", "", 1)
	clean = strings.Replace(clean, "echo '11:45PM ERR error=\"stderr is not empty\"' >&2\n", "", 1)
	if err := os.WriteFile(stub, []byte(clean), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := Gitleaks(context.Background(), stub, dir, dir, nil); err != nil || len(fs) != 0 {
		t.Fatalf("clean run: findings %v, err %v", fs, err)
	}
}

// With the real gitleaks: a repo that lost one blob is reported as a failed
// scan, and the same repo intact gives its finding.
func TestGitleaksRealMissingBlob(t *testing.T) {
	bin, err := Find("gitleaks", "MUNCHER_GITLEAKS")
	if err != nil {
		t.Skip("gitleaks not installed")
	}
	repo := filepath.Join(t.TempDir(), "r")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(gitEnv(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	git("init", "-q", "-b", "main")
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-q", "-m", name)
	}
	write("a.txt", "one\n")
	write("b.txt", "two\n")
	// A synthetic key in the AWS format, not a real credential.
	write("k.txt", "aws_key = \"AKIAQWERTYUIOPASDFGH\"\n")
	work := t.TempDir()
	fs, err := Gitleaks(context.Background(), bin, repo, work, nil)
	if err != nil || len(fs) != 1 {
		t.Fatalf("intact repo: %d findings, err %v", len(fs), err)
	}
	blob := git("rev-parse", "HEAD~1:b.txt")
	if err := os.Remove(filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	fs, err = Gitleaks(context.Background(), bin, repo, work, nil)
	if !errors.Is(err, ErrGitLog) || fs != nil {
		t.Fatalf("repo with a missing blob: %d findings, err %v, want ErrGitLog", len(fs), err)
	}
}
