// Package scan runs secret scanners over git mirrors as subprocesses, with all
// network verification turned off, and normalizes their output.
//
// gitleaks and TruffleHog run as separate processes: TruffleHog is AGPL and is
// never linked, and running gitleaks the same way keeps its default rules loaded
// exactly as upstream ships them (a detector built from the embedded
// config silently drops custom rules).
package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Finding is one secret location, scanner independent.
type Finding struct {
	Scanner string
	Rule    string
	Secret  string
	File    string
	Commit  string
	Author  string
	Email   string
	Date    string
	Line    int
	Match   string
	Decoder string // TruffleHog: PLAIN, BASE64, UTF16, ESCAPED_UNICODE
	RawV2   string // TruffleHog: detector-specific full value (e.g. SQLServer password)
	// Meta holds scanner details that have no field of their own (Kingfisher's
	// original rule id, archive member, unreferenced blob id, date precision).
	// It is nil for gitleaks and TruffleHog.
	Meta map[string]string
}

// Hash is the dedupe key of a secret value.
func Hash(secret string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(secret)))
	return hex.EncodeToString(h[:])
}

// Redact shows enough of a secret to recognize it in a report.
func Redact(secret string) string {
	r := []rune(strings.TrimSpace(secret))
	if len(r) <= 8 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4]) + "…" + fmt.Sprintf("(%d chars)", len(r))
}

// ErrNoBinary means the scanner is not installed.
var ErrNoBinary = errors.New("scanner binary not found")

// Find locates a scanner binary: an explicit env var, then PATH, then ~/go/bin.
func Find(name, envVar string) (string, error) {
	if p := os.Getenv(envVar); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, "go", "bin", name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: %s (set %s or put it on PATH)", ErrNoBinary, name, envVar)
}

// gitEnv keeps scanners' own git calls away from user config, hooks and prompts.
func gitEnv() []string {
	return append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_NO_LAZY_FETCH=1",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.hooksPath", "GIT_CONFIG_VALUE_0=/dev/null")
}

// errTimedOut marks a run that was stopped by its deadline or by ctx.
var errTimedOut = errors.New("timed out")

func run(ctx context.Context, timeout time.Duration, bin string, args ...string) ([]byte, error) {
	out, _, err := runCode(ctx, timeout, gitEnv(), bin, args...)
	return out, err
}

// runCode runs a scanner like run, but with an explicit environment, and also
// returns the exit code so a caller can tell a "findings" exit from a failure.
// The code is -1 when the process did not exit by itself (not started, killed,
// timed out). Any nonzero exit still comes with an error carrying the tail of
// stderr.
func runCode(ctx context.Context, timeout time.Duration, env []string, bin string, args ...string) ([]byte, int, error) {
	out, _, code, err := runFull(ctx, timeout, env, bin, args...)
	return out, code, err
}

// runFull is runCode that also returns what the process wrote to stderr on a
// clean exit: some scanners report a failed step there and still exit 0.
func runFull(ctx context.Context, timeout time.Duration, env []string, bin string, args ...string) ([]byte, []byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	// Own process group, killed whole on timeout: gitleaks' git log and
	// TruffleHog's clone are children that would otherwise outlive it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() != nil {
		return stdout.Bytes(), stderr.Bytes(), -1, fmt.Errorf("%s %w after %s", filepath.Base(bin), errTimedOut, timeout)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return stdout.Bytes(), stderr.Bytes(), code, fmt.Errorf("%s: %v: %s", filepath.Base(bin), err, msg)
	}
	return stdout.Bytes(), stderr.Bytes(), code, nil
}

// ErrGitLog marks a gitleaks run whose git log failed. gitleaks then exits 0
// with an empty or partial report, which must never be read as a clean repo.
var ErrGitLog = errors.New("gitleaks could not read the git history")

var reANSI = regexp.MustCompile("\\x1b\\[[0-9;]*m")

// gitleaksGitError returns git's message when gitleaks reported that its git
// log wrote an error (a missing or corrupt object, a bad option), "" for a
// clean run. gitleaks marks that with error="stderr is not empty" after the
// [git] line. Warnings it scans past (rename limits, auto-packing) never get
// that mark.
func gitleaksGitError(stderr []byte) string {
	var gitLine string
	failed := false
	for _, l := range strings.Split(reANSI.ReplaceAllString(string(stderr), ""), "\n") {
		if _, msg, ok := strings.Cut(l, "[git] "); ok {
			msg = strings.TrimSpace(msg)
			if gitLine == "" {
				gitLine = msg
			}
			if strings.HasPrefix(msg, "fatal:") || strings.HasPrefix(msg, "error:") {
				gitLine, failed = msg, true
			}
		}
		if strings.Contains(l, "stderr is not empty") {
			failed = true
		}
	}
	if !failed {
		return ""
	}
	if gitLine == "" {
		gitLine = "git log wrote to stderr"
	}
	if len(gitLine) > 200 {
		gitLine = gitLine[:200]
	}
	return gitLine
}

// reSafeAuthor accepts plain email addresses only (no spaces, no leading dash).
var reSafeAuthor = regexp.MustCompile(`^[A-Za-z0-9._%+'][A-Za-z0-9._%+'-]*@[A-Za-z0-9.-]+$`)

// Timeout bounds one scanner run on one repo.
var Timeout = 30 * time.Minute

// Gitleaks scans every ref of a git repo (bare mirrors included). With authors
// set, only commits by those exact addresses are read.
func Gitleaks(ctx context.Context, bin, repo, workDir string, authors []string) ([]Finding, error) {
	report := filepath.Join(workDir, "gitleaks.json")
	_ = os.Remove(report)
	logOpts := "--all"
	if len(authors) > 0 {
		// gitleaks splits log-opts on spaces, so values must be single safe tokens.
		logOpts += " --fixed-strings --regexp-ignore-case"
		n := 0
		for _, a := range authors {
			if !reSafeAuthor.MatchString(a) {
				continue
			}
			logOpts += " --author=" + a
			n++
		}
		if n == 0 {
			return nil, nil // nothing in scope to scan
		}
	}
	_, stderr, _, err := runFull(ctx, Timeout, gitEnv(), bin, "git", "--no-banner", "--no-color", "--log-level", "error",
		"--report-format", "json", "--report-path", report, "--exit-code", "0",
		"--log-opts", logOpts, repo)
	if err != nil {
		return nil, err
	}
	if msg := gitleaksGitError(stderr); msg != "" {
		_ = os.Remove(report) // partial, and it holds raw secrets
		return nil, fmt.Errorf("%w: %s", ErrGitLog, msg)
	}
	b, err := os.ReadFile(report)
	_ = os.Remove(report) // holds raw secrets; they belong in run.db only
	if err != nil {
		return nil, err
	}
	return ParseGitleaks(b)
}

// ParseGitleaks reads a gitleaks JSON report.
func ParseGitleaks(b []byte) ([]Finding, error) {
	var rs []struct {
		RuleID    string
		Secret    string
		Match     string
		File      string
		Commit    string
		Author    string
		Email     string
		Date      string
		StartLine int
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, fmt.Errorf("gitleaks report: %w", err)
	}
	out := make([]Finding, 0, len(rs))
	for _, r := range rs {
		if r.RuleID == "hashicorp-tf-password" {
			r.Secret = unquote(r.Secret) // the rule's secret group keeps the HCL quotes
		}
		if strings.TrimSpace(r.Secret) == "" {
			continue
		}
		out = append(out, Finding{Scanner: "gitleaks", Rule: r.RuleID, Secret: r.Secret, File: r.File, Commit: r.Commit,
			Author: r.Author, Email: strings.ToLower(r.Email), Date: r.Date, Line: r.StartLine, Match: clip(r.Match)})
	}
	return out, nil
}

// Unquote strips one pair of matching surrounding quotes.
func Unquote(s string) string { return unquote(s) }

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// Trufflehog scans a local git repo without verifying anything.
func Trufflehog(ctx context.Context, bin, repo string) ([]Finding, error) {
	abs, err := filepath.Abs(repo)
	if err != nil {
		return nil, err
	}
	// --bare: the mirrors have no work tree. TruffleHog clones the repo first, so
	// callers alias non-branch refs (PR heads, recovered commits) as branches.
	out, err := run(ctx, Timeout, bin, "git", "file://"+abs, "--bare", "--no-verification", "--json", "--no-update", "--log-level=-1")
	if err != nil {
		return nil, err
	}
	return ParseTrufflehog(out)
}

// ParseTrufflehog reads TruffleHog JSON lines.
func ParseTrufflehog(b []byte) ([]Finding, error) {
	var out []Finding
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var r struct {
			DetectorName   string
			DecoderName    string
			Raw            string
			RawV2          string
			SourceMetadata struct {
				Data struct {
					Git struct {
						Commit    string `json:"commit"`
						File      string `json:"file"`
						Email     string `json:"email"`
						Timestamp string `json:"timestamp"`
						Line      int    `json:"line"`
					} `json:"Git"`
				} `json:"Data"`
			}
		}
		if err := json.Unmarshal(line, &r); err != nil {
			continue // progress or log line
		}
		secret := r.Raw
		if secret == "" {
			secret = r.RawV2
		}
		if r.DetectorName == "" || strings.TrimSpace(secret) == "" {
			continue
		}
		g := r.SourceMetadata.Data.Git
		name, email := splitAuthor(g.Email)
		out = append(out, Finding{Scanner: "trufflehog", Rule: r.DetectorName, Secret: secret, File: g.File, Commit: g.Commit,
			Author: name, Email: email, Date: g.Timestamp, Line: g.Line, Decoder: r.DecoderName, RawV2: r.RawV2})
	}
	return out, sc.Err()
}

// splitAuthor splits TruffleHog's "Name <email>" author field.
func splitAuthor(s string) (string, string) {
	if i := strings.LastIndex(s, "<"); i >= 0 && strings.HasSuffix(s, ">") {
		return strings.TrimSpace(s[:i]), strings.ToLower(s[i+1 : len(s)-1])
	}
	return "", strings.ToLower(strings.TrimSpace(s))
}

func clip(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
