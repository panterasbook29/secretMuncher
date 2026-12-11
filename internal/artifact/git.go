package artifact

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// gitConfig is passed on every git command line. No user or system config
// is read (see gitEnv), so these are the only settings in force.
var gitConfig = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "protocol.allow=never",
	"-c", "credential.helper=",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"-c", "core.fsyncMethod=batch",
}

// gitEnv is the whole environment git runs with. Nothing is inherited but
// PATH: no GIT_* variable (GIT_CONFIG_COUNT, GIT_ALTERNATE_OBJECT_DIRECTORIES,
// GIT_DEFAULT_HASH, ...) of the user's shell can change what git does here,
// and HOME points nowhere, so no ~/.gitconfig or ~/.config/git file is read.
func gitEnv(dir string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.DevNull,
		"LC_ALL=C",
		"GIT_DIR=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=true",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
	}
}

// git runs one git command on the bare repo dir.
func git(ctx context.Context, dir string, stdin io.Reader, stdout io.Writer, args ...string) error {
	cmd := gitCmd(ctx, dir, args)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return gitErr(args, err, &stderr)
	}
	return nil
}

// gitStream runs git with gen writing its stdin while it runs, so a large
// fast-import stream is never held in memory twice. If gen fails, stdin is
// closed early and git sees a truncated stream (fast-import --done then
// refuses to update any ref).
func gitStream(ctx context.Context, dir string, gen func(io.Writer) error, stdout io.Writer, args ...string) error {
	cmd := gitCmd(ctx, dir, args)
	cmd.Stdout = stdout
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("git %s: %w", args[0], err)
	}
	if err := cmd.Start(); err != nil {
		return gitErr(args, err, &stderr)
	}
	genErr := gen(in)
	in.Close()
	if err := cmd.Wait(); err != nil {
		return gitErr(args, err, &stderr)
	}
	if genErr != nil {
		return fmt.Errorf("git %s: writing input: %w", args[0], genErr)
	}
	return nil
}

func gitCmd(ctx context.Context, dir string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append(append([]string(nil), gitConfig...), args...)...)
	cmd.Dir = dir
	cmd.Env = gitEnv(dir)
	return cmd
}

// gitErr keeps the first line of stderr only: fast-import quotes the
// offending input line on failure, and that may hold artifact content.
func gitErr(args []string, err error, stderr *bytes.Buffer) error {
	msg, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return fmt.Errorf("git %s: %w: %s", args[0], err, printable(msg))
}

// checkDst cleans dst and refuses names that cannot be a repo directory of
// their own (the caller has already confined dst under the run with
// MirrorPath).
func checkDst(dst string) (string, error) {
	if dst == "" {
		return "", errors.New("artifact: empty destination")
	}
	dst = filepath.Clean(dst)
	if b := filepath.Base(dst); b == "." || b == ".." || b == string(filepath.Separator) {
		return "", fmt.Errorf("artifact: unusable destination %q", dst)
	}
	return dst, nil
}

// stageDir creates the private sibling a repo is built in before it is
// renamed over dst.
func stageDir(dst string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return "", fmt.Errorf("artifact: %w", err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".build-")
	if err != nil {
		return "", fmt.Errorf("artifact: %w", err)
	}
	return tmp, nil
}

// swap puts the finished repo tmp at dst. The old repo is moved aside first
// and deleted last: a crash in between leaves it at ".<name>.old-N", which
// recoverLeftovers puts back, so dst is always either absent, the old repo
// or the new one, and never a mix.
func swap(tmp, dst string) error {
	if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
		if err := os.Rename(tmp, dst); err != nil {
			return fmt.Errorf("artifact: %w", err)
		}
		return nil
	}
	old, err := os.MkdirTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".old-")
	if err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	if err := os.Remove(old); err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	if err := os.Rename(dst, old); err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(old, dst)
		return fmt.Errorf("artifact: %w", err)
	}
	// The new repo is in place, so the call succeeded. An error here would
	// make the caller believe the old ids still hold. A leftover is removed
	// by the next recoverLeftovers, because dst exists.
	_ = os.RemoveAll(old)
	return nil
}

// recoverLeftovers cleans what a crash left next to dst: unfinished builds
// are deleted, and a replaced repo is put back when dst is missing (the run
// database still describes it). Only names this package makes are matched.
func recoverLeftovers(dst string) error {
	dir, base := filepath.Dir(dst), filepath.Base(dst)
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	re := regexp.MustCompile(`^\.` + regexp.QuoteMeta(base) + `\.(build|old)-[0-9]+$`)
	var olds []string
	for _, e := range ents {
		m := re.FindStringSubmatch(e.Name())
		switch {
		case m == nil:
		case m[1] == "build":
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("artifact: %w", err)
			}
		default:
			olds = append(olds, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(olds)
	if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) && len(olds) > 0 {
		if err := os.Rename(olds[0], dst); err != nil {
			return fmt.Errorf("artifact: %w", err)
		}
		olds = olds[1:]
	}
	for _, o := range olds {
		if err := os.RemoveAll(o); err != nil {
			return fmt.Errorf("artifact: %w", err)
		}
	}
	return nil
}

// copyRepo copies a bare repo for Append. Object files never change once
// written, so they are hard-linked (copied when linking fails). Anything but
// directories and regular files means the repo was not built here.
func copyRepo(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("artifact: %w", err)
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return fmt.Errorf("artifact: %w", err)
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(to, 0o750)
		case !d.Type().IsRegular():
			return fmt.Errorf("%w: unexpected file %s in %s", ErrRebuild, rel, src)
		}
		if strings.HasPrefix(rel, "objects"+string(filepath.Separator)) && os.Link(p, to) == nil {
			return nil
		}
		return copyFile(p, to)
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("artifact: %w", err)
	}
	return out.Close()
}
