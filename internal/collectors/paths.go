package collectors

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/panterasbook29/secretMuncher/internal/engine"
)

// ErrUnsafeKey means a platform or repo key cannot be turned into a path
// inside the run directory. Keys can come from untrusted servers (self-hosted
// project names, Jenkins jobs), and the mirror directory is later deleted or
// replaced, so such a key is skipped with a gap, never followed.
var ErrUnsafeKey = errors.New("unsafe repository key")

// maxNameBytes keeps every path component under the 255-byte file name limit.
const maxNameBytes = 255

// MirrorPath is where a repo's git object store (real or synthetic) lives:
// <run>/git/<platform dir>/<key>.git.
func MirrorPath(env *engine.Env, platform, key string) (string, error) {
	return storePath(env, "git", platform, key)
}

// ViewPath is where a G10 view of a repo lives: <run>/views/<platform dir>/<key>.git.
func ViewPath(env *engine.Env, platform, key string) (string, error) {
	return storePath(env, "views", platform, key)
}

func storePath(env *engine.Env, area, platform, key string) (string, error) {
	base, err := filepath.Abs(filepath.Join(env.Run.Path, area))
	if err != nil {
		return "", fmt.Errorf("run directory: %w", err)
	}
	return keyPath(base, platform, key)
}

// keyPath maps (platform, key) to base/<platform dir>/<key>.git. A ':' maps
// to '_' (selfhosted:gitlab, host:port). A key that is not lower case gets
// "~" and 8 hex digits of its SHA-1 after lower-casing, so keys that differ
// only in case never share a directory, while today's lower-case keys keep
// their old paths.
func keyPath(base, platform, key string) (string, error) {
	pdir := strings.ReplaceAll(platform, ":", "_")
	if err := checkComponent(pdir); err != nil || strings.Contains(pdir, "/") {
		return "", fmt.Errorf("%w: platform %q", ErrUnsafeKey, platform)
	}
	if key == "" || !utf8.ValidString(key) || strings.HasPrefix(key, "/") || strings.Contains(key, `\`) {
		return "", fmt.Errorf("%w: %q", ErrUnsafeKey, clipKey(key))
	}
	name := strings.ReplaceAll(strings.ToLower(key), ":", "_")
	if lk := strings.ToLower(key); lk != key {
		sum := sha1.Sum([]byte(key))
		name += "~" + hex.EncodeToString(sum[:4])
	}
	parts := strings.Split(name, "/")
	for i, p := range parts {
		if err := checkComponent(p); err != nil {
			return "", fmt.Errorf("%w: %q: %v", ErrUnsafeKey, clipKey(key), err)
		}
		// A directory named *.git would sit inside another repo's mirror
		// (a.git/objects.git).
		if i < len(parts)-1 && strings.HasSuffix(p, ".git") {
			return "", fmt.Errorf("%w: %q: a directory ending in .git", ErrUnsafeKey, clipKey(key))
		}
	}
	if len(parts[len(parts)-1])+len(".git") > maxNameBytes {
		return "", fmt.Errorf("%w: %q: name too long", ErrUnsafeKey, clipKey(key))
	}
	p := filepath.Join(base, pdir, filepath.FromSlash(name)+".git")
	if rel, err := filepath.Rel(base, p); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q leaves the run directory", ErrUnsafeKey, clipKey(key))
	}
	return p, nil
}

// checkComponent rejects one path component that is empty, made only of
// dots, too long, not UTF-8, or holds a control character.
func checkComponent(p string) error {
	switch {
	case p == "":
		return errors.New("empty path component")
	case strings.Trim(p, ".") == "":
		return errors.New("dot path component")
	case len(p) > maxNameBytes:
		return errors.New("path component too long")
	case !utf8.ValidString(p):
		return errors.New("not UTF-8")
	}
	for _, r := range p {
		if unicode.IsControl(r) || r == 0 {
			return errors.New("control character")
		}
	}
	return nil
}

// clipKey bounds a hostile key quoted in an error or gap.
func clipKey(k string) string {
	if len(k) > 80 {
		return k[:80] + "..."
	}
	return k
}

// removeMirror deletes a mirror directory. It refuses anything that does not
// look like one: a relative or unclean path, a name without the .git suffix
// MirrorPath gives, or a symlink, so a bad path never becomes RemoveAll("/").
func removeMirror(dst string) error {
	if !filepath.IsAbs(dst) || filepath.Clean(dst) != dst || !strings.HasSuffix(dst, ".git") || filepath.Dir(dst) == dst {
		return fmt.Errorf("refusing to remove %q: not a mirror path", dst)
	}
	fi, err := os.Lstat(dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing to remove %q: not a directory", dst)
	}
	return os.RemoveAll(dst)
}

// dirKB measures a directory's size on disk in KB (apparent sizes, no
// symlinks followed).
func dirKB(dir string) float64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return float64(n) / 1024
}
