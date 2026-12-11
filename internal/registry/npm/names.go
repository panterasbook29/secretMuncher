package npm

import (
	"fmt"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// maxNameLen is npm's limit on a package name, scope included.
const maxNameLen = 214

// ValidName checks a package name before it goes into a URL path. Names keep
// their case: legacy packages such as "Express" differ from "express". The
// character set is the URL-safe subset npm allows, which leaves no way to
// smuggle "/", "%" or ".." into the path.
func ValidName(name string) error {
	if len(name) == 0 || len(name) > maxNameLen {
		return invalid("package", name)
	}
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, found := strings.Cut(rest, "/")
		if !found || ValidScope(scope) != nil || !validPart(pkg) {
			return invalid("package", name)
		}
		return nil
	}
	if !validPart(name) {
		return invalid("package", name)
	}
	return nil
}

// ValidScope checks a scope or org name, without the "@".
func ValidScope(s string) error {
	if !validPart(s) {
		return invalid("scope", s)
	}
	return nil
}

// ValidUser checks an npm username.
func ValidUser(s string) error {
	if !validPart(s) {
		return invalid("user", s)
	}
	return nil
}

// ValidVersion checks a version or dist-tag for the version document path.
func ValidVersion(v string) error {
	if len(v) == 0 || len(v) > 256 || v == "." || v == ".." {
		return invalid("version", v)
	}
	for i := 0; i < len(v); i++ {
		if !isNameByte(v[i]) && v[i] != '+' {
			return invalid("version", v)
		}
	}
	return nil
}

// validPart is one path segment: npm's URL-safe characters, not starting with
// "." or "_" (npm refuses those), so "." and ".." are out too.
func validPart(s string) bool {
	if len(s) == 0 || len(s) > maxNameLen || s[0] == '.' || s[0] == '_' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isNameByte(s[i]) {
			return false
		}
	}
	return true
}

func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

// PackagePath is the registry path of a package: "/name", or "/@scope%2fname"
// for scoped names, the form the registry documents.
func PackagePath(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, _ := strings.Cut(rest, "/")
		return "/@" + scope + "%2f" + pkg, nil
	}
	return "/" + name, nil
}

// invalid quotes at most 64 bytes of the rejected value.
func invalid(what, s string) error {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return fmt.Errorf("npm: %w: %s %q", registry.ErrInvalidName, what, s)
}
