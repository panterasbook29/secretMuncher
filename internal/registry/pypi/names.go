package pypi

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// maxNameLen bounds project and user names. PyPI states no limit. Real names
// are far shorter, and a longer one is refused rather than sent.
const maxNameLen = 214

var (
	// validProject is the PEP 508 name rule.
	validProject = regexp.MustCompile(`^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$`)
	separators   = regexp.MustCompile(`[-_.]+`)
	validUser    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	validVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+!_-]*$`)
)

// Normalize is the PEP 503 normalized form: lower case, every run of "-", "_"
// and "." turned into one "-". It is the pypi repo key.
func Normalize(name string) string {
	return strings.ToLower(separators.ReplaceAllString(name, "-"))
}

// ValidName checks a project name before it goes into a URL path.
func ValidName(name string) error {
	if len(name) > maxNameLen || !validProject.MatchString(name) {
		return invalid("project", name)
	}
	return nil
}

// ValidUser checks a PyPI username before it goes into an XML-RPC call.
func ValidUser(user string) error {
	if len(user) > 100 || !validUser.MatchString(user) {
		return invalid("user", user)
	}
	return nil
}

// ValidVersion checks a version for the release path. PEP 440 plus legacy
// versions use only these characters.
func ValidVersion(v string) error {
	if len(v) > 128 || !validVersion.MatchString(v) {
		return invalid("version", v)
	}
	return nil
}

func invalid(what, s string) error {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return fmt.Errorf("pypi: %w: %s %q", registry.ErrInvalidName, what, s)
}

// sdistExts are the archive suffixes sdists have used, longest first.
var sdistExts = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.Z", ".tgz", ".tbz", ".zip", ".tar"}

// FileVersion reads the version out of a distribution filename, "" when it
// cannot. Wheels and eggs escape "-" in the name, so the version is the
// second "-" field. An sdist name may contain "-", so the split point is the
// one whose prefix normalizes to the project name.
func FileVersion(project, filename string) string {
	norm := Normalize(project)
	for _, ext := range []string{".whl", ".egg"} {
		if base, ok := strings.CutSuffix(filename, ext); ok {
			f := strings.Split(base, "-")
			if len(f) >= 2 && Normalize(f[0]) == norm {
				return f[1]
			}
			return ""
		}
	}
	base := ""
	for _, ext := range sdistExts {
		if b, ok := strings.CutSuffix(filename, ext); ok {
			base = b
			break
		}
	}
	for i := 0; i < len(base); i++ {
		if base[i] == '-' && Normalize(base[:i]) == norm {
			return base[i+1:]
		}
	}
	return ""
}
