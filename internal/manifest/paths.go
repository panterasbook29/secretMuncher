package manifest

import "strings"

// Kinds of manifest, as Kind returns them.
const (
	KindPackageJSON = "package.json"
	KindNpmrc       = ".npmrc"
	KindPyproject   = "pyproject.toml"
	KindSetupPy     = "setup.py"
	KindSetupCfg    = "setup.cfg"
	KindDockerfile  = "dockerfile"
	KindWorkflow    = "github-workflow"
	KindGitLabCI    = "gitlab-ci"
	KindCodeowners  = "codeowners"
	KindPeople      = "people-list" // AUTHORS, CONTRIBUTORS, MAINTAINERS
	KindMailmap     = "mailmap"
)

// vendoredDirs are directory names whose content belongs to someone else
// (dependencies, build output) or is test data.
var vendoredDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "jspm_packages": true, "vendor": true, "vendors": true,
	"third_party": true, "third-party": true, "thirdparty": true, "3rdparty": true, "external": true,
	"site-packages": true, "dist-packages": true, ".venv": true, "venv": true, ".tox": true, ".nox": true,
	"dist": true, ".yarn": true, ".pnpm-store": true, "pods": true,
	"fixtures": true, "__fixtures__": true, "test-fixtures": true, "testdata": true, "__mocks__": true,
	"__snapshots__": true,
}

// IsManifest reports whether a repository path is a manifest worth reading:
// a known format outside any vendored tree.
func IsManifest(path string) bool {
	return Kind(path) != "" && !vendored(path)
}

// Kind returns the manifest format of a repository path, or "" for any
// other file. It ignores vendoring (see IsManifest).
func Kind(path string) string {
	dir, base := splitPath(path)
	lower := strings.ToLower(base)
	switch {
	case base == "package.json":
		return KindPackageJSON
	case base == ".npmrc":
		return KindNpmrc
	case base == "pyproject.toml":
		return KindPyproject
	case base == "setup.py":
		return KindSetupPy
	case base == "setup.cfg":
		return KindSetupCfg
	case isDockerfile(lower):
		return KindDockerfile
	case dir == ".github/workflows" && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")):
		return KindWorkflow
	case dir == "" && base == ".gitlab-ci.yml":
		return KindGitLabCI
	case base == "CODEOWNERS" && (dir == "" || dir == ".github" || dir == "docs" || dir == ".gitlab"):
		return KindCodeowners
	case dir == "" && base == ".mailmap":
		return KindMailmap
	case peopleField(path) != "":
		return KindPeople
	}
	return ""
}

// notDockerfileExts are suffixes of files named after a Dockerfile that are
// documentation or tooling config ("Dockerfile.md", "Dockerfile.json"), whose
// FROM lines are prose or examples.
var notDockerfileExts = []string{".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".json", ".yml", ".yaml",
	".toml", ".lock", ".orig", ".rej", ".bak", ".swp", ".dockerignore", ".go", ".py", ".js", ".ts", ".sh", ".rb",
	".java", ".rs"}

func isDockerfile(lower string) bool {
	for _, e := range notDockerfileExts {
		if strings.HasSuffix(lower, e) {
			return false
		}
	}
	for _, n := range []string{"dockerfile", "containerfile"} {
		if lower == n || strings.HasPrefix(lower, n+".") {
			return true
		}
		// "Dockerfile-dev", "Dockerfile_prod". A dot after the variant means a
		// code or data file ("dockerfile_test.go", "dockerfile-gen.py").
		if rest, ok := strings.CutPrefix(lower, n); ok && len(rest) > 1 && (rest[0] == '-' || rest[0] == '_') &&
			!strings.Contains(rest, ".") {
			return true
		}
	}
	return strings.HasSuffix(lower, ".dockerfile") || strings.HasSuffix(lower, ".containerfile")
}

// peopleField returns "authors", "contributors" or "maintainers" for an
// AUTHORS-style file (any case, no extension or a text extension).
func peopleField(path string) string {
	_, base := splitPath(path)
	lower := strings.ToLower(base)
	stem, ext, _ := strings.Cut(lower, ".")
	switch ext {
	case "", "md", "txt", "rst", "markdown":
	default:
		return ""
	}
	switch stem {
	case "authors", "contributors", "maintainers":
		return stem
	}
	return ""
}

// splitPath normalizes separators and returns the directory (without a
// trailing slash) and the base name.
func splitPath(path string) (dir, base string) {
	p := strings.TrimLeft(strings.ReplaceAll(path, `\`, "/"), "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimLeft(p[2:], "/")
	}
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

// vendored reports a path inside a dependency, build-output or fixture
// directory, or under a templated directory name ("{{cookiecutter.slug}}").
// Either separator is accepted, at any depth.
func vendored(path string) bool {
	dir, _ := splitPath(path)
	if dir == "" {
		return false
	}
	for _, c := range strings.Split(dir, "/") {
		if vendoredDirs[strings.ToLower(c)] || isTemplate(c) {
			return true
		}
	}
	return false
}
