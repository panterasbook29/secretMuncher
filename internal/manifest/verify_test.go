package manifest

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Regression tests added by the L3 verification.

// TestTemplatedTagKeepsRepository: a tag or digest written as a template
// ("app:${{ github.sha }}") is the common way to tag a published image. The
// repository and its registry are still known and must not be lost with the
// tag. A template in the host or path still rejects the whole reference.
func TestTemplatedTagKeepsRepository(t *testing.T) {
	cases := []struct {
		in   string
		want Ref
		ok   bool
	}{
		{"ghcr.io/pyorg/app:${{ github.sha }}", Ref{Host: "ghcr.io", Path: "pyorg/app"}, true},
		{"pyorg/app:$VERSION", Ref{Host: "docker.io", Path: "pyorg/app"}, true},
		{"python:${PY}-slim", Ref{Host: "docker.io", Path: "library/python", Official: true}, true},
		{"pyorg.azurecr.io/app@${DIGEST}", Ref{Host: "pyorg.azurecr.io", Path: "app"}, true},
		{"reg.kernel.org:5000/app:%TAG%", Ref{Host: "reg.kernel.org:5000", Path: "app"}, true},
		{"ghcr.io/${{ github.repository }}:latest", Ref{}, false},
		{"ghcr.io/pyorg/${{ env.NAME }}", Ref{}, false},
		{"registry:${PORT}/app", Ref{}, false},
		{"${{ steps.meta.outputs.tags }}", Ref{}, false},
		{"$IMAGE:$TAG", Ref{}, false},
	}
	for _, c := range cases {
		got, ok := parseRef(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("parseRef(%q) = %+v,%v want %+v,%v", c.in, got, ok, c.want, c.ok)
		}
	}

	wf := `jobs:
  release:
    steps:
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: |
            pyorg.azurecr.io/api:${{ github.sha }}
      - run: docker push ghcr.io/pyorg/cli:${{ github.ref_name }}
`
	r := Parse(".github/workflows/release.yml", []byte(wf))
	var got []string
	for _, i := range r.Images {
		got = append(got, i.Field+" "+i.String())
	}
	want := []string{"push ghcr.io/pyorg/cli", "build-push pyorg.azurecr.io/api"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("images = %q, want %q", got, want)
	}
	if len(r.PrivateRegistries) != 1 || r.PrivateRegistries[0].Host != "pyorg.azurecr.io" {
		t.Errorf("registries = %+v", r.PrivateRegistries)
	}

	r = Parse("Dockerfile", []byte("ARG PY=3.12\nFROM python:${PY}-slim\n"))
	if len(r.Images) != 1 || r.Images[0].Path != "library/python" || !r.Images[0].Official {
		t.Errorf("FROM with templated tag: %+v", r.Images)
	}
}

// TestPushOfVariableImageIsPublishEvidence: GitLab CI pushes
// "$CI_REGISTRY_IMAGE". The image is unknown, but the file still publishes.
func TestPushOfVariableImageIsPublishEvidence(t *testing.T) {
	r := Parse(".gitlab-ci.yml", []byte("build:\n  script:\n    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA\n"))
	if len(r.Images) != 0 || !reflect.DeepEqual(r.Publishes, []string{"docker"}) {
		t.Errorf("variable push: %+v", r)
	}
	r = Parse(".gitlab-ci.yml", []byte("help:\n  script:\n    - docker push --help\n"))
	if len(r.Publishes) != 0 {
		t.Errorf("a flag is not an image: %+v", r)
	}
}

// TestBuildxPush reads "docker buildx build --push -t <image>", also when the
// command is continued over several lines.
func TestBuildxPush(t *testing.T) {
	wf := `jobs:
  release:
    steps:
      - run: |
          docker buildx build \
            --platform linux/amd64,linux/arm64 \
            --push \
            -t ghcr.io/pyorg/cli:1.0 \
            --tag=pyorg.azurecr.io/cli \
            .
      - run: docker build -t pyorg/local-only:dev .
`
	r := Parse(".github/workflows/release.yml", []byte(wf))
	var got []string
	for _, i := range r.Images {
		got = append(got, i.Field+" "+i.String())
	}
	want := []string{"build-push ghcr.io/pyorg/cli:1.0", "build-push pyorg.azurecr.io/cli"}
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(r.Publishes, []string{"docker"}) {
		t.Errorf("images = %q publishes = %v", got, r.Publishes)
	}
}

// TestPyprojectAuthorsArrayOfTables: PEP 621 authors may also be written as
// [[project.authors]] tables.
func TestPyprojectAuthorsArrayOfTables(t *testing.T) {
	data := "[project]\nname = \"widget\"\n\n[[project.authors]]\nname = \"Ada Lovelace\"\nemail = \"ada@python.org\"\n\n" +
		"[[project.maintainers]]\nemail = \"grace@kernel.org\"\n"
	r := Parse("pyproject.toml", []byte(data))
	want := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Field: "authors"},
		{Addr: "grace@kernel.org", Field: "maintainers"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people = %+v", r.People)
	}
}

// TestDockerfileVariantNames follows SPEC 5.1 "Dockerfile*" without reading
// code files named after Dockerfiles.
func TestDockerfileVariantNames(t *testing.T) {
	for p, want := range map[string]string{
		"Dockerfile-dev":            KindDockerfile,
		"deploy/Dockerfile_prod":    KindDockerfile,
		"Containerfile-ubi":         KindDockerfile,
		"pkg/dockerfile_test.go":    "",
		"tools/dockerfile-gen.py":   "",
		"builder/dockerfile.go":     "",
		"Dockerfile-":               "",
		"scripts/Dockerfile.sh":     "",
		"Dockerfiles/README.md":     "",
		"docker/Dockerfile.release": KindDockerfile,
	} {
		if got := Kind(p); got != want {
			t.Errorf("Kind(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestMailmapDropsBots: a .mailmap entry for a CI identity names no one,
// as in every other people source.
func TestMailmapDropsBots(t *testing.T) {
	data := "GitHub Actions <actions@github.com>\nRelease Bot <release-bot@kernel.org>\n" +
		"Ada Lovelace <ada@python.org> <1+ada@users.noreply.github.com>\n"
	if got := addrs(Parse(".mailmap", []byte(data)).People); !reflect.DeepEqual(got, []string{"ada@python.org"}) {
		t.Errorf("people = %v", got)
	}
}

// TestLinearTimeOnHostileInput: each input made the reader quadratic before
// (repeated string appends, or a rescan of the whole file per line). They
// took 2 to 7 seconds and up to 11 GB of allocations at MaxBytes.
func TestLinearTimeOnHostileInput(t *testing.T) {
	cfg := "[metadata]\nauthor_email = a\n" + strings.Repeat(" x\n", MaxBytes/3-20)
	inputs := []struct{ path, data string }{
		{"Dockerfile", strings.Repeat("\\\n", MaxBytes/2-1)},
		{".github/workflows/a.yml", strings.Repeat("a \\\n", MaxBytes/4-1)},
		{".github/workflows/a.yml", strings.Repeat("uses: a/b@v\n", MaxBytes/12)},
		{".github/workflows/a.yml", strings.Repeat("  uses: docker/build-push-action@v\n  x: 1\n", MaxBytes/45)},
		{"setup.cfg", cfg},
	}
	limit := 2 * time.Second
	if raceEnabled {
		limit = 20 * time.Second
	}
	for _, in := range inputs {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		Parse(in.path, []byte(in.data))
		d := time.Since(start)
		runtime.ReadMemStats(&after)
		if d > limit {
			t.Errorf("%s: %d bytes took %v", in.path, len(in.data), d)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; !raceEnabled && alloc > 64<<20 {
			t.Errorf("%s: %d bytes allocated %d MB", in.path, len(in.data), alloc>>20)
		}
	}
}
