package manifest

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// checkResult asserts the properties every Result holds, whatever the input:
// bounded lists, clean UTF-8 without control characters, and every value in
// its normalized, validated form.
func checkResult(t *testing.T, r Result) {
	t.Helper()
	for name, n := range map[string]int{"people": len(r.People), "npm": len(r.NPM), "pypi": len(r.PyPI),
		"images": len(r.Images), "registries": len(r.PrivateRegistries)} {
		if n > MaxItems {
			t.Fatalf("%s: %d entries over the cap", name, n)
		}
	}
	clean := func(s string) {
		if !utf8.ValidString(s) {
			t.Fatalf("invalid UTF-8 in output: %q", s)
		}
		for _, c := range s {
			if unicode.IsControl(c) {
				t.Fatalf("control character in output: %q", s)
			}
		}
	}
	for _, p := range r.People {
		clean(p.Name)
		clean(p.Login)
		if (p.Addr == "") == (p.Login == "") {
			t.Fatalf("ident needs exactly one of addr and login: %+v", p)
		}
		if p.Addr != "" {
			if a, ok := normAddr(p.Addr); !ok || a != p.Addr || placeholderAddr(a) || noreplyAddr(a) {
				t.Fatalf("address not normalized or a placeholder: %+v", p)
			}
		}
		if p.Alias != "" && !forgeNoreply(p.Alias) {
			t.Fatalf("alias is not a forge noreply address: %+v", p)
		}
		if p.Login != "" && !reOwner.MatchString("@"+p.Login) {
			t.Fatalf("bad login: %+v", p)
		}
	}
	for _, n := range r.NPM {
		if !validNpmName(n.Name) {
			t.Fatalf("bad npm name: %+v", n)
		}
	}
	for _, n := range r.PyPI {
		if n.Name != pep503(n.Name) || !rePyName.MatchString(n.Name) {
			t.Fatalf("pypi name not normalized: %+v", n)
		}
	}
	for _, i := range r.Images {
		back, ok := parseRef(i.String())
		back.Field = i.Field
		if !ok || back != i {
			t.Fatalf("image does not round-trip: %+v -> %+v", i, back)
		}
	}
	for _, h := range r.PrivateRegistries {
		if got, ok := hostPort(h.Host); !ok || got != h.Host {
			t.Fatalf("bad registry host: %+v", h)
		}
	}
	if r.Private && (len(r.NPM) > 0 || len(r.PyPI) > 0) {
		t.Fatalf("private manifest kept package names: %+v", r)
	}
}

func fuzzFormat(f *testing.F, path string, seeds ...string) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Add([]byte{})
	f.Add([]byte("\ufeff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkResult(t, Parse(path, data))
	})
}

func FuzzPackageJSON(f *testing.F) {
	fuzzFormat(f, "package.json",
		`{"name":"@pyorg/a","private":false,"author":"Ada Lovelace <ada@python.org> (https://python.org)",
		  "contributors":[{"name":"Grace Hopper","email":"grace@kernel.org"},"x <y@kernel.org>"],
		  "maintainers":[{"email":"<alan@kernel.org>"}],"publishConfig":{"registry":"https://npm.kernel.org:8443/"}}`,
		`{"name":"Express","private":"true"}`,
		`[[[[`)
}

func FuzzNpmrc(f *testing.F) {
	seeds := []string{
		"@pyorg:registry=https://npm.pkg.github.com\n//npm.pkg.github.com/:_authToken=ghp_abcdefABCDEF0123456789\n",
		"registry=\"https://u:p@nexus.kernel.org:8081/repository/npm/?t=1\"\r\n; c\r\n//nexus.kernel.org:8081/:_password=cGFzcw==\r\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := Parse(".npmrc", data)
		checkResult(t, r)
		out, _ := json.Marshal(r)
		// No credential value may appear in the result. A value that also
		// occurs in the non-secret text (keys, other values) cannot be told
		// apart, so only values unique to credential lines are checked.
		var public strings.Builder
		var secrets []string
		for _, l := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				public.WriteString(l + "\n")
				continue
			}
			public.WriteString(k + "\n")
			if strings.HasPrefix(strings.TrimSpace(k), "//") {
				secrets = append(secrets, strings.TrimSpace(v))
			} else {
				public.WriteString(v + "\n")
			}
		}
		for _, s := range secrets {
			if len(s) >= 6 && !strings.Contains(public.String(), s) && strings.Contains(string(out), s) {
				t.Fatalf("credential value reached the result: %s", out)
			}
		}
	})
}

func FuzzPyproject(f *testing.F) {
	fuzzFormat(f, "pyproject.toml",
		"[project]\nname = \"Widget_Core\"\nauthors = [{name = \"Ada Lovelace\", email = \"ada@python.org\"}]\n"+
			"classifiers = ['Private :: Do Not Upload']\n[tool.poetry]\nname = 'p'\nauthors = [\"G H <g@kernel.org>\"]\n"+
			"[[tool.poetry.source]]\nurl = \"https://pypi.kernel.org/simple\"\n[tool.uv]\nextra-index-url = [\"https://x.kernel.org\"]\n",
		"x = \"\"\"\n[project]\n\"\"\"\nd = 1979-05-27T07:32:00Z\nt = {a = {b = [1, 2, {c = 'd'}]}}\n",
		"[a.\"b.c\"]\nk = \"\\u00e9\\U0001F600\"\n")
}

func FuzzSetupPy(f *testing.F) {
	fuzzFormat(f, "setup.py",
		"from setuptools import setup\nsetup(name='widget', author='Ada Lovelace, Alan Turing',\n"+
			"  author_email='ada@python.org, alan@kernel.org', maintainer_email=\"m@kernel.org\")\n",
		"setup(name=NAME, author=f'{x}', **kw)\n# setup(name='c')\n'''setup(name=\"d\")'''",
		"setup("+strings.Repeat("(", 64))
}

func FuzzSetupCfg(f *testing.F) {
	fuzzFormat(f, "setup.cfg",
		"[metadata]\nname = widget.cfg\nauthor = Ada Lovelace\nauthor_email = ada@python.org\n"+
			"maintainer_email =\n  g@kernel.org,\n  h@kernel.org\nclassifiers =\n  Private :: Do Not Upload\n",
		"[metadata]\r\nname: attr: x.y\r\n")
}

func FuzzDockerfile(f *testing.F) {
	fuzzFormat(f, "Dockerfile",
		"# escape=`\nFROM --platform=x golang:1.22 AS b\nFROM b\nFROM reg.kernel.org:5000/a/b:1@sha256:"+
			strings.Repeat("a", 64)+"\nLABEL maintainer=\"Ada <ada@python.org>\" \\\n  k=v\nMAINTAINER G <g@kernel.org>\n",
		"FROM ${X}\nLABEL a b\n",
		"FROM python:${PY}-slim\nFROM reg.kernel.org/a@${D} \\\n  AS x\n")
}

func FuzzWorkflow(f *testing.F) {
	fuzzFormat(f, ".github/workflows/ci.yml",
		"jobs:\n  a:\n    steps:\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n"+
			"          tags: |\n            ghcr.io/pyorg/a:1\n      - run: docker push pyorg.azurecr.io/w:1\n"+
			"      - uses: docker/metadata-action@v5\n        with:\n          images: [ghcr.io/x/y, name=z/w]\n"+
			"      - run: npm publish --registry https://npm.kernel.org/ && twine upload --repository-url https://p.kernel.org/ x\n",
		"steps:\n- name: x\n  uses: docker/login-action@v3\n  with:\n    registry: reg.kernel.org\n",
		"- run: |\n    docker buildx build \\\n      --push -t ghcr.io/x/y:${{ github.sha }} .\n    docker push $CI_REGISTRY_IMAGE\n")
}

func FuzzPeopleLists(f *testing.F) {
	seeds := []string{
		"* @Ada @pyorg/core g@kernel.org # c\n[S] @x\n",
		"Ada Lovelace <ada@python.org>\n- [G H](mailto:g@kernel.org)\nM: K T <k@kernel.org>\nCopyright x <c@kernel.org>\n",
		"A <a@python.org> <1+a@users.noreply.github.com>\n<b@kernel.org> B <c@kernel.org>\n",
	}
	for _, s := range seeds {
		for k := byte(0); k < 3; k++ {
			f.Add(k, []byte(s))
		}
	}
	paths := []string{"CODEOWNERS", "AUTHORS", ".mailmap"}
	f.Fuzz(func(t *testing.T, k byte, data []byte) {
		checkResult(t, Parse(paths[int(k)%len(paths)], data))
	})
}

func FuzzKind(f *testing.F) {
	for _, s := range []string{"a/node_modules/package.json", `x\vendor\setup.py`, ".github/workflows/a.yml", "./AUTHORS"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if IsManifest(path) && vendored(path) {
			t.Fatalf("vendored path accepted: %q", path)
		}
		if !IsManifest(path) && Kind(path) != "" && !vendored(path) {
			t.Fatalf("inconsistent: %q", path)
		}
	})
}

// FuzzParse runs every format through one target. The selector byte picks
// the path, so the corpus mixes shapes across readers.
func FuzzParse(f *testing.F) {
	paths := []string{"package.json", ".npmrc", "pyproject.toml", "setup.py", "setup.cfg", "Dockerfile",
		".github/workflows/ci.yml", ".gitlab-ci.yml", "CODEOWNERS", "AUTHORS", ".mailmap"}
	seeds := []string{
		`{"name":"@pyorg/a","author":"Ada Lovelace <ada@python.org>"}`,
		"[project]\nname = \"w\"\nauthors = [{name = \"A B\", email = \"a@python.org\"}]\n",
		"setup(name='w', author_email='a@python.org')\n",
		"[metadata]\nname = w\n",
		"FROM ghcr.io/pyorg/a:1\nLABEL maintainer=\"A <a@python.org>\"\n",
		"steps:\n  - run: docker push ghcr.io/pyorg/a:1\n",
		"* @ada a@python.org\n",
		"A <a@python.org> <1+a@users.noreply.github.com>\n",
		"@s:registry=https://npm.kernel.org/\n//npm.kernel.org/:_authToken=x\n",
	}
	for i, s := range seeds {
		f.Add(byte(i), []byte(s))
	}
	f.Fuzz(func(t *testing.T, k byte, data []byte) {
		checkResult(t, Parse(paths[int(k)%len(paths)], data))
	})
}
