package manifest

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestKindAndIsManifest(t *testing.T) {
	cases := []struct {
		path string
		kind string
		ok   bool
	}{
		{"package.json", KindPackageJSON, true},
		{"packages/core/package.json", KindPackageJSON, true},
		{"node_modules/left-pad/package.json", KindPackageJSON, false},
		{"apps/web/node_modules/@scope/x/package.json", KindPackageJSON, false},
		{`apps\web\node_modules\x\package.json`, KindPackageJSON, false},
		{`apps\web\package.json`, KindPackageJSON, true},
		{"src/Vendor/lib/setup.py", KindSetupPy, false},
		{"a/b/c/third_party/d/pyproject.toml", KindPyproject, false},
		{"lib/python3.12/site-packages/x/setup.cfg", KindSetupCfg, false},
		{"dist/package.json", KindPackageJSON, false},
		{"test/fixtures/app/package.json", KindPackageJSON, false},
		{"pkg/testdata/package.json", KindPackageJSON, false},
		{"{{cookiecutter.project_slug}}/setup.py", KindSetupPy, false},
		{"./.npmrc", KindNpmrc, true},
		{"Dockerfile", KindDockerfile, true},
		{"deploy/Dockerfile.prod", KindDockerfile, true},
		{"images/api.dockerfile", KindDockerfile, true},
		{"Containerfile", KindDockerfile, true},
		{"dockerfile-lint.json", "", false},
		{".github/workflows/release.yml", KindWorkflow, true},
		{".github/workflows/ci.yaml", KindWorkflow, true},
		{`.github\workflows\ci.yml`, KindWorkflow, true},
		{"sub/.github/workflows/ci.yml", "", false},
		{".github/workflows/README.md", "", false},
		{".gitlab-ci.yml", KindGitLabCI, true},
		{"CODEOWNERS", KindCodeowners, true},
		{".github/CODEOWNERS", KindCodeowners, true},
		{"docs/CODEOWNERS", KindCodeowners, true},
		{"src/CODEOWNERS", "", false},
		{"AUTHORS", KindPeople, true},
		{"AUTHORS.md", KindPeople, true},
		{"contributors.txt", KindPeople, true},
		{"MAINTAINERS", KindPeople, true},
		{"src/Authors.js", "", false},
		{".mailmap", KindMailmap, true},
		{"sub/.mailmap", "", false},
		{"README.md", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		if k := Kind(c.path); k != c.kind {
			t.Errorf("Kind(%q) = %q, want %q", c.path, k, c.kind)
		}
		if ok := IsManifest(c.path); ok != c.ok {
			t.Errorf("IsManifest(%q) = %v, want %v", c.path, ok, c.ok)
		}
	}
}

func TestVendoredParseIsEmpty(t *testing.T) {
	data := []byte(`{"name":"left-pad","author":"Ada Lovelace <ada@python.org>"}`)
	if r := Parse("node_modules/left-pad/package.json", data); !r.Empty() {
		t.Fatalf("vendored manifest parsed: %+v", r)
	}
	if r := Parse("left-pad/package.json", data); len(r.NPM) != 1 || len(r.People) != 1 {
		t.Fatalf("same file outside vendor: %+v", r)
	}
}

func TestNormAddr(t *testing.T) {
	ok := map[string]string{
		"Ada@Python.org":                  "ada@python.org",
		"<ada@python.org>":                "ada@python.org",
		"\u201cada@python.org\u201d":      "ada@python.org",
		"ada@python.org\u201d":            "ada@python.org",
		"ada@python.org.":                 "ada@python.org",
		"mailto:ada@python.org":           "ada@python.org",
		" 'ada.lovelace@python.org', ":    "ada.lovelace@python.org",
		"o'neil@kernel.org":               "o'neil@kernel.org",
		"12+ada@users.noreply.github.com": "12+ada@users.noreply.github.com",
	}
	for in, want := range ok {
		if got, good := normAddr(in); !good || got != want {
			t.Errorf("normAddr(%q) = %q,%v want %q", in, got, good, want)
		}
	}
	for _, in := range []string{"", "ada", "ada@", "@python.org", "ada@python", "https://ada@python.org/x",
		"ada@python.org/path", "ada lovelace@python.org", "a..b@python.org", "{{email}}", "${EMAIL}",
		"ada@py_thon.org", "ada@-python.org", "ada@python.o", "ada@@python.org", "ad\u00e9@python.org"} {
		if got, good := normAddr(in); good {
			t.Errorf("normAddr(%q) = %q, want rejected", in, got)
		}
	}
}

func TestPackageJSONPeopleForms(t *testing.T) {
	data := `{
	  "name": "@pyorg/Widget-core",
	  "author": "Ada Lovelace <ada@python.org> (https://python.org/~ada)",
	  "contributors": [
	    {"name": "Grace Hopper", "email": "grace@kernel.org", "url": "https://kernel.org"},
	    "Alan Turing (https://turing@kernel.org/blog)",
	    "\u201cLinus Torvalds\u201d <linus@kernel.org\u201d>",
	    {"name": "Your Name", "email": "you@example.com"},
	    {"name": "{{author}}", "email": "{{email}}"},
	    "Bot <49699333+dependabot[bot]@users.noreply.github.com>",
	    "Margaret Hamilton <noreply@kernel.org>"
	  ],
	  "maintainers": [{"name": "Guido van Rossum", "email": "guido@python.org"}, 42, null]
	}`
	r := Parse("package.json", []byte(data))
	want := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Field: "author"},
		{Name: "Grace Hopper", Addr: "grace@kernel.org", Field: "contributors"},
		{Name: "Linus Torvalds", Addr: "linus@kernel.org", Field: "contributors"},
		{Name: "Guido van Rossum", Addr: "guido@python.org", Field: "maintainers"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Fatalf("people = %+v\nwant %+v", r.People, want)
	}
	if len(r.NPM) != 0 {
		t.Errorf("an upper-case scoped name is invalid, got %+v", r.NPM)
	}
}

func TestPackageJSONNames(t *testing.T) {
	cases := []struct {
		data string
		npm  []Name
		priv bool
		regs []Host
	}{
		{`{"name":"Express"}`, []Name{{Name: "Express", Field: "name"}}, false, nil},
		{`{"name":"@pyorg/widget"}`, []Name{{Name: "@pyorg/widget", Field: "name"}}, false, nil},
		// npm never accepted upper case in a scoped name, so this one names no
		// real package and is dropped rather than lower-cased into a stranger's.
		{`{"name":"@PyOrg/Widget"}`, nil, false, nil},
		{`{"name":"@pyorg/Widget"}`, nil, false, nil},
		{`{"name":"{{name}}"}`, nil, false, nil},
		{`{"name":"<%= appName %>"}`, nil, false, nil},
		{`{"name":"__NAME__"}`, nil, false, nil},
		{`{"name":"has space"}`, nil, false, nil},
		{`{"NAME":"wrongcase"}`, nil, false, nil},
		{`{"name":"internal-ui","private":true,"author":"Ada Lovelace <ada@python.org>"}`, nil, true, nil},
		{`{"name":"internal-ui","private":"true"}`, nil, true, nil},
		{`{"name":"x-ui","private":false}`, []Name{{Name: "x-ui", Field: "name"}}, false, nil},
		{`{"name":"@pyorg/a","publishConfig":{"registry":"https://npm.pkg.github.com/"}}`,
			[]Name{{Name: "@pyorg/a", Registry: "npm.pkg.github.com", Field: "name"}}, false,
			[]Host{{Host: "npm.pkg.github.com", Kind: "npm", Field: "publishConfig.registry"}}},
		{`{"name":"@pyorg/a","publishConfig":{"registry":"https://registry.npmjs.org/","access":"public"}}`,
			[]Name{{Name: "@pyorg/a", Field: "name"}}, false, nil},
		{`{"name":"b","publishConfig":{"registry":"https://user:s3cretpw@nexus.python.org:8443/repo/npm/?tok=abc"}}`,
			[]Name{{Name: "b", Registry: "nexus.python.org:8443", Field: "name"}}, false,
			[]Host{{Host: "nexus.python.org:8443", Kind: "npm", Field: "publishConfig.registry"}}},
		{`["name","x"]`, nil, false, nil},
		{"\ufeff{\"name\":\"bom-ok\"}", []Name{{Name: "bom-ok", Field: "name"}}, false, nil},
		{"{\r\n\"name\": \"crlf-ok\"\r\n}\r\n", []Name{{Name: "crlf-ok", Field: "name"}}, false, nil},
	}
	for _, c := range cases {
		r := Parse("package.json", []byte(c.data))
		if !reflect.DeepEqual(r.NPM, c.npm) || r.Private != c.priv || !reflect.DeepEqual(r.PrivateRegistries, c.regs) {
			t.Errorf("%s:\n got npm=%+v private=%v regs=%+v\nwant npm=%+v private=%v regs=%+v",
				c.data, r.NPM, r.Private, r.PrivateRegistries, c.npm, c.priv, c.regs)
		}
	}
	r := Parse("package.json", []byte(`{"name":"internal-ui","private":true,"author":"Ada Lovelace <ada@python.org>"}`))
	if len(r.People) != 1 {
		t.Errorf("a private package still names its author: %+v", r)
	}
}

func TestNpmrcRegistriesNeverSecrets(t *testing.T) {
	data := strings.Join([]string{
		"; comment",
		"registry=https://registry.npmjs.org/",
		"@pyorg:registry=https://npm.pkg.github.com",
		"@internal:registry = \"https://artifacts.kernel.org/api/npm/npm-local/\"",
		"//npm.pkg.github.com/:_authToken=ghp_SECRETVALUE0000000000000000000000000",
		"//artifacts.kernel.org/api/npm/:_password=UGFzc3dvcmRTRUNSRVQ=",
		"//nexus.kernel.org:8081/:_auth=QWRhOlNFQ1JFVFBX",
		"//npm.fury.io/FURYPATHTOKEN/:_authToken=${NPM_TOKEN}",
		"registry=https://ada:PLAINPASS@registry.python.org/npm/?token=QUERYTOKEN",
		"email=ada@python.org",
		"always-auth=true",
	}, "\r\n")
	r := Parse(".npmrc", []byte(data))
	want := []Host{
		{Host: "npm.pkg.github.com", Kind: "npm", Scope: "pyorg", Field: ".npmrc scope registry"},
		{Host: "artifacts.kernel.org", Kind: "npm", Scope: "internal", Field: ".npmrc scope registry"},
		{Host: "npm.pkg.github.com", Kind: "npm", Field: ".npmrc auth"},
		{Host: "artifacts.kernel.org", Kind: "npm", Field: ".npmrc auth"},
		{Host: "nexus.kernel.org:8081", Kind: "npm", Field: ".npmrc auth"},
		{Host: "npm.fury.io", Kind: "npm", Field: ".npmrc auth"},
		{Host: "registry.python.org", Kind: "npm", Field: ".npmrc registry"},
	}
	if !reflect.DeepEqual(r.PrivateRegistries, want) {
		t.Fatalf("registries = %+v\nwant %+v", r.PrivateRegistries, want)
	}
	if len(r.People) != 0 {
		t.Errorf(".npmrc email is auth config, not a person: %+v", r.People)
	}
	out, _ := json.Marshal(r)
	for _, secret := range []string{"SECRETVALUE", "UGFzc3dvcmRTRUNSRVQ", "QWRhOlNFQ1JFVFBX", "FURYPATHTOKEN", "PLAINPASS",
		"QUERYTOKEN", "NPM_TOKEN", "ghp_"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("result leaks %q: %s", secret[:4], out)
		}
	}
}

func TestPyproject(t *testing.T) {
	data := `# Project file
[build-system]
requires = ["hatchling>=1.8"]

[project]
name = "Widget_Core.Lib"
version = "1.0"
description = """
[tool.poetry]
name = "not-a-header"
"""
readme = '''
authors = ["Fake <fake@kernel.org>"]
'''
authors = [
  { name = "Ada Lovelace", email = "ada@python.org" },
  {name="Grace Hopper", email="Grace Hopper <grace@kernel.org>"},
  { email = "solo@python.org" },
  { name = "Placeholder", email = "you@example.com" }, # trailing comment
]
maintainers = [{name = "Alan Turing", email = "alan@kernel.org"}]
classifiers = ["Programming Language :: Python", 'License :: OSI Approved']
dynamic = ["version"]
requires-python = ">=3.9"

[project.urls]
Homepage = "https://python.org"

[tool.poetry]
name = "widget-poetry"
authors = ["Guido van Rossum <guido@python.org>", "Your Name <you@example.com>"]

[[tool.poetry.source]]
name = "internal"
url = "https://user:tok@pypi.kernel.org/simple/"
priority = "supplemental"

[[tool.poetry.source]]
name = "pypi-mirror"
url = "https://pypi.org/simple"

[[tool.uv.index]]
url = "https://idx.python.org:8443/simple"
publish-url = "${PUBLISH_URL}"

[tool.uv]
extra-index-url = ["https://download.pytorch.org/whl/cpu", "https://extra.kernel.org/simple"]
when = 1979-05-27T07:32:00Z
on = true
`
	r := Parse("pyproject.toml", []byte(data))
	wantNames := []Name{
		{Name: "widget-core-lib", Display: "Widget_Core.Lib", Field: "project.name"},
		{Name: "widget-poetry", Field: "tool.poetry.name"},
	}
	if !reflect.DeepEqual(r.PyPI, wantNames) {
		t.Errorf("pypi = %+v", r.PyPI)
	}
	wantPeople := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Field: "authors"},
		{Name: "Grace Hopper", Addr: "grace@kernel.org", Field: "authors"},
		{Addr: "solo@python.org", Field: "authors"},
		{Name: "Guido van Rossum", Addr: "guido@python.org", Field: "authors"},
		{Name: "Alan Turing", Addr: "alan@kernel.org", Field: "maintainers"},
	}
	if !reflect.DeepEqual(r.People, wantPeople) {
		t.Errorf("people = %+v\nwant %+v", r.People, wantPeople)
	}
	wantRegs := []Host{
		{Host: "pypi.kernel.org", Kind: "pypi", Field: "tool.poetry.source"},
		{Host: "idx.python.org:8443", Kind: "pypi", Field: "tool.uv.index"},
		{Host: "extra.kernel.org", Kind: "pypi", Field: "tool.uv.extra-index-url"},
	}
	if !reflect.DeepEqual(r.PrivateRegistries, wantRegs) {
		t.Errorf("registries = %+v\nwant %+v", r.PrivateRegistries, wantRegs)
	}
	if r.Private {
		t.Error("not private")
	}
}

func TestPyprojectPrivateAndStrict(t *testing.T) {
	priv := "[project]\nname = \"secret-tool\"\nclassifiers = [\"Private :: Do Not Upload\"]\nauthors = [{name = \"Ada Lovelace\", email = \"ada@python.org\"}]\n"
	r := Parse("pyproject.toml", []byte(priv))
	if !r.Private || len(r.PyPI) != 0 || len(r.People) != 1 {
		t.Errorf("private classifier: %+v", r)
	}
	for _, bad := range []string{
		"[project]\nname = \"x\"\nname = \"y\"\n",            // duplicate key
		"[project]\nname = \"x\nauthors = []\n",              // unterminated string
		"[project]\nname = \"x\" junk\n",                     // trailing garbage
		"[project]\nname = \"x\"\n[project]\nname = \"y\"\n", // duplicate table
		"[project\nname = \"x\"\n",                           // bad header
		"[project]\nname = \"x\"\nlist = " + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "\n",
		"[project]\nname = \"x\"\nt = " + strings.Repeat("{a=", 100) + "1" + strings.Repeat("}", 100) + "\n",
	} {
		if r := Parse("pyproject.toml", []byte(bad)); !r.Empty() {
			t.Errorf("malformed TOML should yield nothing: %q -> %+v", bad, r)
		}
	}
	// Dotted keys at the root and quoted keys are TOML too.
	r = Parse("pyproject.toml", []byte("project.name = \"dotted-ok\"\n[tool.\"poetry\"]\nname = 'quoted-ok'\n"))
	if len(r.PyPI) != 2 || r.PyPI[0].Name != "dotted-ok" || r.PyPI[1].Name != "quoted-ok" {
		t.Errorf("dotted/quoted keys: %+v", r.PyPI)
	}
}

func TestPEP503(t *testing.T) {
	for in, want := range map[string]string{"Foo.Bar_baz--qux": "foo-bar-baz-qux", "zope.interface": "zope-interface",
		"Requests": "requests", "a__b": "a-b"} {
		if got := pep503(in); got != want {
			t.Errorf("pep503(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSetupPy(t *testing.T) {
	data := `#!/usr/bin/env python
# Copyright 2020 Mallory Example <mallory@kernel.org>
"""Docstring with setup(name="fake-doc", author_email="doc@kernel.org")."""
import os
from setuptools import setup, find_packages

NAME = "from-variable"

def setup_helper(name="helper-default"):
    pass

# setup(name="commented-out")
setup(
    name='widget-tool',
    version=open("VERSION").read(),
    author="Ada Lovelace, Alan Turing",
    author_email="ada@python.org, alan@kernel.org",
    maintainer="Grace" + " Hopper",
    maintainer_email=os.environ.get("MAINT", "env@kernel.org"),
    extras_require=dict(name="nested-name", author_email="nested@kernel.org"),
    description=f"{NAME} tool",
)
setup(name="second-call")
`
	r := Parse("setup.py", []byte(data))
	if len(r.PyPI) != 1 || r.PyPI[0].Name != "widget-tool" {
		t.Errorf("pypi = %+v", r.PyPI)
	}
	want := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Field: "author"},
		{Name: "Alan Turing", Addr: "alan@kernel.org", Field: "author"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people = %+v", r.People)
	}
	for _, src := range []string{
		"setup(name=NAME)",
		"setup(name='a' 'b')",
		"setup(name='x'.lower())",
		"setup(name='%s' % x)",
		"setup(name=b'bytes')",
		"setup(name='esc\\x41')",
		"def setup(name='defn'): pass",
		"mysetup(name='other')",
		"foo.setup(name='other')",
	} {
		if r := Parse("setup.py", []byte(src)); len(r.PyPI) != 0 {
			t.Errorf("%q should yield no name: %+v", src, r.PyPI)
		}
	}
	for _, src := range []string{"setuptools.setup(name='ok-a')", "distutils.core.setup(name = \"ok-b\" )", "setup(\r\n  name=u'ok-c',\r\n)"} {
		if r := Parse("setup.py", []byte(src)); len(r.PyPI) != 1 {
			t.Errorf("%q should yield a name: %+v", src, r)
		}
	}
}

// TestSetupPyPathological feeds inputs that make backtracking regex engines
// explode. The tokenizer is linear, so each must finish quickly.
func TestSetupPyPathological(t *testing.T) {
	inputs := []string{
		"setup(" + strings.Repeat("name=", 40000) + "'x')",
		"setup(name='" + strings.Repeat("a", MaxBytes-20),
		strings.Repeat("setup(", 40000),
		"setup(" + strings.Repeat("'''", 50000),
		strings.Repeat(`"\`, 100000),
	}
	for _, in := range inputs {
		start := time.Now()
		Parse("setup.py", []byte(in))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("input of %d bytes took %v", len(in), d)
		}
	}
}

func TestSetupCfg(t *testing.T) {
	data := "[metadata]\r\nname = widget.cfg\r\nauthor = Ada Lovelace\r\nauthor_email = ada@python.org\r\nmaintainer = attr: pkg.MAINT\r\nmaintainer_email =\r\n    grace@kernel.org,\r\n    alan@kernel.org\r\n; comment\r\n[options]\r\nname = not-metadata\r\nauthor_email = other@kernel.org\r\n"
	r := Parse("setup.cfg", []byte(data))
	if len(r.PyPI) != 1 || r.PyPI[0].Name != "widget-cfg" || r.PyPI[0].Display != "widget.cfg" {
		t.Errorf("pypi = %+v", r.PyPI)
	}
	want := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Field: "author"},
		{Addr: "grace@kernel.org", Field: "maintainer"},
		{Addr: "alan@kernel.org", Field: "maintainer"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people = %+v", r.People)
	}
	r = Parse("setup.cfg", []byte("[metadata]\nname = attr: pkg.NAME\nclassifiers =\n  Private :: Do Not Upload\n"))
	if !r.Private || len(r.PyPI) != 0 {
		t.Errorf("attr name / private: %+v", r)
	}
}

func TestParseRef(t *testing.T) {
	dg := "sha256:" + strings.Repeat("ab", 32)
	cases := []struct {
		in   string
		want Ref
		ok   bool
	}{
		{"alpine", Ref{Host: "docker.io", Path: "library/alpine", Official: true}, true},
		{"alpine:3.20", Ref{Host: "docker.io", Path: "library/alpine", Tag: "3.20", Official: true}, true},
		{"docker.io/pyorg/app", Ref{Host: "docker.io", Path: "pyorg/app"}, true},
		{"index.docker.io/library/nginx:1", Ref{Host: "docker.io", Path: "library/nginx", Tag: "1", Official: true}, true},
		{"registry.kernel.org:5000/team/app:v1.2@" + dg, Ref{Host: "registry.kernel.org:5000", Path: "team/app", Tag: "v1.2", Digest: dg}, true},
		{"ghcr.io/pyorg/sub/app@" + dg, Ref{Host: "ghcr.io", Path: "pyorg/sub/app", Digest: dg}, true},
		{"localhost:5000/app", Ref{Host: "localhost:5000", Path: "app"}, true},
		{"Pyorg/App", Ref{}, false},
		{"ghcr.io/pyorg/app@sha256:short", Ref{}, false},
		{"ghcr.io/pyorg/app:bad tag", Ref{}, false},
		{"ghcr.io/${{ github.repository }}:latest", Ref{}, false},
		{"$IMAGE", Ref{}, false},
		{"reg.kernel.org:99999/app", Ref{}, false},
		{"", Ref{}, false},
		{"a//b", Ref{}, false},
	}
	for _, c := range cases {
		got, ok := parseRef(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("parseRef(%q) = %+v,%v want %+v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestDockerfile(t *testing.T) {
	dg := "sha256:" + strings.Repeat("0f", 32)
	data := "# syntax=docker/dockerfile:1\n" +
		"ARG BASE=python:3.12\n" +
		"FROM --platform=$BUILDPLATFORM golang:1.22 AS build\n" +
		"FROM build AS test\n" +
		"FROM ${BASE}\n" +
		"FROM scratch\n" +
		"from registry.kernel.org:5000/team/base@" + dg + " as final\n" +
		"LABEL maintainer=\"Ada Lovelace <ada@python.org>\" \\\n" +
		"      # a comment inside the continuation\n" +
		"      org.opencontainers.image.authors='grace@kernel.org, Alan Turing <alan@kernel.org>' version=1\n" +
		"MAINTAINER Linus Torvalds <linus@kernel.org>\n" +
		"LABEL maintainer=\"Your Name <you@example.com>\"\n" +
		"RUN echo FROM evil/image\n"
	r := Parse("Dockerfile", []byte(data))
	wantImgs := []Ref{
		{Host: "docker.io", Path: "library/golang", Tag: "1.22", Official: true, Field: "from"},
		{Host: "registry.kernel.org:5000", Path: "team/base", Digest: dg, Field: "from"},
	}
	if !reflect.DeepEqual(r.Images, wantImgs) {
		t.Errorf("images = %+v", r.Images)
	}
	if len(r.PrivateRegistries) != 1 || r.PrivateRegistries[0].Host != "registry.kernel.org:5000" || r.PrivateRegistries[0].Kind != "docker" {
		t.Errorf("registries = %+v", r.PrivateRegistries)
	}
	wantPeople := []string{"ada@python.org", "grace@kernel.org", "alan@kernel.org", "linus@kernel.org"}
	if got := addrs(r.People); !reflect.DeepEqual(got, wantPeople) {
		t.Errorf("people = %v", got)
	}
	// The escape directive switches the continuation character.
	r = Parse("Dockerfile", []byte("# escape=`\nFROM `\n  mcr.microsoft.com/windows/servercore:ltsc2022\n"))
	if len(r.Images) != 1 || r.Images[0].Host != "mcr.microsoft.com" || len(r.PrivateRegistries) != 0 {
		t.Errorf("escape directive: %+v", r)
	}
}

// TestDockerfileLabelOrderStable guards against map iteration order leaking
// into the result: one LABEL line with several people must always yield them
// in the order written.
func TestDockerfileLabelOrderStable(t *testing.T) {
	data := []byte("LABEL maintainer=\"Ada Lovelace <ada@python.org>\" authors=\"grace@kernel.org\" " +
		"org.opencontainers.image.authors=\"alan@kernel.org\" a=1 b=2 c=3\n")
	want := []string{"ada@python.org", "grace@kernel.org", "alan@kernel.org"}
	for i := 0; i < 50; i++ {
		if got := addrs(Parse("Dockerfile", data).People); !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: people = %v, want %v", i, got, want)
		}
	}
}

func TestWorkflow(t *testing.T) {
	data := `name: release
on: [push]
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Log in
        uses: docker/login-action@v3
        with:
          registry: pyorg.azurecr.io
          username: ${{ secrets.USER }}
      - name: Meta
        uses: docker/metadata-action@v5
        with:
          images: |
            ghcr.io/pyorg/api
            name=pyorg/api-hub,enable=true
            type=ref,event=branch
      - name: Build
        uses: docker/build-push-action@v6
        with:
          push: ${{ github.event_name != 'pull_request' }}
          tags: |
            ghcr.io/pyorg/api:latest
            ghcr.io/pyorg/api:${{ github.sha }}
            pyorg/api-hub:1.0 # comment
      - uses: docker/build-push-action@v6
        with:
          tags: pyorg/local-only:dev
      - name: Push manually
        run: |
          docker build -t pyorg.azurecr.io/worker:1 .
          docker push pyorg.azurecr.io/worker:1 && echo done
          docker push --all-tags ghcr.io/pyorg/cli
          # docker push commented/out:1
          echo "docker push quoted/out:1"
      - run: npm publish --access public --registry=https://npm.pkg.github.com/
      - run: python -m twine upload --repository-url https://upload.pypi.kernel.org/legacy/ dist/*
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          repository-url: https://test.pypi.org/legacy/
`
	r := Parse(".github/workflows/release.yml", []byte(data))
	var got []string
	for _, i := range r.Images {
		got = append(got, i.Field+" "+i.String())
	}
	want := []string{
		"push pyorg.azurecr.io/worker:1",
		"push ghcr.io/pyorg/cli",
		"metadata ghcr.io/pyorg/api",
		"metadata docker.io/pyorg/api-hub",
		"build-push ghcr.io/pyorg/api:latest",
		"build-push ghcr.io/pyorg/api", // the ${{ github.sha }} tag is a template
		"build-push docker.io/pyorg/api-hub:1.0",
		"build docker.io/pyorg/local-only:dev",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("images:\n got %q\nwant %q", got, want)
	}
	if !reflect.DeepEqual(r.Publishes, []string{"docker", "npm", "pypi"}) {
		t.Errorf("publishes = %v", r.Publishes)
	}
	var hosts []string
	for _, h := range r.PrivateRegistries {
		hosts = append(hosts, h.Kind+" "+h.Host)
	}
	wantHosts := []string{"docker pyorg.azurecr.io", "npm npm.pkg.github.com", "pypi upload.pypi.kernel.org"}
	if !reflect.DeepEqual(hosts, wantHosts) {
		t.Errorf("hosts = %q", hosts)
	}
	// The same commands in .gitlab-ci.yml, without action steps.
	r = Parse(".gitlab-ci.yml", []byte("release:\n  script:\n    - docker push registry.kernel.org/grp/app:1\n    - poetry publish\n"))
	if len(r.Images) != 1 || r.Images[0].Field != "push" || !reflect.DeepEqual(r.Publishes, []string{"docker", "pypi"}) {
		t.Errorf("gitlab-ci: %+v", r)
	}
}

func TestCodeowners(t *testing.T) {
	data := "# owners\n* @Ada-L @pyorg/Core-Team\n/docs/ grace@kernel.org # trailing\n[Section] @ignored\n^[Opt][2] @ignored2\n*.go @your-username @bad- \\@x @a/b/c\n/x\n"
	r := Parse(".github/CODEOWNERS", []byte(data))
	want := []Ident{
		{Login: "ada-l", Field: "codeowners"},
		{Login: "pyorg/core-team", Field: "codeowners"},
		{Addr: "grace@kernel.org", Field: "codeowners"},
		{Login: "a/b/c", Field: "codeowners"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people = %+v", r.People)
	}
}

func TestPeopleList(t *testing.T) {
	data := `# This is the list of authors for copyright purposes.
Copyright (c) 2020 Rights Holder <legal@kernel.org>
SPDX-License-Identifier: MIT <spdx@kernel.org>
Ada Lovelace <ada@python.org>
* Grace Hopper (grace@kernel.org)
- [Alan Turing](mailto:alan@kernel.org)
1. linus@kernel.org
Guido van Rossum guido@python.org
Margaret Hamilton <https://margaret@kernel.org/>
See https://user@kernel.org/repo for more
M: Ken Thompson <ken@kernel.org>
L: list@kernel.org
` + "\u201cDennis Ritchie\u201d <dmr@kernel.org\u201d>\r\n" + "Bad \xff\xfe Name <bad@kernel.org>\n"
	r := Parse("AUTHORS.md", []byte(data))
	want := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Field: "authors"},
		{Name: "Grace Hopper", Addr: "grace@kernel.org", Field: "authors"},
		{Name: "Alan Turing", Addr: "alan@kernel.org", Field: "authors"},
		{Addr: "linus@kernel.org", Field: "authors"},
		{Name: "Guido van Rossum", Addr: "guido@python.org", Field: "authors"},
		{Name: "Ken Thompson", Addr: "ken@kernel.org", Field: "authors"},
		{Name: "Dennis Ritchie", Addr: "dmr@kernel.org", Field: "authors"},
		{Addr: "bad@kernel.org", Field: "authors"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people:\n got %+v\nwant %+v", r.People, want)
	}
	if r := Parse("CONTRIBUTORS", []byte("Ada Lovelace <ada@python.org>")); len(r.People) != 1 || r.People[0].Field != "contributors" {
		t.Errorf("contributors field: %+v", r.People)
	}
}

func TestMailmap(t *testing.T) {
	data := "# mailmap\n" +
		"Ada Lovelace <ada@python.org> <1234+ada@users.noreply.github.com>\n" +
		"<ada@python.org> Ada L <ada.personal@kernel.org>\n" +
		"Grace Hopper <grace@kernel.org>\n" +
		"Alan Turing <99-alan@users.noreply.gitlab.com> <alan@kernel.org>\n" +
		"Only Noreply <5+x@users.noreply.github.com>\n" +
		"Bot <noreply@github.com> <ci@kernel.org>\n" + // ci@ is automation (people.IsBot)
		"Bea Builder <noreply@github.com> <bea@kernel.org>\n" // noreply@github.com is no alias
	r := Parse(".mailmap", []byte(data))
	want := []Ident{
		{Name: "Ada Lovelace", Addr: "ada@python.org", Alias: "1234+ada@users.noreply.github.com", Field: "mailmap"},
		{Name: "Ada L", Addr: "ada@python.org", Field: "mailmap"},
		{Name: "Ada L", Addr: "ada.personal@kernel.org", Field: "mailmap"},
		{Name: "Grace Hopper", Addr: "grace@kernel.org", Field: "mailmap"},
		{Name: "Alan Turing", Addr: "alan@kernel.org", Alias: "99-alan@users.noreply.gitlab.com", Field: "mailmap"},
		{Name: "Bea Builder", Addr: "bea@kernel.org", Field: "mailmap"},
	}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people:\n got %+v\nwant %+v", r.People, want)
	}
}

func TestCapsAndHostileInput(t *testing.T) {
	big := []byte(strings.Repeat("[", 50<<20))
	r := Parse("package.json", big)
	if len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0], "not read") || len(r.NPM) != 0 {
		t.Errorf("50 MB input: %+v", r)
	}
	for _, path := range []string{"package.json", "pyproject.toml", "setup.py", "setup.cfg", ".npmrc", "Dockerfile",
		".github/workflows/x.yml", "CODEOWNERS", "AUTHORS", ".mailmap"} {
		for _, in := range [][]byte{
			[]byte(strings.Repeat("[", MaxBytes)),
			[]byte(strings.Repeat("{\"a\":", MaxBytes/5)),
			[]byte(strings.Repeat("\xff\xfe\x00", MaxBytes/3)),
			{},
		} {
			start := time.Now()
			r := Parse(path, in)
			checkResult(t, r)
			if !r.Empty() {
				t.Errorf("%s: hostile input gave %+v", path, r)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("%s: took %v", path, d)
			}
		}
	}
	var sb strings.Builder
	for i := 0; i < MaxItems+50; i++ {
		sb.WriteString("Ada Lovelace <ada" + strconv.Itoa(i) + "@python.org>\n")
	}
	r = Parse("AUTHORS", []byte(sb.String()))
	if len(r.People) != MaxItems || len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0], "people capped") {
		t.Errorf("cap: %d people, gaps %v", len(r.People), r.Gaps)
	}
}

func addrs(ids []Ident) []string {
	var out []string
	for _, id := range ids {
		out = append(out, id.Addr)
	}
	return out
}

func TestPlaceholderAddresses(t *testing.T) {
	for _, a := range []string{"you@example.com", "your-email@yourdomain.com", "jane@your-company.io",
		"__author_email__@kernel.org", "dev@mail.yourorg.net", "jane@mycompany.com", "jane@company.com",
		"jane@laptop.local", "first.last@kernel.org"} {
		if !placeholderAddr(a) {
			t.Errorf("placeholderAddr(%q) = false, want true", a)
		}
	}
	// Real domains that merely contain a template word survive.
	for _, a := range []string{"jane@acmecompany.com", "jane@ghost.com", "jane@yourmechanic.com", "jane@kernel.org",
		"jane@bigdomain.com.au"} {
		if placeholderAddr(a) {
			t.Errorf("placeholderAddr(%q) = true, want false", a)
		}
	}
}

func TestLocalRegistriesDropped(t *testing.T) {
	data := "registry=http://localhost:4873/\n@a:registry=http://host.docker.internal:4873/\n" +
		"@b:registry=http://0.0.0.0:8080/\n@c:registry=http://verdaccio.localhost/\n@d:registry=https://npm.kernel.org/\n"
	r := Parse(".npmrc", []byte(data))
	if len(r.PrivateRegistries) != 1 || r.PrivateRegistries[0].Host != "npm.kernel.org" {
		t.Errorf("registries = %+v", r.PrivateRegistries)
	}
}

func TestDockerfileDocsNotParsed(t *testing.T) {
	for _, p := range []string{"Dockerfile.md", "docs/Dockerfile.txt", "Dockerfile.json", "Dockerfile.dockerignore"} {
		if Kind(p) != "" {
			t.Errorf("Kind(%q) = %q, want none", p, Kind(p))
		}
	}
	for _, p := range []string{"Dockerfile.prod", "Dockerfile.alpine", "build/web.Dockerfile"} {
		if Kind(p) != KindDockerfile {
			t.Errorf("Kind(%q) = %q, want dockerfile", p, Kind(p))
		}
	}
}

func TestSetupPyPrivateClassifier(t *testing.T) {
	src := "setup(name='secret-tool', author='Ada Lovelace', author_email='ada@python.org',\n" +
		"  classifiers=['Programming Language :: Python', \"Private :: Do Not Upload\"])\n"
	r := Parse("setup.py", []byte(src))
	if !r.Private || len(r.PyPI) != 0 || len(r.People) != 1 {
		t.Errorf("setup.py private classifier: %+v", r)
	}
}

// TestNoSecretInAnyOutput feeds every format a credential and checks that
// the value never reaches the result.
func TestNoSecretInAnyOutput(t *testing.T) {
	const tok = "SYNTHETICTOKEN0123456789"
	inputs := map[string]string{
		".npmrc":         "//npm.kernel.org/:_authToken=" + tok + "\n_auth=" + tok + "\n//r.kernel.org/x/:_password=" + tok + "\n",
		"package.json":   `{"name":"a","publishConfig":{"registry":"https://u:` + tok + `@npm.kernel.org/` + tok + `/?t=` + tok + `"}}`,
		"pyproject.toml": "[[tool.poetry.source]]\nurl = \"https://u:" + tok + "@pypi.kernel.org/" + tok + "/simple\"\n",
		".github/workflows/x.yml": "jobs:\n  a:\n    steps:\n      - run: npm publish --registry https://u:" + tok +
			"@npm.kernel.org/ && twine upload --repository-url https://" + tok + "@p.kernel.org/x/ dist/*\n",
	}
	for path, data := range inputs {
		r := Parse(path, []byte(data))
		out, _ := json.Marshal(r)
		if strings.Contains(string(out), tok) || strings.Contains(string(out), tok[:8]) {
			t.Errorf("%s leaks the credential: %s", path, out)
		}
		if len(r.PrivateRegistries) == 0 {
			t.Errorf("%s: expected a registry host, got %+v", path, r)
		}
	}
}

func TestImageRefEdgeCases(t *testing.T) {
	dg := "sha256:" + strings.Repeat("c3", 32)
	r := Parse(".github/workflows/r.yml", []byte("jobs:\n  a:\n    steps:\n      - run: docker push registry.kernel.org:5443/grp/sub/app:1.0@"+dg+"\n"))
	if len(r.Images) != 1 {
		t.Fatalf("images = %+v", r.Images)
	}
	want := Ref{Host: "registry.kernel.org:5443", Path: "grp/sub/app", Tag: "1.0", Digest: dg, Field: "push"}
	if r.Images[0] != want {
		t.Errorf("image = %+v, want %+v", r.Images[0], want)
	}
}

func TestPersonFalsePositives(t *testing.T) {
	data := `{"name":"x","contributors":[
	  "Jane Doe <https://jane@kernel.org/profile>",
	  "git@github.com:pyorg/repo.git",
	  "Jane <jane@kernel.org/path>",
	  "<your-email>",
	  "${AUTHOR} <${EMAIL}>",
	  "\u2018Jane Roe\u2019 <\u201cjroe@kernel.org\u201d>",
	  "Help <no-reply@kernel.org>",
	  "x <12+jane@users.noreply.github.com>"
	]}`
	r := Parse("package.json", []byte(data))
	want := []Ident{{Name: "Jane Roe", Addr: "jroe@kernel.org", Field: "contributors"}}
	if !reflect.DeepEqual(r.People, want) {
		t.Errorf("people = %+v\nwant %+v", r.People, want)
	}
}
