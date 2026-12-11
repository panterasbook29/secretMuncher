package pypi

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

func TestExtractAddresses(t *testing.T) {
	cases := []struct {
		in   string
		want []Address
	}{
		// The four shapes seen on PyPI.
		{"Kenneth Reitz <me@kennethreitz.org>", []Address{{Name: "Kenneth Reitz", Email: "me@kennethreitz.org"}}},
		{"Ian Stapleton Cordasco <graffatcolmingov@gmail.com>, Nate Prewitt <nate.prewitt@gmail.com>", []Address{
			{Name: "Ian Stapleton Cordasco", Email: "graffatcolmingov@gmail.com"},
			{Name: "Nate Prewitt", Email: "nate.prewitt@gmail.com"},
		}},
		{"ct@flyingcircus.io", []Address{{Email: "ct@flyingcircus.io"}}},
		{"Microsoft Corporation <azpysdkhelp@microsoft.com> License-Expression: MIT", []Address{
			{Name: "Microsoft Corporation", Email: "azpysdkhelp@microsoft.com"},
		}},
		// Bare lists with each separator seen in the wild.
		{"alice@python.org, bob@python.org", []Address{{Email: "alice@python.org"}, {Email: "bob@python.org"}}},
		{"alice@python.org;bob@python.org", []Address{{Email: "alice@python.org"}, {Email: "bob@python.org"}}},
		{"alice@python.org bob@python.org", []Address{{Email: "alice@python.org"}, {Email: "bob@python.org"}}},
		// A quoted comma stays in the name.
		{`"Doe, Jane" <jane@python.org>, Bob <bob@python.org>`, []Address{
			{Name: "Doe, Jane", Email: "jane@python.org"},
			{Name: "Bob", Email: "bob@python.org"},
		}},
		// Placeholders name nobody.
		{"you@example.com, your.email@gmail.com, a@b.test, x@yourdomain.com, real@python.org", []Address{{Email: "real@python.org"}}},
		// Repeats in any case are dropped. Case is kept.
		{"Alice <Alice@Python.org>, alice@python.org", []Address{{Name: "Alice", Email: "Alice@Python.org"}}},
		// Nothing usable.
		{"", nil},
		{"UNKNOWN", nil},
		{"None", nil},
		{"pkg 1.2.3@4.5", nil},
		{"a@b", nil},
		{"<>", nil},
		{"x..y@python.org", nil},
	}
	for _, c := range cases {
		got := ExtractAddresses(c.in)
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%q:\n got %+v\nwant %+v", c.in, got, c.want)
		}
	}
	// A huge field is cut, not scanned whole.
	long := strings.Repeat("a", 2*maxEmailField) + " tail@python.org"
	if got := ExtractAddresses(long); len(got) != 0 {
		t.Fatalf("scanned past the cap: %+v", got)
	}
}

func TestInfoAddresses(t *testing.T) {
	i := Info{
		Author: "Jane Doe", AuthorEmail: "jane@python.org",
		Maintainer: "A, B", MaintainerEmail: "m@python.org",
	}
	got := i.Addresses()
	want := []Address{
		{Name: "Jane Doe", Email: "jane@python.org", Field: "author_email"},
		// A maintainer field naming two people does not name one address.
		{Email: "m@python.org", Field: "maintainer_email"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%+v", got)
	}
	two := Info{Author: "Jane", AuthorEmail: "a@python.org, b@python.org"}
	for _, a := range two.Addresses() {
		if a.Name != "" {
			t.Fatalf("author name given to one of two addresses: %+v", a)
		}
	}
}

func FuzzExtractAddresses(f *testing.F) {
	for _, s := range []string{
		"Kenneth Reitz <me@kennethreitz.org>",
		"A <a@x.io>, B <b@y.io>",
		"ct@flyingcircus.io",
		"Microsoft Corporation <azpysdkhelp@microsoft.com> License-Expression: MIT",
		`"Doe, Jane" <j@d.io>; x@y.io`,
		"\"unterminated <a@b.io>, c@d.io",
		"<<a@b.io>>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := ExtractAddresses(s)
		seen := map[string]bool{}
		for _, a := range got {
			e := strings.ToLower(a.Email)
			if seen[e] {
				t.Fatalf("duplicate %q", a.Email)
			}
			seen[e] = true
			if strings.Count(a.Email, "@") != 1 || len(a.Email) > 254 || strings.ContainsAny(a.Email, " \t\r\n<>(),;\"") {
				t.Fatalf("bad address %q from %q", a.Email, s)
			}
			if !plausible(a.Email) {
				t.Fatalf("implausible address %q kept", a.Email)
			}
			if strings.ContainsAny(a.Name, "<>\"") || len(a.Name) > 200 || a.Name != strings.TrimSpace(a.Name) {
				t.Fatalf("bad name %q", a.Name)
			}
		}
	})
}

func FuzzDecodeProject(f *testing.F) {
	for _, n := range []string{
		"pypi_project_requests_trimmed.json", "pypi_release_requests_2.32.0_yanked.json",
		"pypi_project_virtualenv_org_ownership.json", "pypi_404.json",
	} {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := DecodeProject(b)
		if err != nil {
			return
		}
		_ = p.Info.Addresses()
		_ = p.Info.RepoRefs()
		_ = registry.Select(p.ReleaseList(), 3)
		checkFiles(t, append(p.URLs, flatten(p.Releases)...))
	})
}

func FuzzDecodeSimple(f *testing.F) {
	b, err := os.ReadFile(filepath.Join("testdata", "pypi_simple_json_requests_trimmed.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte(`{"name":"d","versions":["1"],"files":[{"filename":"d-1.tar.gz","url":"https://files.pythonhosted.org/x","yanked":"r"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := DecodeSimple(b)
		if err != nil {
			return
		}
		rs, _ := s.ReleaseList()
		_ = registry.Select(rs, 3)
		checkFiles(t, s.Files)
	})
}

func flatten(m map[string][]File) []File {
	var out []File
	for _, fs := range m {
		out = append(out, fs...)
	}
	return out
}

// checkFiles asserts that a file handed out for download is on the file host
// over https and has a well-formed digest when it has one.
func checkFiles(t *testing.T, fs []File) {
	c := &Client{Base: DefaultBase}
	for _, f := range fs {
		d, err := c.Download(f)
		if err != nil {
			continue
		}
		u, perr := url.Parse(d.URL)
		host := ""
		if perr == nil {
			host = strings.ToLower(u.Host)
		}
		if perr != nil || u.Scheme != "https" && u.Scheme != "HTTPS" || u.User != nil ||
			host != "files.pythonhosted.org" && host != "pypi.org" {
			t.Fatalf("unsafe URL passed: %q", d.URL)
		}
		if d.Digest != "" && len(d.Digest) != len("sha256:")+64 {
			t.Fatalf("bad digest %q", d.Digest)
		}
	}
}

func TestExtractAddressesReservedSubdomains(t *testing.T) {
	got := ExtractAddresses("a@mail.example.com, b@dev.example.org, c@x.example.net, real@python.org")
	if fmt.Sprint(got) != fmt.Sprint([]Address{{Email: "real@python.org"}}) {
		t.Fatalf("%+v", got)
	}
}
