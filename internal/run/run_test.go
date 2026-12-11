package run

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The new settings survive run.json, and switching them off removes them.
func TestConfigRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	d, err := Create(dir, Config{Company: "Example Corp", Domains: []string{"example.com"}, Active: true,
		Sources: map[string]bool{"npm": false}, RoE: "/abs/roe.json"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Config.Active || got.Config.RoE != "/abs/roe.json" || got.Config.SourceEnabled("npm") || !got.Config.SourceEnabled("pypi") {
		t.Fatalf("after open: %+v", got.Config)
	}
	d.Config.Active = false
	d.Config.RoE = ""
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"active"`) || strings.Contains(string(b), `"roe"`) {
		t.Fatalf("off settings still written:\n%s", b)
	}
	if got, _ = Open(dir); got.Config.Active {
		t.Fatal("--active=false did not stick")
	}
}

// A run.json written before these settings existed opens with them off.
func TestOpenLegacyRunJSON(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"company":"Example Corp","domains":["example.com"],"created":"2026-01-01T00:00:00Z","profile":"training"}`
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(legacy), 0o640); err != nil {
		t.Fatal(err)
	}
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := d.Config
	if c.Active || c.RoE != "" || c.Sources != nil || c.Profile != "training" || !c.SourceEnabled("gitlab") {
		t.Fatalf("legacy config: %+v", c)
	}
}

func TestSetSources(t *testing.T) {
	known := []string{"npm", "pypi", "gitlab", "npm"}
	var c Config
	changed, err := c.SetSources([]string{"gitlab"}, []string{"npm", " pypi"}, known)
	if err != nil || !changed {
		t.Fatalf("changed %v err %v", changed, err)
	}
	want := map[string]bool{"gitlab": true, "npm": false, "pypi": false}
	if !reflect.DeepEqual(c.Sources, want) {
		t.Fatalf("sources %v", c.Sources)
	}
	if changed, err = c.SetSources(nil, []string{"npm"}, known); err != nil || changed {
		t.Fatalf("repeat: changed %v err %v", changed, err)
	}
	if changed, err = c.SetSources([]string{"npm"}, nil, known); err != nil || !changed || !c.SourceEnabled("npm") {
		t.Fatalf("re-enable: changed %v err %v", changed, err)
	}

	_, err = c.SetSources([]string{"npmm"}, nil, known)
	if err == nil || !strings.Contains(err.Error(), "gitlab, npm, pypi") {
		t.Fatalf("unknown source error does not list the known ones: %v", err)
	}
	if _, err = c.SetSources([]string{"npm"}, []string{"npm"}, known); err == nil {
		t.Fatal("same source enabled and disabled")
	}
	if _, err = (&Config{}).SetSources([]string{"npm"}, nil, nil); err == nil || !strings.Contains(err.Error(), "no collector declares") {
		t.Fatalf("no known sources: %v", err)
	}
	// A failed call leaves the config as it was.
	if !reflect.DeepEqual(c.Sources, map[string]bool{"gitlab": true, "npm": true, "pypi": false}) {
		t.Fatalf("sources changed by a failed call: %v", c.Sources)
	}
}

func writeRoE(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadRoE(t *testing.T) {
	p := writeRoE(t, `{
		"hosts": ["git.example.com", "*.ci.example.com", "Build.Example.com."],
		"netblocks": ["10.20.0.0/16", "2001:db8::/32", "192.0.2.7"],
		"ports": [8443, 8080, 8443],
		"dotgit_all": true,
		"insecure_tls": true
	}`)
	r, err := LoadRoE(p)
	if err != nil {
		t.Fatal(err)
	}
	if !r.DotgitAll || !r.InsecureTLS || !r.HasScope() {
		t.Fatalf("flags: %+v", r)
	}
	for host, want := range map[string]bool{
		"git.example.com":          true,
		"GIT.example.com.":         true,
		"build.example.com":        true,
		"a.ci.example.com":         true,
		"a.b.ci.example.com":       true,
		"ci.example.com":           false, // the wildcard does not cover the apex
		"evilci.example.com":       false,
		"git.example.com.evil":     false,
		"example.com":              false,
		"":                         false,
		"*.ci.example.com":         false,
		"evil.com/.ci.example.com": false,
		"x\x00.ci.example.com":     false,
		"git.example.com:443":      false,
	} {
		if r.AllowsHost(host) != want {
			t.Errorf("AllowsHost(%q) = %v", host, !want)
		}
	}
	for ip, want := range map[string]bool{
		"10.20.3.4":        true,
		"::ffff:10.20.3.4": true,
		"10.21.0.1":        false,
		"2001:db8::1":      true,
		"192.0.2.7":        true,
		"192.0.2.8":        false,
		"fe80::1%eth0":     false,
	} {
		if r.AllowsIP(netip.MustParseAddr(ip)) != want {
			t.Errorf("AllowsIP(%s) = %v", ip, !want)
		}
	}
	if !reflect.DeepEqual(r.ExtraPorts(), []int{8080, 8443}) {
		t.Fatalf("ports %v", r.ExtraPorts())
	}
	var none *RoE
	if none.AllowsHost("git.example.com") || none.AllowsIP(netip.MustParseAddr("10.0.0.1")) || none.HasScope() || none.ExtraPorts() != nil {
		t.Fatal("a nil RoE allows something")
	}
	empty, err := ParseRoE([]byte(`{}`))
	if err != nil || empty.HasScope() || empty.AllowsHost("git.example.com") {
		t.Fatalf("empty RoE: %+v %v", empty, err)
	}
}

// Bad files are refused with an error that names the problem.
func TestLoadRoERejects(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"hosts": ["https://git.example.com/"]}`, "not a host name"},
		{`{"hosts": ["git.example.com:8443"]}`, "not a host name"},
		{`{"hosts": ["10.0.0.1"]}`, "not a host name"},
		{`{"hosts": ["*.com"]}`, "too broad"},
		{`{"hosts": [""]}`, "not a host name"},
		{`{"netblocks": ["10.0.0.0/33"]}`, "not a CIDR"},
		{`{"netblocks": ["10.0.0.1/8"]}`, "host bits set (did you mean 10.0.0.0/8?)"},
		{`{"netblocks": ["corp-lan"]}`, "not a CIDR"},
		{`{"netblocks": ["::ffff:10.0.0.0/104"]}`, "IPv4-mapped"},
		{`{"netblocks": ["0.0.0.0/0"]}`, "too broad"},
		{`{"netblocks": ["::/0"]}`, "too broad"},
		{`{"netblocks": ["128.0.0.0/1"]}`, "too broad"},
		{`{"ports": [0]}`, "not in 1-65535"},
		{`{"ports": [65536]}`, "not in 1-65535"},
		{`{"port": [8080]}`, `unknown field "port"`},
		{`{"active": true}`, `unknown field "active"`},
		{`hosts: [git.example.com]`, "parse JSON"},
		{`{} {}`, "trailing data"},
		{`{"ports": ["8080"]}`, "parse JSON"},
	} {
		_, err := LoadRoE(writeRoE(t, c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "roe.json") {
			t.Errorf("%s: err %v, want it to name the file and contain %q", c.body, err, c.want)
		}
	}
	if _, err := LoadRoE(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
	big := `{"hosts": ["` + strings.Repeat("a", maxRoEBytes) + `"]}`
	if _, err := LoadRoE(writeRoE(t, big)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized file: %v", err)
	}
}

// Whatever the bytes, a parsed RoE holds only valid entries, and its
// matchers never panic.
func FuzzParseRoE(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"hosts":["git.example.com","*.example.org"],"netblocks":["10.0.0.0/8","2001:db8::/32","192.0.2.1"],"ports":[8080],"dotgit_all":true,"insecure_tls":false}`,
		`{"netblocks":["::ffff:1.2.3.4"]}`,
		`{"hosts":["*.*.example.com"]}`,
		`[]`,
	} {
		f.Add([]byte(s), "git.example.com", "10.1.2.3")
	}
	f.Fuzz(func(t *testing.T, b []byte, host, ip string) {
		r, err := ParseRoE(b)
		if err != nil {
			return
		}
		for _, h := range r.Hosts {
			if again, err := normHostPattern(h); err != nil || again != h {
				t.Fatalf("stored host %q does not re-validate: %q %v", h, again, err)
			}
		}
		for _, p := range r.ExtraPorts() {
			if p < 1 || p > 65535 {
				t.Fatalf("port %d kept", p)
			}
		}
		if len(r.prefixes) != len(r.Netblocks) {
			t.Fatalf("%d netblocks, %d prefixes", len(r.Netblocks), len(r.prefixes))
		}
		for _, p := range r.prefixes {
			if p.Bits() < minNetblockBits || p.Masked() != p {
				t.Fatalf("netblock %s kept", p)
			}
		}
		r.AllowsHost(host)
		if a, err := netip.ParseAddr(ip); err == nil {
			// The mapped and plain forms of an IPv4 address get one answer.
			if a.Is4() && r.AllowsIP(a) != r.AllowsIP(netip.AddrFrom16(a.As16())) {
				t.Fatalf("AllowsIP differs for %s and its IPv4-mapped form", a)
			}
		}
	})
}
