package gitx

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestArgs(t *testing.T) {
	a, err := Args(Opts{})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(a, " ")
	for _, want := range []string{"core.hooksPath=/dev/null", "protocol.file.allow=never", "credential.helper=", "http.lowSpeedLimit=1000"} {
		if !strings.Contains(joined, want) {
			t.Errorf("default args lack %q: %s", want, joined)
		}
	}
	for _, not := range []string{"followRedirects", "curloptResolve", "http.proxy"} {
		if strings.Contains(joined, not) {
			t.Errorf("default args hold %q: %s", not, joined)
		}
	}
	a, err = Args(Opts{PinIP: "git.example.test:443:192.0.2.7", NoRedirects: true, NoProxy: true, AllowFile: true})
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(a, " ")
	for _, want := range []string{"http.followRedirects=false", "http.proxy=", "http.curloptResolve=git.example.test:443:192.0.2.7", "protocol.file.allow=always"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args lack %q: %s", want, joined)
		}
	}
}

func TestPin(t *testing.T) {
	cases := map[string]string{
		Pin("git.example.test", 443, netip.MustParseAddr("192.0.2.7")):        "git.example.test:443:192.0.2.7",
		Pin("git.example.test", 8443, netip.MustParseAddr("2001:db8::1")):     "git.example.test:8443:[2001:db8::1]",
		Pin("git.example.test", 443, netip.MustParseAddr("::ffff:192.0.2.7")): "git.example.test:443:192.0.2.7",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("Pin = %q want %q", got, want)
		}
		if _, err := Args(Opts{PinIP: got}); err != nil {
			t.Errorf("Args refused its own pin %q: %v", got, err)
		}
	}
	for _, bad := range []string{"host", "host:443", ":443:192.0.2.1", "host:0:192.0.2.1", "host:x:192.0.2.1",
		"host:443:not-an-ip", "a b:443:192.0.2.1", "host,evil:443:192.0.2.1", "host:443:192.0.2.1,10.0.0.1"} {
		if _, err := Args(Opts{PinIP: bad}); err == nil {
			t.Errorf("pin %q accepted", bad)
		}
	}
}

// A bad pin never runs git with the pin dropped: the command fails.
func TestCommandBadPinFails(t *testing.T) {
	cmd := Command(context.Background(), t.TempDir(), Opts{PinIP: "bad"}, "version")
	if err := cmd.Run(); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("bad pin ran: %v", err)
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example.test:3128")
	t.Setenv("http_proxy", "http://proxy.example.test:3128")
	env := Env(Opts{})
	for _, want := range []string{"GIT_LFS_SKIP_SMUDGE=1", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_ASKPASS=true"} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %s", want)
		}
	}
	if !slices.Contains(env, "HTTPS_PROXY=http://proxy.example.test:3128") {
		t.Error("operator proxy dropped without NoProxy")
	}
	for _, kv := range Env(Opts{NoProxy: true}) {
		if k, _, _ := strings.Cut(kv, "="); proxyVars[k] {
			t.Errorf("NoProxy kept %s", k)
		}
	}
}

func TestCommandRuns(t *testing.T) {
	out, err := Command(context.Background(), t.TempDir(), Opts{}, "config", "--get", "core.hooksPath").Output()
	if err != nil || strings.TrimSpace(string(out)) != "/dev/null" {
		t.Fatalf("hooksPath = %q, %v", out, err)
	}
}
