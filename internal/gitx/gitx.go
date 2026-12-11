// Package gitx builds the hardened git command every collector runs. Git is
// pointed at untrusted remotes and untrusted repositories, so it runs with no
// user or system config, no hooks, no credential helper, no prompts, no lazy
// blob fetches and no LFS downloads.
package gitx

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Opts tighten the transport for remotes on hosts of the assessed company
// (self-hosted forges), where the Go-side IP and redirect checks must also
// hold for git.
type Opts struct {
	// PinIP is a curl RESOLVE entry "host:port:address" (see Pin). Git then
	// connects to that address for host:port instead of resolving the name
	// itself, so the address checked in Go is the one git uses.
	PinIP string
	// NoRedirects refuses every HTTP redirect. Not for github.com, where a
	// renamed repository redirects.
	NoRedirects bool
	// NoProxy ignores proxy settings from the environment.
	NoProxy bool
	// AllowFile permits file:// remotes. Only tests that clone local
	// fixture repositories set it.
	AllowFile bool
}

// Pin formats a PinIP entry. An IPv6 address is bracketed, as curl expects.
func Pin(host string, port int, ip netip.Addr) string {
	a := ip.Unmap().String()
	if ip.Unmap().Is6() {
		a = "[" + a + "]"
	}
	return host + ":" + strconv.Itoa(port) + ":" + a
}

// checkPin rejects a PinIP entry that git would read as something else: a
// value with a separator or space could smuggle a second entry or option.
func checkPin(p string) error {
	host, rest, ok := strings.Cut(p, ":")
	if !ok || host == "" || strings.ContainsAny(host, " ,\t\r\n[]") {
		return fmt.Errorf("gitx: bad pin host in %q", p)
	}
	port, addr, ok := strings.Cut(rest, ":")
	if n, err := strconv.Atoi(port); !ok || err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("gitx: bad pin port in %q", p)
	}
	addr = strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
	if _, err := netip.ParseAddr(addr); err != nil {
		return fmt.Errorf("gitx: bad pin address in %q", p)
	}
	return nil
}

// Args returns the -c options that come before every git subcommand.
func Args(o Opts) ([]string, error) {
	fileProto := "never"
	if o.AllowFile {
		fileProto = "always"
	}
	a := []string{"-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=" + fileProto, "-c", "credential.helper=",
		// A stalled transfer (under 1 KB/s for a minute) fails instead of holding a worker forever.
		"-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=60"}
	if o.NoRedirects {
		a = append(a, "-c", "http.followRedirects=false")
	}
	if o.NoProxy {
		a = append(a, "-c", "http.proxy=")
	}
	if o.PinIP != "" {
		if err := checkPin(o.PinIP); err != nil {
			return nil, err
		}
		a = append(a, "-c", "http.curloptResolve="+o.PinIP)
	}
	return a, nil
}

// proxyVars are the variables curl and git read a proxy from.
var proxyVars = map[string]bool{
	"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
}

// Env returns the environment for git: the process environment (minus proxy
// variables under NoProxy) plus the fixed hardening variables.
func Env(o Opts) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if o.NoProxy && proxyVars[k] {
			continue
		}
		env = append(env, kv)
	}
	// GIT_NO_LAZY_FETCH: a partial mirror must never fetch blobs one by one behind our back.
	// GIT_LFS_SKIP_SMUDGE: a stray git-lfs install must never pull large files.
	return append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ASKPASS=true", "GIT_NO_LAZY_FETCH=1", "GIT_LFS_SKIP_SMUDGE=1")
}

// Command returns a git command with the hardened options and environment.
// An invalid PinIP yields a command that fails on Run with the reason, so a
// caller never runs git with a pin silently dropped.
func Command(ctx context.Context, dir string, o Opts, args ...string) *exec.Cmd {
	base, err := Args(o)
	if err != nil {
		cmd := exec.CommandContext(ctx, "git", "--invalid-pin")
		cmd.Err = err
		return cmd
	}
	cmd := exec.CommandContext(ctx, "git", append(base, args...)...)
	cmd.Dir = dir
	cmd.Env = Env(o)
	return cmd
}
