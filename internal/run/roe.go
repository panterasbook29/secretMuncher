package run

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// RoE is the optional rules-of-engagement file (roe.json). It only adds to
// what --active allows: an explicit host and netblock allow-list, extra ports,
// and two opt-in behaviours. Without --active none of it is used.
type RoE struct {
	// Hosts lists host names in scope. "*.example.com" matches every
	// subdomain of example.com but not example.com itself.
	Hosts []string `json:"hosts,omitempty"`
	// Netblocks lists CIDR prefixes (a bare address is one host). An address
	// in a listed netblock may be contacted even when it is private.
	Netblocks []string `json:"netblocks,omitempty"`
	// Ports lists ports beyond 80 and 443 that may be contacted.
	Ports []int `json:"ports,omitempty"`
	// DotgitAll probes every in-scope host for an exposed .git directory,
	// not only hosts that look like web servers.
	DotgitAll bool `json:"dotgit_all,omitempty"`
	// InsecureTLS accepts invalid certificates on company hosts.
	InsecureTLS bool `json:"insecure_tls,omitempty"`

	prefixes []netip.Prefix
}

// maxRoEBytes bounds the file read. A real RoE is a few kilobytes.
const maxRoEBytes = 1 << 20

// LoadRoE reads and validates an RoE file. Unknown fields are rejected so a
// misspelt key cannot silently widen or narrow the scope.
func LoadRoE(path string) (*RoE, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("roe file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRoEBytes+1))
	if err != nil {
		return nil, fmt.Errorf("roe file %s: %w", path, err)
	}
	if len(b) > maxRoEBytes {
		return nil, fmt.Errorf("roe file %s: larger than %d bytes", path, maxRoEBytes)
	}
	r, err := ParseRoE(b)
	if err != nil {
		return nil, fmt.Errorf("roe file %s: %w", path, err)
	}
	return r, nil
}

// ParseRoE decodes and validates the JSON form of an RoE file.
func ParseRoE(b []byte) (*RoE, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r RoE
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("parse JSON: trailing data after the object")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

func (r *RoE) validate() error {
	hosts := make([]string, 0, len(r.Hosts))
	for _, h := range r.Hosts {
		n, err := normHostPattern(h)
		if err != nil {
			return err
		}
		hosts = append(hosts, n)
	}
	r.Hosts = hosts
	r.prefixes = r.prefixes[:0]
	for _, nb := range r.Netblocks {
		p, err := parseNetblock(nb)
		if err != nil {
			return err
		}
		r.prefixes = append(r.prefixes, p)
	}
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("ports: %d is not in 1-65535", p)
		}
	}
	return nil
}

// normHostPattern lower-cases a host entry and rejects anything that is not a
// plain DNS name, so URLs, ports and paths do not end up in the allow-list.
func normHostPattern(h string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	name, wild := strings.CutPrefix(n, "*.")
	if !validHostname(name) {
		return "", fmt.Errorf("hosts: %q is not a host name (want e.g. git.example.com or *.example.com)", h)
	}
	if wild && !strings.Contains(name, ".") {
		return "", fmt.Errorf("hosts: %q is too broad (a wildcard needs a registrable domain)", h)
	}
	return n, nil
}

func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false // addresses belong in netblocks
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// parseNetblock accepts a CIDR prefix or a bare address. A prefix with host
// bits set is rejected because it usually means a typo in the mask.
func parseNetblock(s string) (netip.Prefix, error) {
	t := strings.TrimSpace(s)
	if !strings.Contains(t, "/") {
		a, err := netip.ParseAddr(t)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("netblocks: %q is not a CIDR prefix or an address", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(t)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("netblocks: %q is not a CIDR prefix", s)
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("netblocks: %q has host bits set (did you mean %s?)", s, p.Masked())
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("netblocks: %q is an IPv4-mapped IPv6 prefix, write the IPv4 form", s)
	}
	if p.Bits() < minNetblockBits {
		// A listed netblock also unlocks private addresses, so 0.0.0.0/0 would
		// open loopback and cloud metadata to every in-scope request.
		return netip.Prefix{}, fmt.Errorf("netblocks: %q is too broad (at least /%d)", s, minNetblockBits)
	}
	return p, nil
}

// minNetblockBits is the shortest prefix accepted. No single company owns
// more than a /8, and anything shorter is almost always a typo.
const minNetblockBits = 8

// HasScope reports whether the file lists hosts or netblocks. When it does,
// that list decides which company hosts are in scope.
func (r *RoE) HasScope() bool {
	return r != nil && (len(r.Hosts) > 0 || len(r.prefixes) > 0)
}

// AllowsHost reports whether host is listed explicitly. A nil RoE and an RoE
// without hosts list nothing, so callers fall back to the seed-domain rule.
func (r *RoE) AllowsHost(host string) bool {
	if r == nil {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	// Only a plain DNS name can match. A port, a path, a "*." pattern or a
	// control character must not satisfy a wildcard by its suffix.
	if !validHostname(h) {
		return false
	}
	for _, pat := range r.Hosts {
		if suffix, wild := strings.CutPrefix(pat, "*."); wild {
			if strings.HasSuffix(h, "."+suffix) {
				return true
			}
			continue
		}
		if h == pat {
			return true
		}
	}
	return false
}

// AllowsIP reports whether ip is inside a listed netblock. IPv4-mapped IPv6
// addresses are compared in their IPv4 form, so ::ffff:10.0.0.1 cannot slip
// past a policy written for 10.0.0.0/8 or be allowed by an IPv6 rule alone.
func (r *RoE) AllowsIP(ip netip.Addr) bool {
	if r == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	for _, p := range r.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ExtraPorts returns the listed ports, sorted and without duplicates.
func (r *RoE) ExtraPorts() []int {
	if r == nil {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, p := range r.Ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}
