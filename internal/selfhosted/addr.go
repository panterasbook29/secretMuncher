package selfhosted

import (
	"net/netip"
)

// nonPublic lists every range that is not an ordinary public unicast address.
// Company subdomains often resolve to internal addresses, and connecting to one
// would reach the scan host's own network or a cloud metadata service. These
// are refused unless the rules of engagement list a netblock that holds them.
var nonPublic = mustPrefixes(
	// IPv4
	"0.0.0.0/8",        // "this network", and 0.0.0.0 reaches localhost on Linux
	"10.0.0.0/8",       // RFC 1918
	"100.64.0.0/10",    // CGNAT, also Alibaba metadata 100.100.100.200
	"127.0.0.0/8",      // loopback
	"169.254.0.0/16",   // link-local, cloud metadata 169.254.169.254
	"172.16.0.0/12",    // RFC 1918
	"192.0.0.0/24",     // IETF protocol assignments, Oracle metadata 192.0.0.192
	"192.0.2.0/24",     // TEST-NET-1
	"192.88.99.0/24",   // 6to4 relay anycast
	"192.168.0.0/16",   // RFC 1918
	"198.18.0.0/15",    // benchmarking
	"198.51.100.0/24",  // TEST-NET-2
	"203.0.113.0/24",   // TEST-NET-3
	"224.0.0.0/4",      // multicast
	"240.0.0.0/4",      // reserved, includes 255.255.255.255
	"168.63.129.16/32", // Azure wire server (metadata on a public address)
	// IPv6
	"::/128",          // unspecified
	"::1/128",         // loopback
	"::/96",           // IPv4-compatible (deprecated), may embed a private IPv4
	"::ffff:0:0/96",   // IPv4-mapped
	"::ffff:0:0:0/96", // IPv4-translated
	"64:ff9b::/96",    // NAT64 well-known prefix, embeds an IPv4 address
	"64:ff9b:1::/48",  // NAT64 local use
	"100::/64",        // discard
	"2001::/32",       // Teredo, embeds an IPv4 address
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4, embeds an IPv4 address
	"fc00::/7",        // unique local, includes AWS fd00:ec2::254
	"fe80::/10",       // link-local
	"fec0::/10",       // site-local (deprecated)
	"ff00::/8",        // multicast
)

// neverDial can not be allowed by any policy: the unspecified address connects
// to the local host and multicast cannot carry TCP.
var neverDial = mustPrefixes("0.0.0.0/32", "::/128", "224.0.0.0/4", "ff00::/8")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func inAny(ip netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// IsPublic reports whether ip is an ordinary public unicast address.
func IsPublic(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	if inAny(ip, nonPublic) {
		return false
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// addrAllowed decides one resolved address. It returns the address to dial,
// which is the plain IPv4 form when the policy allowed an IPv4-mapped address
// through its IPv4 netblock.
func addrAllowed(ip netip.Addr, p Policy) (netip.Addr, bool) {
	ip = ip.WithZone("")
	if inAny(ip, neverDial) || inAny(ip.Unmap(), neverDial) {
		return ip, false
	}
	if IsPublic(ip) {
		return ip, true
	}
	if p.AllowsIP(ip) {
		return ip, true
	}
	if ip.Is4In6() {
		v4 := ip.Unmap()
		if p.AllowsIP(v4) {
			return v4, true
		}
	}
	return ip, false
}
