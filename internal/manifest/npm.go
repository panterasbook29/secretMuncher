package manifest

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// npm package names. Scoped names were always lower case, so an upper-case
// scoped name is invalid. Unscoped legacy names may hold upper case and are
// kept exactly as written ("Express" and "express" are different packages).
var (
	reNpmScoped = regexp.MustCompile(`^@[a-z0-9~-][a-z0-9._~-]*/[a-z0-9~-][a-z0-9._~-]*$`)
	reNpmPlain  = regexp.MustCompile(`^[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)
)

// publicNpm are the public npm registries and mirrors. Anything else is a
// private registry lead.
var publicNpm = map[string]bool{"registry.npmjs.org": true, "registry.npmjs.com": true, "registry.yarnpkg.com": true,
	"registry.npmmirror.com": true, "registry.npm.taobao.org": true}

func validNpmName(s string) bool {
	if len(s) == 0 || len(s) > 214 || isTemplate(s) {
		return false
	}
	if s[0] == '@' {
		return reNpmScoped.MatchString(s)
	}
	return reNpmPlain.MatchString(s) && s != "node_modules" && s != "favicon.ico"
}

// parsePackageJSON reads name, private, publishConfig.registry, author,
// contributors and maintainers. Keys are matched exactly (encoding/json
// struct decoding would also accept "NAME").
func parsePackageJSON(b *builder, text string) {
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &top) != nil {
		return
	}
	b.r.Private = truthy(top["private"])
	reg := ""
	var pc map[string]json.RawMessage
	if json.Unmarshal(top["publishConfig"], &pc) == nil {
		if u, ok := jsonString(pc["registry"]); ok {
			if h, ok := urlHost(u); ok && !publicNpm[h] {
				reg = h
				b.registry(Host{Host: h, Kind: "npm", Field: "publishConfig.registry"})
			}
		}
	}
	if n, ok := jsonString(top["name"]); ok && validNpmName(n) {
		b.npm(Name{Name: n, Registry: reg, Field: "name"})
	}
	jsonPerson(b, "author", top["author"])
	for _, f := range []string{"contributors", "maintainers"} {
		var list []json.RawMessage
		if json.Unmarshal(top[f], &list) == nil {
			for _, p := range list {
				jsonPerson(b, f, p)
			}
		}
	}
}

// truthy follows npm, which refuses to publish when "private" is truthy.
// Only true and the string "true" count, the shapes seen in practice.
func truthy(raw json.RawMessage) bool {
	var v bool
	if json.Unmarshal(raw, &v) == nil {
		return v
	}
	s, ok := jsonString(raw)
	return ok && strings.EqualFold(strings.TrimSpace(s), "true")
}

func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// jsonPerson reads the npm person forms: "Name <addr> (url)" or
// {"name": ..., "email": ...}.
func jsonPerson(b *builder, field string, raw json.RawMessage) {
	if s, ok := jsonString(raw); ok {
		name, addr := splitPerson(s)
		b.person(field, name, addr)
		return
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return
	}
	name, _ := jsonString(obj["name"])
	addr, ok := jsonString(obj["email"])
	if !ok {
		return
	}
	if n, a := splitPerson(addr); a != "" && n == "" {
		addr = a // "email": "<jane@...>"
	}
	b.person(field, name, addr)
}

// parseNpmrc reads registry settings. A ".npmrc" holds credentials: the
// value of a "//host/:_authToken" (or _password, _auth) line is never read,
// only the host in its key.
func parseNpmrc(b *builder, text string) {
	for _, l := range lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		key, val, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		switch {
		case strings.HasPrefix(key, "//"):
			if h, ok := npmrcKeyHost(key); ok && !publicNpm[h] {
				b.registry(Host{Host: h, Kind: "npm", Field: ".npmrc auth"})
			}
		case key == "registry":
			if h, ok := urlHost(unquote(val)); ok && !publicNpm[h] {
				b.registry(Host{Host: h, Kind: "npm", Field: ".npmrc registry"})
			}
		case strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry"):
			scope := strings.TrimSuffix(key[1:], ":registry")
			if !reNpmScoped.MatchString("@" + scope + "/x") {
				continue
			}
			if h, ok := urlHost(unquote(val)); ok && !publicNpm[h] {
				b.registry(Host{Host: h, Kind: "npm", Scope: scope, Field: ".npmrc scope registry"})
			}
		}
	}
}

// npmrcKeyHost takes the host out of "//host[:port]/path/:_authToken".
func npmrcKeyHost(key string) (string, bool) {
	rest := key[2:]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	} else if i := strings.Index(rest, ":_"); i >= 0 {
		rest = rest[:i]
	}
	return hostPort(rest)
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

// urlHost returns host[:port] of an http(s) URL. It drops userinfo, path and
// query, because a token can sit in any of them.
func urlHost(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || isTemplate(raw) {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	return hostPort(u.Host[strings.LastIndexByte(u.Host, '@')+1:])
}

// hostPort validates "host" or "host:port" and lower-cases it.
func hostPort(s string) (string, bool) {
	s = strings.ToLower(s)
	host, port, hasPort := strings.Cut(s, ":")
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", false
		}
	}
	host = strings.TrimSuffix(host, ".")
	if host != "localhost" && !validDomain(host) && !validIPv4(host) {
		return "", false
	}
	if hasPort {
		return host + ":" + port, true
	}
	return host, true
}

func validIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != p {
			return false
		}
	}
	return true
}
