package manifest

import (
	"regexp"
	"strings"
)

// Image reference grammar (distribution/reference), kept strict: an upper
// case path, a bad tag or a malformed digest makes the whole reference
// invalid rather than half-parsed.
var (
	reImgComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	reImgTag       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	reImgDigest    = regexp.MustCompile(`^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$`)
)

// dockerHub are the Docker Hub registry names, all stored as "docker.io".
var dockerHub = map[string]bool{"docker.io": true, "index.docker.io": true, "registry-1.docker.io": true,
	"registry.hub.docker.com": true}

// publicRegistries host images of many unrelated owners. A reference to one
// is not a private registry lead. A per-tenant registry (*.azurecr.io,
// *.dkr.ecr.*.amazonaws.com, *.pkg.dev, registry.<company>) is.
var publicRegistries = map[string]bool{"docker.io": true, "ghcr.io": true, "quay.io": true, "gcr.io": true,
	"mcr.microsoft.com": true, "public.ecr.aws": true, "registry.k8s.io": true, "k8s.gcr.io": true,
	"registry.gitlab.com": true, "docker.elastic.co": true, "nvcr.io": true, "registry.access.redhat.com": true,
	"registry.redhat.io": true, "cgr.dev": true, "lscr.io": true}

// dropTemplatedTag cuts a tag or digest written as a template
// ("ghcr.io/acme/app:${{ github.sha }}", "acme/app:$VERSION",
// "python:${PY}-slim"). The repository is still known, and it is the part
// that says who publishes. A template anywhere in the host or path leaves s
// as it is, so parseRef rejects it.
func dropTemplatedTag(s string) string {
	k := strings.IndexAny(s, "${<%")
	if k < 0 || strings.ContainsRune(s[k:], '/') {
		return s
	}
	head := s[:k]
	if at := strings.IndexByte(head, '@'); at >= 0 {
		return s[:at]
	}
	c := strings.LastIndexByte(head, ':')
	if c <= 0 || c < strings.LastIndexByte(head, '/') {
		return s
	}
	return s[:c]
}

// parseRef parses [host[:port]/]path[:tag][@digest].
func parseRef(s string) (Ref, bool) {
	s = dropTemplatedTag(strings.TrimSpace(s))
	if s == "" || len(s) > 512 || isTemplate(s) || strings.ContainsAny(s, " \t\"'*&") {
		return Ref{}, false
	}
	var r Ref
	if name, dg, ok := strings.Cut(s, "@"); ok {
		if !reImgDigest.MatchString(dg) {
			return Ref{}, false
		}
		s, r.Digest = name, dg
	}
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		if !reImgTag.MatchString(s[i+1:]) {
			return Ref{}, false
		}
		s, r.Tag = s[:i], s[i+1:]
	}
	parts := strings.Split(s, "/")
	r.Host = "docker.io"
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		h, ok := hostPort(parts[0])
		if !ok {
			return Ref{}, false
		}
		r.Host, parts = h, parts[1:]
	}
	if dockerHub[r.Host] {
		r.Host = "docker.io"
		if len(parts) == 1 {
			parts = []string{"library", parts[0]}
		}
		r.Official = parts[0] == "library"
	}
	for _, c := range parts {
		if !reImgComponent.MatchString(c) {
			return Ref{}, false
		}
	}
	r.Path = strings.Join(parts, "/")
	if len(r.Host)+1+len(r.Path) > 255 {
		return Ref{}, false
	}
	return r, true
}

// image adds an image reference and, for a per-tenant registry, the
// registry host as a lead.
func (b *builder) imageRef(field, raw string) bool {
	r, ok := parseRef(raw)
	if !ok {
		return false
	}
	r.Field = field
	b.image(r)
	if !publicRegistries[r.Host] {
		b.registry(Host{Host: r.Host, Kind: "docker", Field: field})
	}
	return true
}

// dockerLogical joins continuation lines and drops comment lines, as the
// Dockerfile parser does. It honors the "# escape=`" parser directive.
func dockerLogical(text string) []string {
	ls := lines(text)
	esc := `\`
	for _, l := range ls {
		t := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(l), " ", ""))
		if !strings.HasPrefix(t, "#") {
			break
		}
		if t == "#escape=`" {
			esc = "`"
		}
	}
	// A builder, not "cur += ...": 256 KB of continuation lines would
	// otherwise copy the growing line once per line.
	var out []string
	var cur strings.Builder
	cont := false
	for _, l := range ls {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") || (t == "" && cont) {
			continue
		}
		if strings.HasSuffix(t, esc) {
			cur.WriteString(strings.TrimSuffix(t, esc))
			cur.WriteByte(' ')
			cont = true
			continue
		}
		cur.WriteString(t)
		out = append(out, cur.String())
		cur.Reset()
		cont = false
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// parseDockerfile reads FROM (base images) and the maintainer: the
// MAINTAINER instruction and the maintainer / OCI authors labels.
func parseDockerfile(b *builder, text string) {
	stages := map[string]bool{}
	for _, l := range dockerLogical(text) {
		instr, rest, _ := strings.Cut(l, " ")
		rest = strings.TrimSpace(rest)
		switch strings.ToUpper(instr) {
		case "FROM":
			f := strings.Fields(rest)
			for len(f) > 0 && strings.HasPrefix(f[0], "--") {
				f = f[1:]
			}
			if len(f) == 0 {
				continue
			}
			img := f[0]
			if len(f) == 3 && strings.EqualFold(f[1], "as") {
				stages[strings.ToLower(f[2])] = true
			}
			if strings.EqualFold(img, "scratch") || stages[strings.ToLower(img)] {
				continue
			}
			b.imageRef("from", img)
		case "MAINTAINER":
			name, addr := splitPerson(rest)
			b.person("maintainer", name, addr)
		case "LABEL":
			for _, kv := range labelPairs(rest) {
				k := strings.ToLower(kv[0])
				switch k {
				case "maintainer", "org.opencontainers.image.authors", "authors":
					for _, p := range splitComma(kv[1]) {
						name, addr := splitPerson(p)
						b.person("label "+k, name, addr)
					}
				}
			}
		}
	}
}

// labelPairs reads LABEL k=v k2="v 2" pairs, and the legacy "LABEL k v"
// form, in the order written so the people come out in a stable order.
func labelPairs(s string) [][2]string {
	var out [][2]string
	if !strings.Contains(s, "=") {
		if k, v, ok := strings.Cut(s, " "); ok {
			out = append(out, [2]string{k, unquote(v)})
		}
		return out
	}
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || strings.ContainsAny(s[:eq], " \t") {
			return out
		}
		k := unquote(s[:eq])
		s = s[eq+1:]
		var v string
		if s != "" && (s[0] == '"' || s[0] == '\'') {
			end := strings.IndexByte(s[1:], s[0])
			if end < 0 {
				return out
			}
			v, s = s[1:1+end], s[2+end:]
		} else {
			end := strings.IndexAny(s, " \t")
			if end < 0 {
				end = len(s)
			}
			v, s = s[:end], s[end:]
		}
		out = append(out, [2]string{k, v})
	}
	return out
}
