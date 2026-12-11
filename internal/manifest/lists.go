package manifest

import (
	"regexp"
	"strings"
)

// reOwner is a CODEOWNERS user ("@jdoe") or team / group owner
// ("@acme/security", "@group/subgroup/team"). It accepts the GitHub and
// GitLab character sets: letters, digits, "-", "_" and ".".
var reOwner = regexp.MustCompile(`^@([A-Za-z0-9][A-Za-z0-9_.-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}){0,5})$`)

// parseCodeowners reads the owners of each rule. GitLab section headers
// ("[Docs]", "^[Docs][2] @owner") are skipped with their default owners.
func parseCodeowners(b *builder, text string) {
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "[") || strings.HasPrefix(f[0], "^[") {
			continue
		}
		for _, o := range f[1:] {
			if strings.HasPrefix(o, "#") {
				break
			}
			if m := reOwner.FindStringSubmatch(o); m != nil {
				login := strings.ToLower(m[1])
				if !isTemplate(login) && !strings.HasSuffix(login, ".") && !strings.HasSuffix(login, "-") {
					b.login("codeowners", login)
				}
				continue
			}
			b.person("codeowners", "", o)
		}
	}
}

// reMarkdownMail is "[Name](mailto:addr)".
var reMarkdownMail = regexp.MustCompile(`^\[([^\]]*)\]\(mailto:([^)\s]+)\)`)

// reListMarker is a Markdown bullet or number at the start of a line.
var reListMarker = regexp.MustCompile(`^(?:[*+-]|\d{1,4}[.)])\s+`)

// reMaintainersTag is the "M:" / "R:" tag of a kernel-style MAINTAINERS
// file. Other tags (L: lists, W: web, S: status) are not people.
var reMaintainersTag = regexp.MustCompile(`^([A-Z]):\s*`)

// licenseWords mark a license or copyright header line, which names a
// rights holder rather than a contributor.
var licenseWords = []string{"copyright", "license", "licence", "spdx", "(c)", "\u00a9", "all rights reserved"}

// parsePeopleList reads AUTHORS, CONTRIBUTORS and MAINTAINERS files: one
// "Name <addr>", "Name (addr)" or bare address per line, optionally as a
// Markdown list item.
func parsePeopleList(b *builder, text, field string) {
	for _, l := range lines(text) {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "=") || !strings.Contains(t, "@") {
			continue
		}
		lower := strings.ToLower(t)
		if containsAny(lower, licenseWords) {
			continue
		}
		if m := reMaintainersTag.FindStringSubmatch(t); m != nil {
			if m[1] != "M" && m[1] != "R" {
				continue
			}
			t = t[len(m[0]):]
		}
		t = reListMarker.ReplaceAllString(t, "")
		if m := reMarkdownMail.FindStringSubmatch(t); m != nil {
			b.person(field, m[1], m[2])
			continue
		}
		name, addr := splitPerson(t)
		b.person(field, name, addr)
	}
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// reMailmapEntry is one "[Name] <addr>" part of a .mailmap line.
var reMailmapEntry = regexp.MustCompile(`([^<>#]*)<([^<>]*)>`)

// parseMailmap reads .mailmap lines ("Proper Name <proper@x> Commit Name
// <commit@x>" and the shorter forms). Every real address on a line is a
// person, named by the line's first name. A forge noreply address on the
// same line is kept as the Alias. Other personal aliases are not joined.
func parseMailmap(b *builder, text string) {
	for _, l := range lines(text) {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		name, noreply := "", ""
		var addrs []string
		for _, m := range reMailmapEntry.FindAllStringSubmatch(t, 4) {
			if n := cleanName(m[1]); name == "" && n != "" {
				name = n
			}
			a, ok := normAddr(m[2])
			switch {
			case !ok:
			case forgeNoreply(a):
				if noreply == "" {
					noreply = a
				}
			default:
				addrs = append(addrs, a)
			}
		}
		for _, a := range addrs {
			b.alias(name, a, noreply)
		}
	}
}
