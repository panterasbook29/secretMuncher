package npm

import (
	"strings"
)

// Roles of a Contact.
const (
	RoleMaintainer  = "maintainer"  // packument or version maintainers[]
	RoleAuthor      = "author"      // author field
	RoleContributor = "contributor" // contributors[]
	RolePublisher   = "publisher"   // _npmUser
	RoleApprover    = "approver"    // _npmUser.approver under trusted publishing
)

// Contact is one person named by a package, with where it was found.
type Contact struct {
	Name  string // npm username for maintainers, publishers and approvers
	Email string
	URL   string
	Role  string
	// Version is the first version (in version order) that names this
	// contact, "" for the top level of the packument.
	Version string
	// Verified is true for the registry's account email (maintainers,
	// publisher, approver). Author and contributor entries are self-declared.
	Verified bool
	// Bot marks CI and automation identities. They tie no person to anything.
	Bot bool
}

// Contacts returns everyone the packument names, top level first, then each
// version in version order, without repeats of the same role, name and email.
func (p *Packument) Contacts() []Contact {
	c := contactSet{seen: map[string]bool{}}
	c.add(p.Maintainers, RoleMaintainer, "", true)
	c.addOne(p.Author, RoleAuthor, "", false)
	c.add(p.Contributors, RoleContributor, "", false)
	for _, k := range p.VersionKeys() {
		c.version(p.Versions[k], k)
	}
	return c.out
}

// Contacts returns everyone one version document names.
func (v *Version) Contacts() []Contact {
	c := contactSet{seen: map[string]bool{}}
	c.version(v, string(v.Version))
	return c.out
}

type contactSet struct {
	seen map[string]bool
	out  []Contact
}

func (c *contactSet) version(v *Version, ver string) {
	c.add(v.Maintainers, RoleMaintainer, ver, true)
	c.addOne(v.Author, RoleAuthor, ver, false)
	c.add(v.Contributors, RoleContributor, ver, false)
	if u := v.NPMUser; u != nil {
		c.addOne(&Person{Name: string(u.Name), Email: string(u.Email)}, RolePublisher, ver, true)
		c.addOne(u.Approver, RoleApprover, ver, true)
	}
}

func (c *contactSet) add(ps People, role, ver string, verified bool) {
	for i := range ps {
		c.addOne(&ps[i], role, ver, verified)
	}
}

func (c *contactSet) addOne(p *Person, role, ver string, verified bool) {
	if p == nil || (p.Name == "" && p.Email == "") {
		return
	}
	k := role + "\x00" + p.Name + "\x00" + strings.ToLower(p.Email)
	if c.seen[k] {
		return
	}
	c.seen[k] = true
	c.out = append(c.out, Contact{
		Name: p.Name, Email: p.Email, URL: p.URL, Role: role, Version: ver,
		Verified: verified, Bot: IsBot(p.Name, p.Email),
	})
}

// IsBot reports whether an npm identity is automation: the trusted
// publishing account, names ending in "bot", and no-reply addresses.
func IsBot(name, email string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	e := strings.ToLower(strings.TrimSpace(email))
	if n == "github actions" || e == "npm-oidc-no-reply@github.com" {
		return true
	}
	n = strings.TrimSuffix(n, "[bot]")
	if strings.HasSuffix(n, "bot") || strings.HasSuffix(strings.ToLower(name), "[bot]") {
		return true
	}
	local, _, _ := strings.Cut(e, "@")
	return strings.Contains(local, "noreply") || strings.Contains(local, "no-reply")
}
