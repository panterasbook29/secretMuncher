package bitbucket

// Href is Bitbucket's {"href": "..."} link object.
type Href struct {
	Href string `json:"href"`
}

// Workspace is GET /workspaces/{slug}. IsPrivate is about the workspace
// listing, not the repos: a workspace with is_private=true can hold hundreds of
// public repos, so never skip on it.
type Workspace struct {
	Type              string `json:"type"`
	UUID              string `json:"uuid"`
	Name              string `json:"name"`
	Slug              string `json:"slug"`
	IsPrivate         bool   `json:"is_private"`
	IsPrivacyEnforced bool   `json:"is_privacy_enforced"`
	CreatedOn         string `json:"created_on"`
	Links             struct {
		HTML Href `json:"html"`
	} `json:"links"`
}

// CloneLink is one entry of links.clone.
type CloneLink struct {
	Name string `json:"name"` // "https" or "ssh"
	Href string `json:"href"`
}

// Repo is a Bitbucket Cloud repository (forges/SPEC.md 3.5).
type Repo struct {
	FullName    string `json:"full_name"` // workspace/slug, the key
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	UUID        string `json:"uuid"`
	IsPrivate   bool   `json:"is_private"`
	SCM         string `json:"scm"`
	SizeBytes   int64  `json:"size"`
	Description string `json:"description"`
	HasWiki     bool   `json:"has_wiki"`
	CreatedOn   string `json:"created_on"`
	UpdatedOn   string `json:"updated_on"`
	MainBranch  *struct {
		Name string `json:"name"`
	} `json:"mainbranch"` // nil for an empty repo
	Parent *struct {
		FullName string `json:"full_name"`
	} `json:"parent"` // nil unless a fork
	Owner struct {
		Type     string `json:"type"` // "team" or "user"
		Username string `json:"username"`
		UUID     string `json:"uuid"`
	} `json:"owner"`
	Links struct {
		Clone []CloneLink `json:"clone"`
		HTML  Href        `json:"html"`
	} `json:"links"`
}

// CloneHTTPS returns the https clone URL, or "".
func (r *Repo) CloneHTTPS() string {
	for _, l := range r.Links.Clone {
		if l.Name == "https" {
			return l.Href
		}
	}
	return ""
}

// DefaultBranch returns mainbranch.name, or "" for an empty repo.
func (r *Repo) DefaultBranch() string {
	if r.MainBranch == nil {
		return ""
	}
	return r.MainBranch.Name
}

// ParentName returns the parent's full name for a fork, or "".
func (r *Repo) ParentName() string {
	if r.Parent == nil {
		return ""
	}
	return r.Parent.FullName
}

// UserRef is the account behind a commit author or a user lookup.
type UserRef struct {
	Type        string `json:"type"`
	UUID        string `json:"uuid"`
	AccountID   string `json:"account_id"`
	Nickname    string `json:"nickname"`
	DisplayName string `json:"display_name"`
}

// User is GET /users/{uuid or account_id}. It has no email, company or bio.
type User struct {
	UserRef
	CreatedOn string `json:"created_on"`
	IsStaff   bool   `json:"is_staff"`
}

// Commit is one row of the commits listing.
type Commit struct {
	Hash   string `json:"hash"`
	Date   string `json:"date"`
	Author struct {
		Raw  string   `json:"raw"` // "Name <email>"
		User *UserRef `json:"user"`
	} `json:"author"`
}
