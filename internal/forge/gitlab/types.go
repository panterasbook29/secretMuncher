package gitlab

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Group is a GitLab group (forges/SPEC.md 1.4).
type Group struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Path        string  `json:"path"`
	FullName    string  `json:"full_name"`
	FullPath    string  `json:"full_path"` // the key, slash-separated for subgroups
	ParentID    *int64  `json:"parent_id"` // nil for a top-level group
	WebURL      string  `json:"web_url"`   // https://gitlab.com/groups/<full_path>
	Description string  `json:"description"`
	Visibility  string  `json:"visibility"`
	CreatedAt   string  `json:"created_at"`
	AvatarURL   *string `json:"avatar_url"`
	WikiAccess  string  `json:"wiki_access_level"`
	// AllowedEmailDomains is the group's email domain restriction (group
	// detail only). GitLab documents a comma-separated string. Whether it is
	// shown to anonymous callers is UNVERIFIED, so an array is accepted too.
	AllowedEmailDomains DomainList `json:"allowed_email_domains_list"`
	MarkedForDeletionOn *string    `json:"marked_for_deletion_on"`
}

// DomainList decodes a string ("a.com,b.com"), an array of strings, or null.
type DomainList []string

// UnmarshalJSON accepts every shape GitLab may use for the domain list.
func (d *DomainList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*d = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		list = strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	}
	out := DomainList{}
	for _, v := range list {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		out = nil
	}
	*d = out
	return nil
}

// Namespace is the owner of a project.
type Namespace struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Kind     string `json:"kind"` // "group" or "user"
	FullPath string `json:"full_path"`
	ParentID *int64 `json:"parent_id"`
	WebURL   string `json:"web_url"`
}

// ProjectRef is the parent in forked_from_project.
type ProjectRef struct {
	ID                int64  `json:"id"`
	PathWithNamespace string `json:"path_with_namespace"`
	HTTPURLToRepo     string `json:"http_url_to_repo"`
	WebURL            string `json:"web_url"`
	DefaultBranch     string `json:"default_branch"`
}

// Project is a GitLab project (forges/SPEC.md 1.5 and 1.6). Booleans that
// anonymous list responses send as null are pointers: nil means unknown.
type Project struct {
	ID                int64     `json:"id"`
	Name              string    `json:"name"`
	Path              string    `json:"path"`
	PathWithNamespace string    `json:"path_with_namespace"` // the key, 2 or more segments
	Namespace         Namespace `json:"namespace"`
	Description       string    `json:"description"`
	Visibility        string    `json:"visibility"`
	DefaultBranch     string    `json:"default_branch"` // "" for an empty repo
	CreatedAt         string    `json:"created_at"`
	LastActivityAt    string    `json:"last_activity_at"`
	HTTPURLToRepo     string    `json:"http_url_to_repo"`
	WebURL            string    `json:"web_url"`
	EmptyRepo         *bool     `json:"empty_repo"`
	Archived          *bool     `json:"archived"`
	RepositoryAccess  string    `json:"repository_access_level"` // clone fails unless "enabled"
	WikiEnabled       *bool     `json:"wiki_enabled"`
	WikiAccess        string    `json:"wiki_access_level"`
	ForksCount        int       `json:"forks_count"`
	MarkedForDeletion *string   `json:"marked_for_deletion_on"`

	// ForkedFrom is the parent. GitLab only sends it from GET /projects/:id.
	// ForkKnown is false when the key was absent (every list endpoint), so a
	// nil ForkedFrom then means "not known", not "not a fork".
	ForkedFrom *ProjectRef `json:"-"`
	ForkKnown  bool        `json:"-"`
}

// UnmarshalJSON records whether forked_from_project was present at all.
func (p *Project) UnmarshalJSON(b []byte) error {
	type plain Project
	var aux struct {
		plain
		Fork json.RawMessage `json:"forked_from_project"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*p = Project(aux.plain)
	if aux.Fork != nil {
		p.ForkKnown = true
		if !bytes.Equal(bytes.TrimSpace(aux.Fork), []byte("null")) {
			var ref ProjectRef
			if err := json.Unmarshal(aux.Fork, &ref); err != nil {
				return err
			}
			p.ForkedFrom = &ref
		}
	}
	return nil
}

// User is a row of GET /users?username= (anonymous).
type User struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	Name        string `json:"name"`
	State       string `json:"state"`
	Locked      bool   `json:"locked"`
	AvatarURL   string `json:"avatar_url"`
	WebURL      string `json:"web_url"`
	PublicEmail string `json:"public_email"`
}

// UserDetail is GET /users/:id, which needs a token on gitlab.com. The
// extra fields are DOC only (forges/SPEC.md 1.7).
type UserDetail struct {
	User
	Bio             string `json:"bio"`
	Location        string `json:"location"`
	Organization    string `json:"organization"`
	JobTitle        string `json:"job_title"`
	WorkInformation string `json:"work_information"`
	LinkedIn        string `json:"linkedin"`
	Twitter         string `json:"twitter"`
	Discord         string `json:"discord"`
	GitHub          string `json:"github"` // a GitHub handle: a direct link-back
	WebsiteURL      string `json:"website_url"`
	CreatedAt       string `json:"created_at"`
	Bot             bool   `json:"bot"`
}

// Event is one row of GET /users/:id/events.
type Event struct {
	ID             int64     `json:"id"`
	ProjectID      int64     `json:"project_id"`
	ActionName     string    `json:"action_name"`
	TargetType     string    `json:"target_type"`
	CreatedAt      string    `json:"created_at"`
	AuthorUsername string    `json:"author_username"`
	PushData       *PushData `json:"push_data"`
}

// PushData is present on push events (DOC).
type PushData struct {
	CommitCount int    `json:"commit_count"`
	Action      string `json:"action"`
	RefType     string `json:"ref_type"`
	CommitFrom  string `json:"commit_from"`
	CommitTo    string `json:"commit_to"`
	Ref         string `json:"ref"`
}

// Snippet is a project or public snippet. The shape is DOC only (no sample).
type Snippet struct {
	ID            int64  `json:"id"`
	Title         string `json:"title"`
	FileName      string `json:"file_name"`
	Visibility    string `json:"visibility"`
	ProjectID     *int64 `json:"project_id"`
	WebURL        string `json:"web_url"`
	RawURL        string `json:"raw_url"`
	HTTPURLToRepo string `json:"http_url_to_repo"`
	CreatedAt     string `json:"created_at"`
	Author        struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		Name     string `json:"name"`
	} `json:"author"`
}
