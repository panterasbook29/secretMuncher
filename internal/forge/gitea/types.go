package gitea

// Org is GET /orgs/{name}. Gitea and Forgejo send "name" and "username",
// Gogs only "username". Login picks whichever is set.
type Org struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Username    string `json:"username"`
	FullName    string `json:"full_name"`
	Email       string `json:"email"`
	AvatarURL   string `json:"avatar_url"`
	Description string `json:"description"`
	Website     string `json:"website"` // the company-domain check
	Location    string `json:"location"`
	Visibility  string `json:"visibility"`
	Created     string `json:"created"`
}

// Login returns the org's name.
func (o *Org) Login() string {
	if o.Name != "" {
		return o.Name
	}
	return o.Username
}

// User is GET /users/{name}. It also answers for orgs (with no type field), so
// use Client.Org to tell an org from a user. Email is a
// <login>@noreply.<host> placeholder unless the user made a real one public.
type User struct {
	ID          int64  `json:"id"`
	Login       string `json:"login"`
	Username    string `json:"username"`
	FullName    string `json:"full_name"`
	Email       string `json:"email"`
	AvatarURL   string `json:"avatar_url"`
	HTMLURL     string `json:"html_url"`
	Location    string `json:"location"`
	Website     string `json:"website"`
	Description string `json:"description"`
	Visibility  string `json:"visibility"`
	Created     string `json:"created"`
}

// Name returns the login, falling back to username for servers that only send that.
func (u *User) Name() string {
	if u.Login != "" {
		return u.Login
	}
	return u.Username
}

// Owner is the owner object embedded in a repo.
type Owner struct {
	ID         int64  `json:"id"`
	Login      string `json:"login"`
	Username   string `json:"username"`
	FullName   string `json:"full_name"`
	Email      string `json:"email"`
	HTMLURL    string `json:"html_url"`
	Website    string `json:"website"`
	Visibility string `json:"visibility"`
}

// RepoRef is the parent of a fork, sent inside list responses.
type RepoRef struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	CloneURL      string `json:"clone_url"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Fork          bool   `json:"fork"`
}

// Repo is a Gitea, Forgejo or Gogs repository (forges/SPEC.md 2.5).
type Repo struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	FullName        string   `json:"full_name"` // owner/name, the key
	Owner           Owner    `json:"owner"`
	Description     string   `json:"description"`
	Private         bool     `json:"private"`
	Internal        bool     `json:"internal"`
	Fork            bool     `json:"fork"`
	Parent          *RepoRef `json:"parent"`
	Mirror          bool     `json:"mirror"` // a pull mirror, usually a copy of a GitHub repo
	OriginalURL     string   `json:"original_url"`
	SizeKiB         int64    `json:"size"`
	DefaultBranch   string   `json:"default_branch"`
	Empty           bool     `json:"empty"`
	Archived        bool     `json:"archived"`
	Template        bool     `json:"template"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
	CloneURL        string   `json:"clone_url"`
	HTMLURL         string   `json:"html_url"`
	HasWiki         bool     `json:"has_wiki"`
	HasWikiContents *bool    `json:"has_wiki_contents"` // nil when the server does not send it
	WikiCloneURL    string   `json:"wiki_clone_url"`
	ObjectFormat    string   `json:"object_format_name"` // sha1 or sha256
}

// Activity is one row of a user's activity feed.
type Activity struct {
	ID      int64  `json:"id"`
	OpType  string `json:"op_type"`
	ActUser struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	} `json:"act_user"`
	Repo struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		CloneURL string `json:"clone_url"`
		HTMLURL  string `json:"html_url"`
		Fork     bool   `json:"fork"`
		Private  bool   `json:"private"`
	} `json:"repo"`
	RefName   string `json:"ref_name"`
	Content   string `json:"content"` // push details or comment text, raw
	IsPrivate bool   `json:"is_private"`
	Created   string `json:"created"`
}

// APISettings is GET /settings/api: the server's page size limits.
type APISettings struct {
	MaxResponseItems int `json:"max_response_items"`
	DefaultPagingNum int `json:"default_paging_num"`
}
