package hf

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// Kind is a Hugging Face repo type, spelled as in the API path and the repo key.
type Kind string

// The three repo types.
const (
	Models   Kind = "models"
	Datasets Kind = "datasets"
	Spaces   Kind = "spaces"
)

// Valid reports whether k is one of the three types.
func (k Kind) Valid() bool { return k == Models || k == Datasets || k == Spaces }

// Gated is the repo's gating mode: "" when not gated, else "auto" or "manual".
type Gated string

// UnmarshalJSON accepts false, true, null and a string.
func (g *Gated) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")), bytes.Equal(b, []byte("false")):
		*g = ""
	case bytes.Equal(b, []byte("true")):
		*g = "true"
	default:
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s == "false" {
			s = ""
		}
		*g = Gated(s)
	}
	return nil
}

// Repo is a model, dataset or space from a list or a single-repo call
// (forges/SPEC.md 4.6). Which fields a list fills depends on the type:
// models need expand[], datasets send them by default, spaces may lack SHA.
type Repo struct {
	Kind         Kind   `json:"-"`
	ID           string `json:"id"` // <namespace>/<name>
	Author       string `json:"author"`
	SHA          string `json:"sha"`
	LastModified string `json:"lastModified"`
	CreatedAt    string `json:"createdAt"`
	Private      bool   `json:"private"`
	Gated        Gated  `json:"gated"`
	Disabled     bool   `json:"disabled"`
	SDK          string `json:"sdk"`         // spaces only
	UsedStorage  int64  `json:"usedStorage"` // single-repo call only, includes LFS
	Host         string `json:"host"`        // spaces only, single-repo call
	Subdomain    string `json:"subdomain"`   // spaces only, single-repo call
	XetEnabled   bool   `json:"xetEnabled"`
	// Siblings lists the files at SHA. Lists only send it when asked through
	// expand[]. Size, BlobID and LFS need ?blobs=true on the single-repo call.
	Siblings []Sibling `json:"siblings"`
}

// Sibling is one file of a repo. LFS is set for LFS or Xet stored files,
// which a bare mirror holds only as pointers.
type Sibling struct {
	Name   string  `json:"rfilename"`
	BlobID string  `json:"blobId"`
	Size   int64   `json:"size"`
	LFS    *LFSRef `json:"lfs"`
}

// LFSRef is the lfs object of a sibling. The tree listing calls the hash oid.
type LFSRef struct {
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	PointerSize int64  `json:"pointerSize"`
}

// NeedsAccess reports whether git, raw and resolve need a token with an
// accepted access request. The collector records a gap for it (ErrGated).
func (r *Repo) NeedsAccess() bool { return r.Gated != "" }

// Key is the repo key used across muncher: models/<id>, datasets/<id> or spaces/<id>.
func (r *Repo) Key() string { return string(r.Kind) + "/" + r.ID }

// OrgOverview is GET /api/organizations/{name}/overview.
type OrgOverview struct {
	ID           string `json:"_id"`
	Name         string `json:"name"`
	Fullname     string `json:"fullname"`
	AvatarURL    string `json:"avatarUrl"`
	Details      string `json:"details"`
	IsVerified   bool   `json:"isVerified"` // HF verified the org. The domain itself is not returned.
	Plan         string `json:"plan"`
	NumUsers     int    `json:"numUsers"`
	NumModels    int    `json:"numModels"`
	NumDatasets  int    `json:"numDatasets"`
	NumSpaces    int    `json:"numSpaces"`
	NumFollowers int    `json:"numFollowers"`
}

// OrgRef is an org listed in a user overview.
type OrgRef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Fullname string `json:"fullname"`
}

// UserOverview is GET /api/users/{name}/overview.
type UserOverview struct {
	ID           string   `json:"_id"`
	User         string   `json:"user"`
	Fullname     string   `json:"fullname"`
	Type         string   `json:"type"`
	IsPro        bool     `json:"isPro"`
	AvatarURL    string   `json:"avatarUrl"`
	Details      string   `json:"details"`
	CreatedAt    string   `json:"createdAt"`
	Orgs         []OrgRef `json:"orgs"`
	NumModels    int      `json:"numModels"`
	NumDatasets  int      `json:"numDatasets"`
	NumSpaces    int      `json:"numSpaces"`
	NumFollowers int      `json:"numFollowers"`
}

// Socials is GET /api/{users|organizations}/{name}/socials. Handles maps a
// network ("github", "twitter", "linkedin", "bluesky", ...) to a handle.
// Non-string values are dropped.
type Socials struct {
	Owner   string
	Handles map[string]string
}

// UnmarshalJSON reads the owner from "user" or "org" and keeps string handles.
func (s *Socials) UnmarshalJSON(b []byte) error {
	var raw struct {
		User    string                     `json:"user"`
		Org     string                     `json:"org"`
		Handles map[string]json.RawMessage `json:"socialHandles"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	s.Owner = raw.User
	if s.Owner == "" {
		s.Owner = raw.Org
	}
	s.Handles = map[string]string{}
	for k, v := range raw.Handles {
		var h string
		if json.Unmarshal(v, &h) == nil && h != "" {
			s.Handles[k] = h
		}
	}
	return nil
}

// Member is one row of GET /api/organizations/{name}/members.
type Member struct {
	ID        string `json:"_id"`
	User      string `json:"user"`
	Fullname  string `json:"fullname"`
	Type      string `json:"type"`
	IsPro     bool   `json:"isPro"`
	AvatarURL string `json:"avatarUrl"`
}

// OrgHit is an org returned by quicksearch.
type OrgHit struct {
	ID       string `json:"_id"`
	Name     string `json:"name"`
	Fullname string `json:"fullname"`
}

// Ref is a branch, tag, convert or pull request ref.
type Ref struct {
	Name         string `json:"name"`
	Ref          string `json:"ref"`
	TargetCommit string `json:"targetCommit"`
}

// Refs is GET /api/{kind}/{id}/refs?include_prs=true.
type Refs struct {
	Branches     []Ref `json:"branches"`
	Tags         []Ref `json:"tags"`
	Converts     []Ref `json:"converts"`
	PullRequests []Ref `json:"pullRequests"` // refs/pr/N
}

// Commit is one row of the commits listing. Authors are HF usernames, never
// email addresses: those are only in the git objects.
type Commit struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Date    string `json:"date"`
	Authors []struct {
		User string `json:"user"`
	} `json:"authors"`
}

// LFS describes an LFS-stored file.
type LFS struct {
	OID         string `json:"oid"` // sha256
	Size        int64  `json:"size"`
	PointerSize int64  `json:"pointerSize"`
}

// TreeEntry is one row of a recursive tree listing.
type TreeEntry struct {
	Type    string `json:"type"` // "file" or "directory"
	OID     string `json:"oid"`
	Size    int64  `json:"size"`
	Path    string `json:"path"`
	LFS     *LFS   `json:"lfs"`
	XetHash string `json:"xetHash"`
}

func itoa(n int) string { return strconv.Itoa(n) }
