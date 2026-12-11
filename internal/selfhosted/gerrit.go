package selfhosted

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// gerritXSSI is the line Gerrit puts in front of every JSON answer so a
// browser cannot run it as script. It is also the product's clearest marker.
var gerritXSSI = []byte(")]}'")

// StripXSSI removes the Gerrit prefix line. ok is false when the prefix is
// missing, which means the body did not come from Gerrit's REST API.
func StripXSSI(body []byte) (rest []byte, ok bool) {
	b := bytes.TrimPrefix(body, utf8BOM)
	if !bytes.HasPrefix(b, gerritXSSI) {
		return nil, false
	}
	b = b[len(gerritXSSI):]
	// The prefix is a line of its own. Anything else on that line is not Gerrit.
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		return nil, false
	}
	if len(bytes.TrimSpace(b[:i])) != 0 {
		return nil, false
	}
	return b[i+1:], true
}

// ParseGerritVersion decodes the body of /config/server/version.
func ParseGerritVersion(body []byte) (string, bool) {
	rest, ok := StripXSSI(body)
	if !ok {
		return "", false
	}
	var v string
	if json.Unmarshal(rest, &v) != nil || !reVersionish.MatchString(v) {
		return "", false
	}
	return v, true
}

// GerritProject is one entry of GET /projects/.
type GerritProject struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Parent      string `json:"parent"`
	Description string `json:"description"`
	State       string `json:"state"`
	WebLinks    []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"web_links"`
}

// ParseGerritProjects decodes GET /projects/ (an object keyed by project name).
// Go map order is random, so the result is sorted by name, and more is set when
// any entry carries _more_projects.
func ParseGerritProjects(body []byte) (projects []GerritProject, more bool, err error) {
	rest, ok := StripXSSI(body)
	if !ok {
		return nil, false, fmt.Errorf("gerrit projects: %w", ErrNotProduct)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rest, &m); err != nil {
		return nil, false, fmt.Errorf("gerrit projects: %w", err)
	}
	if m == nil {
		return nil, false, errors.New("gerrit projects: not an object")
	}
	for name, raw := range m {
		var p GerritProject
		var flag struct {
			More bool `json:"_more_projects"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, false, fmt.Errorf("gerrit project %q: %w", name, err)
		}
		_ = json.Unmarshal(raw, &flag)
		more = more || flag.More
		if p.Name == "" {
			p.Name = name
		}
		projects = append(projects, p)
	}
	sort.Slice(projects, func(i, j int) bool { return projects[i].Name < projects[j].Name })
	return projects, more, nil
}

// GerritSkip is true for Gerrit's own system projects and for permission-only
// parents, which hold no code (a heuristic from SPEC 10).
func GerritSkip(p GerritProject) bool {
	if p.Name == "All-Projects" || p.Name == "All-Users" {
		return true
	}
	return len(p.WebLinks) == 0 || strings.HasSuffix(p.Name, "-Plugins") || strings.HasSuffix(p.Name, "-Projects")
}

// GerritStatePath is the one request that proves Gerrit's anonymous state.
// type= is never sent: servers may answer 405 to it.
const GerritStatePath = "/projects/?n=25"

// GerritState reads the answer to GerritStatePath. Gerrit filters every list to
// what anonymous users may read, so a list with only system projects is empty.
func GerritState(status int, h http.Header, body []byte) State {
	if st, ok := authState(status, h); ok {
		return st
	}
	if status != http.StatusOK {
		return StateUnknown
	}
	ps, _, err := ParseGerritProjects(body)
	if err != nil {
		return StateUnknown
	}
	// Only the system projects are skipped here: an instance without Gitiles
	// has no web_links at all, and its projects still count.
	for _, p := range ps {
		if p.Name != "All-Projects" && p.Name != "All-Users" {
			return StateOpen
		}
	}
	return StateEmpty
}
