package selfhosted

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// Confirm is what one confirm request (R2) proves.
type Confirm struct {
	OK      bool
	Product Product
	Version string
	State   State // StateUnknown unless the response itself proves the state
	Edition string
}

// ConfirmFunc parses one recorded confirm response.
type ConfirmFunc func(status int, h http.Header, body []byte) Confirm

func no() Confirm { return Confirm{State: StateUnknown} }

func yes(p Product, version string, st State) Confirm {
	if st == "" {
		st = StateUnknown
	}
	return Confirm{OK: true, Product: p, Version: version, State: st}
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// looksHTML is the soft-404 guard: an HTML page is never a JSON API answer.
func looksHTML(body []byte) bool {
	b := bytes.TrimLeft(bytes.TrimPrefix(body, utf8BOM), " \t\r\n")
	return len(b) > 0 && b[0] == '<'
}

// ConfirmGitLab parses GET /-/manifest.json: a JSON object with the PWA keys.
// The name is customizable, so it is not required to be "GitLab".
func ConfirmGitLab(status int, _ http.Header, body []byte) Confirm {
	if status != http.StatusOK || looksHTML(body) {
		return no()
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return no()
	}
	for _, k := range []string{"name", "short_name", "start_url", "scope", "display", "icons"} {
		if _, ok := m[k]; !ok {
			return no()
		}
	}
	return yes(ProductGitLab, "", StateUnknown)
}

// ConfirmGitLabVersion parses GET /api/v4/version, the fallback for GitLab
// older than the manifest (about 15.0). Anonymous callers get 401 with an exact
// body. A 200 (an instance that answers anonymously) carries the version.
func ConfirmGitLabVersion(status int, _ http.Header, body []byte) Confirm {
	switch status {
	case http.StatusUnauthorized:
		if string(bytes.TrimSpace(body)) == `{"message":"401 Unauthorized"}` {
			return yes(ProductGitLab, "", StateUnknown)
		}
	case http.StatusOK:
		var v struct {
			Version  *string `json:"version"`
			Revision *string `json:"revision"`
		}
		if json.Unmarshal(body, &v) == nil && v.Version != nil && v.Revision != nil {
			return yes(ProductGitLab, *v.Version, StateUnknown)
		}
	}
	return no()
}

// giteaSignIn is the REQUIRE_SIGNIN_VIEW answer of every Gitea/Forgejo API call.
const giteaSignIn = "Only signed in user is allowed to call APIs."

// ConfirmGitea parses GET /api/v1/version. Forgejo answers the same endpoint
// with a version that holds "+gitea-".
func ConfirmGitea(status int, _ http.Header, body []byte) Confirm {
	switch status {
	case http.StatusOK:
		var v struct {
			Version *string `json:"version"`
		}
		if looksHTML(body) || json.Unmarshal(body, &v) != nil || v.Version == nil {
			return no()
		}
		p := ProductGitea
		if strings.Contains(*v.Version, "+gitea-") {
			p = ProductForgejo
		}
		return yes(p, *v.Version, StateUnknown)
	case http.StatusForbidden:
		if giteaMessage(body) == giteaSignIn {
			return yes(ProductGitea, "", StateLoginRequired)
		}
	}
	return no()
}

func giteaMessage(body []byte) string {
	var m struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	return m.Message
}

// ConfirmGogs parses GET /api/v1/repos/search?limit=1. Gogs has no version
// endpoint. The envelope also proves the anonymous state.
func ConfirmGogs(status int, _ http.Header, body []byte) Confirm {
	if status != http.StatusOK || looksHTML(body) {
		return no()
	}
	var env struct {
		OK   *bool             `json:"ok"`
		Data []json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || env.Data == nil {
		return no()
	}
	if env.OK != nil && !*env.OK {
		return no()
	}
	st := StateOpen
	if len(env.Data) == 0 {
		st = StateEmpty
	}
	return yes(ProductGogs, "", st)
}

// ConfirmBitbucketDC parses GET /rest/api/1.0/application-properties, which
// needs no authentication. All four documented keys must be strings.
func ConfirmBitbucketDC(status int, _ http.Header, body []byte) Confirm {
	if status != http.StatusOK || looksHTML(body) {
		return no()
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return no()
	}
	vals := map[string]string{}
	for _, k := range []string{"version", "buildNumber", "buildDate", "displayName"} {
		var s string
		if raw, ok := m[k]; !ok || json.Unmarshal(raw, &s) != nil {
			return no()
		}
		vals[k] = s
	}
	return yes(ProductBitbucketDC, vals["version"], StateUnknown)
}

// ConfirmJenkins checks the X-Jenkins header, which Jenkins sends on every
// response, 403s included. A 200 without it is a proxy stub, not Jenkins.
func ConfirmJenkins(status int, h http.Header, body []byte) Confirm {
	var r Root
	if !matchJenkins(&r, status, h, body) {
		return no()
	}
	return yes(ProductJenkins, r.Version, r.State)
}

var sonarStatuses = map[string]bool{
	"STARTING": true, "UP": true, "DOWN": true, "RESTARTING": true,
	"DB_MIGRATION_NEEDED": true, "DB_MIGRATION_RUNNING": true,
}

// ConfirmSonarQube parses GET /api/system/status, which stays anonymous even
// with forced authentication.
func ConfirmSonarQube(status int, _ http.Header, body []byte) Confirm {
	if status != http.StatusOK || looksHTML(body) {
		return no()
	}
	var v struct {
		ID      *string `json:"id"`
		Version *string `json:"version"`
		Status  string  `json:"status"`
	}
	if json.Unmarshal(body, &v) != nil || v.ID == nil || v.Version == nil || !sonarStatuses[v.Status] {
		return no()
	}
	return yes(ProductSonarQube, *v.Version, StateUnknown)
}

// ConfirmNexus3 parses GET /service/rest/v1/status. A 200 with an empty body is
// weak on its own, so the Server header must name Nexus 3. Without it the
// repositories request (NexusState) decides.
func ConfirmNexus3(status int, h http.Header, _ []byte) Confirm {
	if status != http.StatusOK {
		return no()
	}
	s := h.Get("Server")
	m := reNexus3.FindStringSubmatch(s)
	if m == nil {
		return no()
	}
	c := yes(ProductNexus, m[1], StateUnknown)
	if e := reNexusEdit.FindStringSubmatch(s); e != nil {
		c.Edition = e[1]
	}
	return c
}

// ConfirmNexus2 parses GET /service/local/status (Accept: application/json).
// Nexus 2 is legacy: it is reported, never listed.
func ConfirmNexus2(status int, _ http.Header, body []byte) Confirm {
	if status != http.StatusOK || looksHTML(body) {
		return no()
	}
	var v struct {
		Data struct {
			AppName      string `json:"appName"`
			Version      string `json:"version"`
			EditionShort string `json:"editionShort"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &v) != nil || v.Data.AppName != "Nexus Repository Manager" {
		return no()
	}
	c := yes(ProductNexus, v.Data.Version, StateUnknown)
	c.Edition = v.Data.EditionShort
	return c
}

// ConfirmArtifactory parses GET /artifactory/api/system/ping: the JFrog headers
// prove the product on any status, and a 200 "OK" body without them is too
// generic to count.
func ConfirmArtifactory(status int, h http.Header, body []byte) Confirm {
	var r Root
	if !matchArtifactory(&r, status, h, body) {
		return no()
	}
	st := StateUnknown
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		st = StateLoginRequired
	}
	return yes(ProductArtifactory, r.Version, st)
}

// ConfirmGerrit parses GET /config/server/version: the XSSI prefix followed by a
// JSON string.
func ConfirmGerrit(status int, _ http.Header, body []byte) Confirm {
	if status != http.StatusOK {
		return no()
	}
	v, ok := ParseGerritVersion(body)
	if !ok {
		return no()
	}
	return yes(ProductGerrit, v, StateUnknown)
}

var reVersionish = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_~-]{0,127}$`)
