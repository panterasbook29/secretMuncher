package selfhosted

import (
	"encoding/json"
	"net/http"
)

// The products below are fingerprinted and get a state, but are not listed in
// this build (CONVENTIONS.md "Scope decisions"). Each state costs one request.
const (
	BitbucketStatePath   = "/rest/api/1.0/repos?limit=1"
	SonarStatePath       = "/api/components/search?qualifiers=TRK&ps=1"
	NexusStatePath       = "/service/rest/v1/repositories"
	ArtifactoryStatePath = "/artifactory/api/repositories"
)

// authState covers the answers that mean "sign in first" on any API path: 401,
// 403, and a redirect (an SSO front or a login page).
func authState(status int, _ http.Header) (State, bool) {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return StateLoginRequired, true
	case isRedirect(status):
		return StateLoginRequired, true
	}
	return "", false
}

// BitbucketState reads BitbucketStatePath. Do not pass permission=: an
// anonymous request with it always gets an empty list. Whether an instance
// without public repos answers 200 [] or 401 is UNVERIFIED, so both mean
// login_required once application-properties confirmed the product.
func BitbucketState(status int, h http.Header, body []byte) State {
	if st, ok := authState(status, h); ok {
		return st
	}
	if status != http.StatusOK || looksHTML(body) {
		return StateUnknown
	}
	var page struct {
		Values *[]json.RawMessage `json:"values"`
	}
	if json.Unmarshal(body, &page) != nil || page.Values == nil {
		return StateUnknown
	}
	if len(*page.Values) == 0 {
		return StateLoginRequired
	}
	return StateOpen
}

// SonarState reads SonarStatePath. forceAuthentication defaults to on in
// current SonarQube, which gives 401 here.
func SonarState(status int, h http.Header, body []byte) State {
	if st, ok := authState(status, h); ok {
		return st
	}
	if status != http.StatusOK || looksHTML(body) {
		return StateUnknown
	}
	var page struct {
		Paging *struct {
			Total int `json:"total"`
		} `json:"paging"`
		Components *[]json.RawMessage `json:"components"`
	}
	if json.Unmarshal(body, &page) != nil || page.Paging == nil || page.Components == nil {
		return StateUnknown
	}
	if page.Paging.Total == 0 {
		return StateEmpty
	}
	return StateOpen
}

// repoArray decodes a JSON array of objects that each hold every named key.
func repoArray(body []byte, keys ...string) (n int, ok bool) {
	var arr []map[string]json.RawMessage
	if looksHTML(body) || json.Unmarshal(body, &arr) != nil || arr == nil {
		return 0, false
	}
	for _, o := range arr {
		for _, k := range keys {
			if _, has := o[k]; !has {
				return 0, false
			}
		}
	}
	return len(arr), true
}

// NexusState reads NexusStatePath. The resource filters by browse permission,
// so an anonymous [] means login_required. A well-formed array also confirms
// Nexus 3 when the Server header was switched off. The exact 401 realm casing
// is UNVERIFIED, so any 401 counts.
func NexusState(status int, h http.Header, body []byte) (st State, confirms bool) {
	if s, ok := authState(status, h); ok {
		return s, false
	}
	if status != http.StatusOK {
		return StateUnknown, false
	}
	n, ok := repoArray(body, "name", "format", "type")
	if !ok {
		return StateUnknown, false
	}
	if n == 0 {
		return StateLoginRequired, false
	}
	return StateOpen, true
}

// ArtifactoryState reads ArtifactoryStatePath. With anonymous access off it
// answers 401 or [] (UNVERIFIED which), and both mean login_required.
func ArtifactoryState(status int, h http.Header, body []byte) State {
	if st, ok := authState(status, h); ok {
		return st
	}
	if status != http.StatusOK {
		return StateUnknown
	}
	n, ok := repoArray(body, "key", "type")
	if !ok {
		return StateUnknown
	}
	if n == 0 {
		return StateLoginRequired
	}
	return StateOpen
}
