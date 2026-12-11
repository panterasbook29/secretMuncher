package selfhosted

import (
	"net/http"
	"testing"
)

func TestConfirmParsers(t *testing.T) {
	n2Status, n2Hdr := readHdr(t, "nexus2_status.hdr")
	cases := []struct {
		name    string
		f       ConfirmFunc
		status  int
		h       http.Header
		body    []byte
		ok      bool
		product Product
		version string
		state   State
	}{
		{"gitlab manifest", ConfirmGitLab, 200, nil, readTestdata(t, "gl_manifest.json"), true, ProductGitLab, "", StateUnknown},
		{"gitlab manifest renamed", ConfirmGitLab, 200, nil, []byte(`{"name":"Corp Code","short_name":"x","start_url":"/","scope":"/","display":"standalone","icons":[]}`), true, ProductGitLab, "", StateUnknown},
		{"gitlab manifest missing key", ConfirmGitLab, 200, nil, []byte(`{"name":"GitLab","short_name":"x","start_url":"/"}`), false, "", "", StateUnknown},
		{"gitlab manifest soft-404 html", ConfirmGitLab, 200, nil, []byte(`<html>{"name":1}</html>`), false, "", "", StateUnknown},
		{"gitlab version 401", ConfirmGitLabVersion, 401, nil, readTestdata(t, "gitlab_api_version_401.json"), true, ProductGitLab, "", StateUnknown},
		{"gitlab version other 401", ConfirmGitLabVersion, 401, nil, []byte(`{"message":"Unauthorized"}`), false, "", "", StateUnknown},
		{"gitlab version 200", ConfirmGitLabVersion, 200, nil, []byte(`{"version":"14.9.0","revision":"abc"}`), true, ProductGitLab, "14.9.0", StateUnknown},
		{"gitea version", ConfirmGitea, 200, nil, []byte(`{"version":"1.22.3"}`), true, ProductGitea, "1.22.3", StateUnknown},
		{"forgejo version", ConfirmGitea, 200, nil, []byte(`{"version":"17.0.0-128-0e5e0de+gitea-1.22.0"}`), true, ProductForgejo, "17.0.0-128-0e5e0de+gitea-1.22.0", StateUnknown},
		{"gitea sign-in required", ConfirmGitea, 403, nil, readTestdata(t, "gitea_403_signin_required.SOURCE.json"), true, ProductGitea, "", StateLoginRequired},
		{"gitea other 403", ConfirmGitea, 403, nil, []byte(`{"message":"nope"}`), false, "", "", StateUnknown},
		{"gogs has no version endpoint", ConfirmGitea, 404, nil, []byte(`<html>Not Found</html>`), false, "", "", StateUnknown},
		{"gogs search", ConfirmGogs, 200, nil, readTestdata(t, "gogs_repos_search.SYNTHETIC.json"), true, ProductGogs, "", StateOpen},
		{"gogs search empty", ConfirmGogs, 200, nil, []byte(`{"ok":true,"data":[]}`), true, ProductGogs, "", StateEmpty},
		{"gogs search not ok", ConfirmGogs, 200, nil, []byte(`{"ok":false,"data":[]}`), false, "", "", StateUnknown},
		{"bitbucket properties", ConfirmBitbucketDC, 200, nil, readTestdata(t, "bitbucket_application_properties.SYNTHETIC.json"), true, ProductBitbucketDC, "8.19.5", StateUnknown},
		{"bitbucket missing key", ConfirmBitbucketDC, 200, nil, []byte(`{"version":"8","buildNumber":"1","displayName":"x"}`), false, "", "", StateUnknown},
		{"bitbucket non-string", ConfirmBitbucketDC, 200, nil, []byte(`{"version":8,"buildNumber":"1","buildDate":"1","displayName":"x"}`), false, "", "", StateUnknown},
		{"jenkins header", ConfirmJenkins, 200, hdr("X-Jenkins", "2.1"), nil, true, ProductJenkins, "2.1", StateOpen},
		{"jenkins proxy stub", ConfirmJenkins, 200, hdr("Server", "Apache"), []byte("{}"), false, "", "", StateUnknown},
		{"sonar status", ConfirmSonarQube, 200, nil, readTestdata(t, "sonar_system_status.json"), true, ProductSonarQube, "8.0.0.119314", StateUnknown},
		{"sonar bad status value", ConfirmSonarQube, 200, nil, []byte(`{"id":"x","version":"1","status":"FINE"}`), false, "", "", StateUnknown},
		{"nexus3 with header", ConfirmNexus3, 200, hdr("Server", "Nexus/3.70.1-02 (PRO)"), nil, true, ProductNexus, "3.70.1-02", StateUnknown},
		{"nexus3 empty 200 alone is weak", ConfirmNexus3, 200, nil, nil, false, "", "", StateUnknown},
		{"nexus2 status", ConfirmNexus2, n2Status, n2Hdr, readTestdata(t, "nexus2_status.json"), true, ProductNexus, "2.15.2-03", StateUnknown},
		{"artifactory ping", ConfirmArtifactory, 200, hdr("X-JFrog-Version", "Artifactory/7.181.2 718102900", "X-Artifactory-Id", "x"), []byte("OK"), true, ProductArtifactory, "7.181.2", StateUnknown},
		{"artifactory ping 401", ConfirmArtifactory, 401, hdr("X-Artifactory-Id", "x"), readTestdata(t, "artifactory_401.json"), true, ProductArtifactory, "", StateLoginRequired},
		{"plain OK is not artifactory", ConfirmArtifactory, 200, nil, []byte("OK"), false, "", "", StateUnknown},
		{"gerrit version", ConfirmGerrit, 200, nil, readTestdata(t, "gerrit_version.txt"), true, ProductGerrit, "3.15.0-rc4-413-g4140b4d506", StateUnknown},
		{"gerrit version without prefix", ConfirmGerrit, 200, nil, []byte(`"3.1"`), false, "", "", StateUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.f(c.status, c.h, c.body)
			if got.OK != c.ok || got.State != c.state || (c.ok && (got.Product != c.product || got.Version != c.version)) {
				t.Fatalf("got %+v, want ok=%v product=%q version=%q state=%q", got, c.ok, c.product, c.version, c.state)
			}
		})
	}
	if e := ConfirmNexus2(n2Status, n2Hdr, readTestdata(t, "nexus2_status.json")).Edition; e != "PRO" {
		t.Errorf("nexus2 edition = %q", e)
	}
	if e := ConfirmNexus3(200, hdr("Server", "Nexus/3.70.1-02 (OSS)"), nil).Edition; e != "OSS" {
		t.Errorf("nexus3 edition = %q", e)
	}
}

func TestFingerprintStates(t *testing.T) {
	sonar401 := readTestdata(t, "sonar_401_body.json")
	cases := []struct {
		name string
		got  State
		want State
	}{
		{"sonar 401", SonarState(401, nil, sonar401), StateLoginRequired},
		{"sonar listing", SonarState(200, nil, readTestdata(t, "sonar_components_search.json")), StateOpen},
		{"sonar empty", SonarState(200, nil, []byte(`{"paging":{"pageIndex":1,"pageSize":1,"total":0},"components":[]}`)), StateEmpty},
		{"sonar html", SonarState(200, nil, []byte(`<html>`)), StateUnknown},
		{"artifactory 401", ArtifactoryState(401, hdr("WWW-Authenticate", `Basic realm="Artifactory Realm"`), readTestdata(t, "artifactory_401.json")), StateLoginRequired},
		{"artifactory repos", ArtifactoryState(200, nil, readTestdata(t, "artifactory_repositories.json")), StateOpen},
		{"artifactory []", ArtifactoryState(200, nil, []byte(`[]`)), StateLoginRequired},
		{"artifactory wrong shape", ArtifactoryState(200, nil, []byte(`[{"name":"x"}]`)), StateUnknown},
		{"bitbucket repos", BitbucketState(200, nil, readTestdata(t, "bitbucket_repos.SYNTHETIC.json")), StateOpen},
		{"bitbucket []", BitbucketState(200, nil, []byte(`{"size":0,"limit":1,"isLastPage":true,"values":[]}`)), StateLoginRequired},
		{"bitbucket 401", BitbucketState(401, nil, []byte(`{"errors":[{"context":null,"message":"x","exceptionName":null}]}`)), StateLoginRequired},
		{"bitbucket sso", BitbucketState(302, hdr("Location", "https://idp.example.invalid/"), nil), StateLoginRequired},
		{"gerrit projects", GerritState(200, nil, readTestdata(t, "gerrit_projects.txt")), StateOpen},
		{"gerrit {}", GerritState(200, nil, []byte(")]}'\n{}")), StateEmpty},
		{"gerrit only system", GerritState(200, nil, []byte(")]}'\n{\"All-Projects\":{\"id\":\"All-Projects\"}}")), StateEmpty},
		{"gerrit no prefix", GerritState(200, nil, []byte(`{"a":{}}`)), StateUnknown},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, c.got, c.want)
		}
	}
	st, ok := NexusState(200, nil, readTestdata(t, "nexus3_repositories.DOCS.json"))
	if st != StateOpen || !ok {
		t.Errorf("nexus repos: %q %v", st, ok)
	}
	if st, ok := NexusState(200, nil, []byte(`[]`)); st != StateLoginRequired || ok {
		t.Errorf("nexus []: %q %v", st, ok)
	}
	if st, _ := NexusState(401, hdr("WWW-Authenticate", `BASIC realm="Sonatype Nexus Repository Manager"`), nil); st != StateLoginRequired {
		t.Errorf("nexus 401: %q", st)
	}
}

func TestGerritParsers(t *testing.T) {
	ps, more, err := ParseGerritProjects(readTestdata(t, "gerrit_projects.txt"))
	if err != nil || !more || len(ps) != 2 || ps[0].Name != "Core-Plugins" {
		t.Fatalf("projects = %+v more=%v err=%v", ps, more, err)
	}
	if !GerritSkip(ps[0]) || !GerritSkip(GerritProject{Name: "All-Users"}) {
		t.Error("plugin parent and All-Users should be skipped")
	}
	if GerritSkip(GerritProject{Name: "tools/app", WebLinks: ps[0].WebLinks}) {
		t.Error("a code project is not skipped")
	}
	for _, bad := range []string{"", ")]}'", ")]}'garbage\n{}", "{}", ")]}'\n[]", ")]}'\nnull"} {
		if _, _, err := ParseGerritProjects([]byte(bad)); err == nil {
			t.Errorf("ParseGerritProjects(%q) accepted", bad)
		}
	}
	if _, ok := ParseGerritVersion([]byte(")]}'\n\"<script>\"")); ok {
		t.Error("a version with markup was accepted")
	}
	if rest, ok := StripXSSI([]byte(")]}'\r\n{}")); !ok || string(rest) != "{}" {
		t.Errorf("CRLF prefix: %q %v", rest, ok)
	}
}
