package selfhosted

import (
	"net/http"
	"testing"
)

func TestClassifyRootSamples(t *testing.T) {
	jStatus, jHdr := readHdr(t, "jenkins_root.hdr")
	gogsStatus, gogsHdr := readHdr(t, "root_try.gogs.io.hdr")
	cfStatus, cfHdr := readHdr(t, "gitlab_cloudflare_challenge_403.hdr")
	n2Status, n2Hdr := readHdr(t, "nexus2_status.hdr")
	afStatus, afHdr := readHdr(t, "artifactory_storage.hdr")
	cbStatus, cbHdr := readHdr(t, "root_codeberg.org.hdr")
	gtStatus, gtHdr := readHdr(t, "root_gitea.com.hdr")
	cases := []struct {
		name    string
		status  int
		h       http.Header
		body    []byte
		product Product
		state   State
		matched bool
		version string
	}{
		{"jenkins 403", jStatus, jHdr, readTestdata(t, "jenkins_root403.html"), ProductJenkins, StateLoginRequired, true, "2.580.3"},
		{"gogs", gogsStatus, gogsHdr, readTestdata(t, "root_try.gogs.io.html"), ProductGogs, StateUnknown, true, ""},
		{"gogs body only", 200, http.Header{}, readTestdata(t, "root_try.gogs.io.html"), ProductGogs, StateUnknown, true, ""},
		{"gitea login page", 200, http.Header{}, readTestdata(t, "gitea_login.head.html"), ProductGitea, StateUnknown, true, ""},
		{"cloudflare challenge", cfStatus, cfHdr, readTestdata(t, "gitlab_cloudflare_challenge_403.html"), ProductNone, StateBlocked, true, ""},
		{"challenge body without header", 403, http.Header{}, readTestdata(t, "gitlab_cloudflare_challenge_403.html"), ProductNone, StateBlocked, true, ""},
		{"nexus2 server header", n2Status, n2Hdr, nil, ProductNexus, StateUnknown, true, "2.15.2-03"},
		{"artifactory headers", afStatus, afHdr, nil, ProductArtifactory, StateUnknown, true, "7.181.2"},
		{"codeberg customized head: no marker", cbStatus, cbHdr, readTestdata(t, "root_codeberg.org.head.html"), ProductNone, StateUnknown, false, ""},
		{"gitea.com redirect to marketing site", gtStatus, gtHdr, readTestdata(t, "root_gitea.com.html"), ProductNone, StateUnknown, false, ""},
		{"nexus3", 200, hdr("Server", "Nexus/3.70.1-02 (OSS)"), nil, ProductNexus, StateUnknown, true, "3.70.1-02"},
		{"gitlab sign_in redirect", 302, hdr("Location", "https://gitlab.example.com/users/sign_in"), nil, ProductGitLab, StateUnknown, true, ""},
		{"gitlab cookie", 200, hdr("Set-Cookie", "_gitlab_session=abc; path=/"), nil, ProductGitLab, StateUnknown, true, ""},
		{"forgejo footer", 200, http.Header{}, []byte(`<html><footer>Powered by Forgejo</footer></html>`), ProductForgejo, StateUnknown, true, ""},
		{"gitea footer", 200, http.Header{}, []byte(`<a>Powered by Gitea</a>`), ProductGitea, StateUnknown, true, ""},
		{"old gitea cookie", 200, hdr("Set-Cookie", "i_like_gitea=x"), nil, ProductGitea, StateUnknown, true, ""},
		{"bitbucket hint", 302, hdr("Location", "/dashboard", "X-AREQUESTID", "1"), nil, ProductBitbucketDC, StateUnknown, true, ""},
		{"bitbucket needs the header", 302, hdr("Location", "/login"), nil, ProductNone, StateUnknown, false, ""},
		{"gerrit hint", 200, http.Header{}, []byte(`<gr-app id="app"></gr-app>`), ProductGerrit, StateUnknown, true, ""},
		{"sonar title", 200, http.Header{}, []byte(`<title>SonarQube</title>`), ProductSonarQube, StateUnknown, true, ""},
		{"sonar redirect", 302, hdr("Location", "/sessions/new?return_to=%2F"), nil, ProductSonarQube, StateUnknown, true, ""},
		{"jenkins open", 200, hdr("X-Jenkins", "2.400"), nil, ProductJenkins, StateOpen, true, "2.400"},
		{"plain page", 200, hdr("Server", "nginx"), []byte("<title>Welcome</title>"), ProductNone, StateUnknown, false, ""},
		{"unrelated body text", 200, http.Header{}, []byte("city decode circle"), ProductNone, StateUnknown, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ExamineRoot(c.status, c.h, c.body)
			if r.Product != c.product || r.State != c.state || r.Matched != c.matched || r.Version != c.version {
				t.Fatalf("got product=%q state=%q matched=%v version=%q, want %q %q %v %q",
					r.Product, r.State, r.Matched, r.Version, c.product, c.state, c.matched, c.version)
			}
			p, st, ok := ClassifyRoot(c.status, c.h, c.body)
			if p != r.Product || st != r.State || ok != r.Matched {
				t.Fatal("ClassifyRoot disagrees with ExamineRoot")
			}
		})
	}
}

func TestExamineRootDetails(t *testing.T) {
	r := ExamineRoot(302, hdr("Location", "/sonarqube/sessions/new"), nil)
	if r.SonarPrefix != "/sonarqube" {
		t.Errorf("sonar prefix = %q", r.SonarPrefix)
	}
	r = ExamineRoot(200, hdr("Server", "Nexus/2.15.2-03 Noelios-Restlet-Engine/1"), nil)
	if !r.Nexus2 {
		t.Error("Nexus 2 not flagged")
	}
	if got := PageTitle([]byte("<TITLE> Dashboard &amp;\n [Jenkins] </TITLE>")); got != "Dashboard & [Jenkins]" {
		t.Errorf("title = %q", got)
	}
	// A 403 HTML page with no marker counts as a block page; a JSON 403 does not.
	html403 := hdr("Content-Type", "text/html; charset=utf-8")
	if !LooksBlocked(ExamineRoot(403, html403, []byte("denied")), html403) {
		t.Error("403 HTML without marker should look blocked")
	}
	if LooksBlocked(ExamineRoot(403, hdr("X-Jenkins", "2"), nil), hdr("X-Jenkins", "2")) {
		t.Error("Jenkins 403 is not a block page")
	}
}
