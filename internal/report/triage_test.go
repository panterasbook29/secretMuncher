package report

import (
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/run"
)

func TestRank(t *testing.T) {
	cases := []struct {
		name string
		s    Signals
		tier string
	}{
		{"employee config key", Signals{Rule: "ShodanKey", Secret: "x", File: "Zabbix_Shodan.xml", Scope: collectors.ScopeEmployee, Affiliated: true, InHead: true}, TierHigh},
		{"company repo, both scanners", Signals{Rule: "AWS", Secret: "x", File: "deploy/env.sh", Scope: collectors.ScopeCompany, Scanners: 2}, TierHigh},
		{"upstream fixture in company fork", Signals{Rule: "private-key", Secret: "x", File: "tests/operations/tests/RSA.mjs", Scope: collectors.ScopeCompany, Scanners: 2, InHead: true, Upstream: UpstreamGuessed}, TierLow},
		{"GUID in lab logs", Signals{Rule: "generic-api-key", Secret: "07a21bf5-7a4c-4c81-bffe-5d45dfdaeb25", File: "lab/m365_logs/a.csv", Scope: collectors.ScopeEmployee, Affiliated: true, InHead: true}, TierLow},
		{"generic hit in source", Signals{Rule: "generic-api-key", Secret: "s3cr3tV4lue9", File: "app/settings.py", Scope: collectors.ScopeCompany, Affiliated: true}, TierMedium},
		{"detector hit in encoded exe", Signals{Rule: "Miro", Secret: "Ah1Exyz", File: "nosleep.exe.b64", Scope: collectors.ScopeGist, Affiliated: true, InHead: true}, TierMedium},
		{"placeholder", Signals{Rule: "curl-auth-header", Secret: "YOUR_API_KEY", File: "README.md", Scope: collectors.ScopeEmployee, InHead: true}, TierLow},
		{"third-party specific", Signals{Rule: "Slack", Secret: "x", File: "bot.py", Scope: collectors.ScopeWorkEmail, Affiliated: true}, TierHigh},
	}
	for _, c := range cases {
		r := Rank(c.s)
		if got := TierOf(r.Score); got != c.tier {
			t.Errorf("%s: tier %s (score %g, %v), want %s", c.name, got, r.Score, r.Reasons, c.tier)
		}
	}
}

func TestPathAndNoise(t *testing.T) {
	for p, want := range map[string]bool{
		"tests/a.js": true, "src/foo_test.go": true, "pkg/x.spec.ts": true, "docs/setup.md": true,
		"config/example.env": true, "src/config.go": false, "contest/main.go": false, "Zabbix_Shodan.xml": false,
	} {
		if IsTestPath(p) != want {
			t.Errorf("IsTestPath(%q) = %v", p, !want)
		}
	}
	if !IsPlaceholder("fake-token-123") || IsPlaceholder("q7mfakeq") || IsPlaceholder("-----BEGIN RSA PRIVATE KEY----- your") {
		t.Error("placeholder: fake at a word start only, never PEM material")
	}
	if cell("-----BEGIN") != "'-----BEGIN" || cell("ok") != "ok" {
		t.Error("csv cell guard")
	}
}

func TestPlausibleKeyName(t *testing.T) {
	for _, c := range []struct {
		k, line, value string
		secret         bool
		want           bool
	}{
		{"api_key", `api_key = "q7mZ..."`, "q7mZ...", false, true},
		{"AWS_SECRET_ACCESS_KEY", `export AWS_SECRET_ACCESS_KEY=abc`, "abc", false, true},
		{"password", `"password": "x"`, "x", false, true},
		{"spring.datasource.password", `spring.datasource.password: x`, "x", false, true},
		{"token", `<token>abc</token>`, "abc", false, true},
		{"q7mZpL2xVb9K", `["q7mZpL2xVb9K", "Zp2wQ8xK"]`, "Zp2wQ8xK", false, false}, // list neighbour, no assignment
		{"q7mZpL2xVb9K", `q7mZpL2xVb9K: x`, "x", true, false},                      // a value of this file
		{"ghp_" + strings.Repeat("a", 36), `ghp_` + strings.Repeat("a", 36) + `=x`, "x", false, false},
		{"pw", `hunter2, pw`, "hunter2", false, false},
		{"user", `curl ftp://host --user x`, "x", false, true},
		{"password", `tool --password=x`, "x", false, true},
		{"password", `"{\"password\": \"x\"}"`, "x", false, true},
		{"DB_PASSWORD", `- DB_PASSWORD=${DB_PASSWORD:-x}`, "x", false, true},
		{"aes256EncryptionKey", `aes256EncryptionKey = "x"`, "x", false, true},
		{"QUJDREVGR0hJSktMTU5PUA", `{"k":["QUJDREVGR0hJSktMTU5PUA=","x"]}`, "x", false, false},      // padded list neighbour
		{"vmPUZE6mv9SD5VNHk4Hl", `CREDS=vmPUZE6mv9SD5VNHk4Hl:x`, "x", false, false},                 // id:secret pair
		{"xvz1evFS4wEEPTGEFPHBog", `TWITTER=xvz1evFS4wEEPTGEFPHBog:x`, "x", false, false},           // id:secret pair, 2 digit runs
		{"xvz1evFS4wEEPTGEFPHBog", `{"creds": "xvz1evFS4wEEPTGEFPHBog:x"}`, "x", false, false},      // id:secret pair in JSON
		{"uVwXyZaBcDeFgH", `CREDS=Qm9bZ+tR/uVwXyZaBcDeFgH:x`, "x", false, false},                    // base64 id tail
		{"a9RuKpZcWdEuQxyz", `KEYS="q2Vh8tR/a9RuKpZcWdEuQxyz= x"`, "x", false, false},               // padded base64 neighbour tail
		{"Xq7Lm2XwT3vNb7_OLD", `Xq7Lm2XwT3vNb7_OLD=Xq7Lm2XwT3vNb7`, "Xq7Lm2XwT3vNb7", false, false}, // the value itself
		{"xvz1evFS4wEEPTGEFPHBog", `xvz1evFS4wEEPTGEFPHBog:x`, "x", false, false},                   // id:secret line
		{"xvz1evFS4wEEPTGEFPHBog", `{"pairs": ["xvz1evFS4wEEPTGEFPHBog:x"]}`, "x", false, false},    // list of pairs
		{"X-Api-Key", `curl -H "X-Api-Key:x" https://h`, "x", false, true},
		{"password", `password:x`, "x", false, true},
		{"rc4", `Rubeus.exe asktgt /user:admin /rc4:x /ptt`, "x", false, true},
		{"Password", `msbuild /p:Password=x`, "x", false, true},
		{"agent-secret", `vault.hashicorp.com/agent-secret: x`, "x", false, true}, // path-like name, not a base64 tail
		{"hashes", `smbpasswd.py -hashes :abcd j.doe@host`, "abcd", false, true},
		{"private", `private X509Certificate cert;`, "X509Certificate", false, false},
		{"9bad", `9bad=x`, "x", false, false},
	} {
		if got := plausibleKeyName(c.k, c.line, c.value, c.secret); got != c.want {
			t.Errorf("plausibleKeyName(%q, %q) = %v, want %v", c.k, c.line, got, c.want)
		}
	}
}

// A GUID sent as an Authorization header is a token (Heroku and other SaaS
// keys are UUIDs): demoted, never hidden (synthetic value).
func TestAuthorizationGUIDNotHidden(t *testing.T) {
	v := "9b2f6c1e-3a7d-4f08-b5e2-c41d8a96f37b"
	for _, m := range []string{`"Authorization": "` + v + `"`, "AUTHORIZATION=" + v, "X-Authentication: " + v, "AUTHORIZATION_HEADER=" + v, `authHeader: "` + v + `"`} {
		r := Rank(Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: v, Match: m, File: "src/client/api.js", Scope: "company", Scanners: 1})
		if excluded(r.Outcome) {
			t.Errorf("%q: hidden as %s (%s)", m, r.Outcome, r.Why)
		}
	}
}

// Only a commit address on a company-tied domain lifts the drive-by label.
func TestCompanyMailLogins(t *testing.T) {
	email := func(addr string, names ...any) Item {
		return Item{Kind: "email", Key: addr, Data: map[string]any{"git_names": names}}
	}
	rep := &Report{Run: run.Config{Company: "Acme Widgets", Domains: []string{"acme.com"}}, Items: []Item{
		{Kind: "domain", Key: "acme-cdn.net"},
		email("jdoe@acme.com", "jdoe"),
		email("asmith@mail.acme-cdn.net", "asmith"),
		email("bwhite@acmewidgets-training.com", "bwhite"),
		email("cgreen@bigcorp.com", "cgreen"),
		email("dblue@gmail.com", "dblue"),
	}}
	got := companyMailLogins(rep)
	for _, l := range []string{"jdoe", "asmith", "bwhite"} {
		if !got[l] {
			t.Errorf("%s not tied", l)
		}
	}
	for _, l := range []string{"cgreen", "dblue"} {
		if got[l] {
			t.Errorf("%s tied by an unrelated domain", l)
		}
	}
	// Generic words of the company name tie nothing.
	// A short seed label is an ordinary word part elsewhere.
	rep = &Report{Run: run.Config{Company: "United Parcel Service", Domains: []string{"ups.com"}}, Items: []Item{email("s@start-ups.io", "s")}}
	if companyMailLogins(rep)["s"] {
		t.Error("short seed label tied start-ups.io")
	}
	rep = &Report{Run: run.Config{Company: "Stone Ridge Information Security", Domains: []string{"sris.example"}}, Items: []Item{
		email("x@securityinfo.com", "x"), email("y@stonewall.com", "y"), email("z@sris-labs.com", "z"),
	}}
	got = companyMailLogins(rep)
	if got["x"] || got["y"] || !got["z"] {
		t.Errorf("generic words: %v", got)
	}
}
