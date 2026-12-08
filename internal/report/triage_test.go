package report

import (
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
)

func TestRank(t *testing.T) {
	cases := []struct {
		name string
		s    Signals
		tier string
	}{
		{"employee config key", Signals{Rule: "ShodanKey", Secret: "x", File: "Zabbix_Shodan.xml", Scope: collectors.ScopeEmployee, Affiliated: true, InHead: true}, TierHigh},
		{"company repo, both scanners", Signals{Rule: "AWS", Secret: "x", File: "deploy/env.sh", Scope: collectors.ScopeCompany, Scanners: 2}, TierHigh},
		{"upstream fixture in company fork", Signals{Rule: "private-key", Secret: "x", File: "tests/operations/tests/RSA.mjs", Scope: collectors.ScopeCompany, Scanners: 2, InHead: true, Upstream: true}, TierLow},
		{"GUID in lab logs", Signals{Rule: "generic-api-key", Secret: "07a21bf5-7a4c-4c81-bffe-5d45dfdaeb25", File: "lab/m365_logs/a.csv", Scope: collectors.ScopeEmployee, Affiliated: true, InHead: true}, TierLow},
		{"generic hit in source", Signals{Rule: "generic-api-key", Secret: "s3cr3tV4lue9", File: "app/settings.py", Scope: collectors.ScopeCompany, Affiliated: true}, TierMedium},
		{"detector hit in encoded exe", Signals{Rule: "Miro", Secret: "Ah1Exyz", File: "nosleep.exe.b64", Scope: collectors.ScopeGist, Affiliated: true, InHead: true}, TierMedium},
		{"placeholder", Signals{Rule: "curl-auth-header", Secret: "YOUR_API_KEY", File: "README.md", Scope: collectors.ScopeEmployee, InHead: true}, TierLow},
		{"third-party specific", Signals{Rule: "Slack", Secret: "x", File: "bot.py", Scope: collectors.ScopeWorkEmail, Affiliated: true}, TierHigh},
	}
	for _, c := range cases {
		score, why := Rank(c.s)
		if got := TierOf(score); got != c.tier {
			t.Errorf("%s: tier %s (score %g, %v), want %s", c.name, got, score, why, c.tier)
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
	if !IsGenericNoise("generic-api-key", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "a.py") {
		t.Error("sha1 should be noise")
	}
	if IsGenericNoise("aws-access-token", "07a21bf5-7a4c-4c81-bffe-5d45dfdaeb25", "a.csv") {
		t.Error("specific rules are never generic noise")
	}
	if cell("-----BEGIN") != "'-----BEGIN" || cell("ok") != "ok" {
		t.Error("csv cell guard")
	}
}
