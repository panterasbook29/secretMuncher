package report

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/collectors"
	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// All values below are synthetic.

const (
	genTestGUID = "4f1c2a9e-7b3d-4e8a-9c21-5d6f7a8b9c0d"
	genTestHex  = "3c9a1f0e7b2d4c6a8e5f1b3d7a9c2e4f"
	genTestTok  = "Q7mZpL2xVb9KtR4n"
)

// genTestFind returns the adjustment with this reason, if any.
func genTestFind(adjs []Adj, reason string) (Adj, bool) {
	for _, a := range adjs {
		if a.Reason == reason {
			return a, true
		}
	}
	return Adj{}, false
}

// genTestOutcome returns the first noise/drop reason, "" if none.
func genTestOutcome(adjs []Adj) string {
	for _, a := range adjs {
		if a.Outcome != "" {
			return a.Outcome + ":" + a.Reason
		}
	}
	return ""
}

func genTestPoints(adjs []Adj) float64 {
	p := 0.0
	for _, a := range adjs {
		p += a.Points
	}
	return p
}

func genTestJWT(header, payload string, sigLen int) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload)) + "." + strings.Repeat("Q7mZpL2x", sigLen/8+1)[:sigLen]
}

func TestGenPlaceholderFamily(t *testing.T) {
	longBlob := strings.Repeat("Q7mZpL2xVb9KtR4n", 13) + "xxxx" // 212 chars of base64
	shortBlob := strings.Repeat("Q7mZpL2xVb9KtR4n", 8) + "xxxx"
	jwt := genTestJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"q7m"}`, 43)
	badSigJWT := genTestJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"q7m"}`, 20)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	shortJWT := genTestJWT(`{"alg":"HS256"}`, `{"sub":"q7m"}`, 43)
	line := func(l string) *locctx.Ctx { return &locctx.Ctx{Kind: "text", Line: l} }
	cases := []struct {
		name  string
		s     Signals
		class string
		want  string // placeholder reason, "" for none
	}{
		// R12 a: rePlaceholder with "fake" at a word start.
		{"fake at start", Signals{Rule: "generic-api-key", Secret: "fake_token_Q7mZpL2x"}, ClassGeneric, "placeholder value"},
		{"fake after separator", Signals{Rule: "Github", Secret: "ghp_FAKEtoken" + "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6G"}, ClassSpecific, "placeholder value"},
		{"fake inside a word", Signals{Rule: "generic-api-key", Secret: "makefakeQ7mZpL2x"}, ClassGeneric, ""},
		{"old placeholder words", Signals{Rule: "curl-auth-header", Secret: "YOUR_API_KEY"}, ClassSpecific, "placeholder value"},
		{"template", Signals{Rule: "Slack", Secret: "${SLACK_TOKEN}"}, ClassSpecific, "placeholder value"},
		{"random token", Signals{Rule: "generic-api-key", Secret: "Xk29pQ7mZ1vR"}, ClassGeneric, ""},
		// Guards: PEM material and long encoded blobs.
		{"PEM with example", Signals{Rule: "private-key", Secret: "-----BEGIN PRIVATE KEY-----\nexampleQ7mZpL2x\n-----END PRIVATE KEY-----"}, ClassSpecific, ""},
		{"long blob with xxxx", Signals{Rule: "Aiven", Secret: longBlob}, ClassSpecific, ""},
		{"short blob with xxxx", Signals{Rule: "Aiven", Secret: shortBlob}, ClassSpecific, "placeholder value"},
		// Sequential tokens (all rules).
		{"sequential", Signals{Rule: "generic-api-key", Secret: "abcd1234efgh5678"}, ClassGeneric, "placeholder value"},
		{"sequential descending digits", Signals{Rule: "Box", Secret: "9f8a7b6c5d4e"}, ClassKeyword, "placeholder value"},
		{"pure digits never sequential", Signals{Rule: "hashicorp-tf-password", Secret: "123456789012"}, ClassSpecific, ""},
		{"short sequential token", Signals{Rule: "Box", Secret: "a1b2c3d4"}, ClassKeyword, ""},
		// Self-describing values and sequence substrings: generic, no password key.
		{"self-describing", Signals{Rule: "generic-api-key", Secret: "secret_key_here_99", Match: `app_secret = "secret_key_here_99"`}, ClassGeneric, "placeholder value"},
		{"self-describing under password key", Signals{Rule: "generic-api-key", Secret: "secret_key_here_99", Match: `db_password = "secret_key_here_99"`}, ClassGeneric, ""},
		{"self-describing too long", Signals{Rule: "generic-api-key", Secret: "secret_" + "key_" + "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6"}, ClassGeneric, ""},
		{"self-describing specific rule", Signals{Rule: "Slack", Secret: "secret_key_here_99"}, ClassSpecific, ""},
		{"sequence substring", Signals{Rule: "generic-api-key", Secret: "pk-abc123Q7mZ", Match: `api_key = "pk-abc123Q7mZ"`}, ClassGeneric, "placeholder value"},
		{"sequence substring under password key", Signals{Rule: "generic-api-key", Secret: "Company123456789", Match: `passwd = "Company123456789"`}, ClassGeneric, ""},
		// Elided values.
		{"elided value", Signals{Rule: "generic-api-key", Secret: "Q7mZpL2xVb..."}, ClassGeneric, "elided or truncated value"},
		{"elided unicode", Signals{Rule: "Slack", Secret: "xoxb-Q7mZ…pL2x"}, ClassSpecific, "elided or truncated value"},
		{"elided PEM is not ours", Signals{Rule: "private-key", Secret: "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"}, ClassSpecific, ""},
		{"elided beats placeholder", Signals{Rule: "generic-api-key", Secret: "your_key..."}, ClassGeneric, "elided or truncated value"},
		{"line elision, variable length", Signals{Rule: "generic-api-key", Secret: genTestTok, Ctx: line("token: " + genTestTok + "... see vault")}, ClassGeneric, "elided or truncated value"},
		{"line elision, unicode", Signals{Rule: "curl-auth-user", Secret: genTestTok, Ctx: line("curl -u u:" + genTestTok + "…")}, ClassSpecific, "elided or truncated value"},
		{"line elision, fixed length rule", Signals{Rule: "Github", Secret: "ghp_" + "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29", Ctx: line("rotated ghp_" + "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29...")}, ClassSpecific, ""},
		{"line without ellipsis", Signals{Rule: "generic-api-key", Secret: genTestTok, Ctx: line("token: " + genTestTok + ".")}, ClassGeneric, ""},
		{"whole JWT followed by ellipsis", Signals{Rule: "jwt", Secret: jwt, Ctx: line("Authorization: Bearer " + jwt + "...")}, ClassSpecific, ""},
		{"malformed JWT followed by ellipsis", Signals{Rule: "jwt", Secret: badSigJWT, Ctx: line("Bearer " + badSigJWT + "...")}, ClassSpecific, "elided or truncated value"},
		{"JWT header with full token on line", Signals{Rule: "generic-api-key", Secret: header, Ctx: line(header + "... full: " + shortJWT)}, ClassGeneric, ""},
		{"JWT header alone on line", Signals{Rule: "generic-api-key", Secret: header, Ctx: line("token " + header + "...")}, ClassGeneric, "elided or truncated value"},
		// Connection strings and SQL Server: connAdjs owns them.
		{"URI left to connAdjs", Signals{Rule: "Postgres", Secret: "postgres://user:your_password@db.example.com/app"}, ClassSpecific, ""},
		{"SQLServer left to connAdjs", Signals{Rule: "SQLServer", Secret: "YourPassword..."}, ClassSpecific, ""},
	}
	for _, c := range cases {
		adjs := genericAdjs(c.s, c.class)
		got := ""
		n := 0
		for _, a := range adjs {
			if a.Placeholder {
				n++
				got = a.Reason
				if a.Points != -4 {
					t.Errorf("%s: placeholder points %g, want -4", c.name, a.Points)
				}
			}
		}
		if got != c.want {
			t.Errorf("%s: placeholder %q, want %q (%v)", c.name, got, c.want, adjs)
		}
		if n > 1 {
			t.Errorf("%s: %d placeholder adjs, want at most 1", c.name, n)
		}
	}
	if !strings.HasPrefix(shortJWT, header+".") {
		t.Fatal("synthetic JWT header mismatch")
	}
}

func TestGenSeqToken(t *testing.T) {
	for v, want := range map[string]bool{
		"abcd1234efgh5678":        true,
		"SECRET_KEY_9f8a7b6c5d4e": true,
		"a1b2c3d4e5f6":            true,
		"zyxw9876vuts":            true,
		"a1b2c3d4e5f6q":           true, // one break in the letters
		"Xk29pQ7mZ1vR":            false,
		"12345678901234":          false, // no letters
		"abcdefghijklmn":          false, // no digits
		"a1b2c3d4":                false, // shorter than 12
		"a1b3c5d7e9f2":            false, // digits do not step by 1
		"q1z2m3k4p5x6":            false, // letters jump
	} {
		if got := genSeqToken(v); got != want {
			t.Errorf("genSeqToken(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestGenericKeyName(t *testing.T) {
	cases := []struct {
		match, value, name, sep string
	}{
		{`"UniqueTokenIdentifier":"Q7mZpL2xVb9KtR4n"`, genTestTok, "UniqueTokenIdentifier", ":"},
		{`api_key: "3c9a1f0e7b2d4c6a8e5f1b3d7a9c2e4f"`, genTestHex, "api_key", ":"},
		{`userKey,` + genTestGUID, genTestGUID, "userKey", ","},
		{`Sec-WebSocket-Key: Q7mZpL2xVb9KtR4nWc8YhA==`, "Q7mZpL2xVb9KtR4nWc8YhA==", "Sec-WebSocket-Key", ":"},
		{`client_secret = "` + genTestGUID + `"`, genTestGUID, "client_secret", "="},
		// Value cut by the match clip: found by its first 12 characters.
		{`api_token = "Q7mZpL2xVb9K…`, "Q7mZpL2xVb9KtR4nWc8Y", "api_token", "="},
		// Value at the start, value missing, no keyword before it.
		{genTestTok + ` = token`, genTestTok, "", ""},
		{`api_key = "other"`, genTestTok, "", ""},
		{`session_id = "` + genTestTok + `"`, genTestTok, "", ""},
		{"", genTestTok, "", ""},
	}
	for _, c := range cases {
		name, sep := genKeyName(c.match, c.value)
		if name != c.name || sep != c.sep {
			t.Errorf("genKeyName(%q) = %q %q, want %q %q", c.match, name, sep, c.name, c.sep)
		}
		if got := GenericKeyName(c.match, " "+c.value+" "); got != c.name {
			t.Errorf("GenericKeyName(%q) = %q, want %q", c.match, got, c.name)
		}
	}
	for name, want := range map[string]string{
		"UniqueTokenIdentifier": "unique token identifier",
		"wpa_key_mgmt":          "wpa key mgmt",
		"HTTPServerKey":         "http server key",
		"Key Name":              "key name",
		"isKeyAvailable":        "is key available",
		"api-key.v2":            "api key v2",
	} {
		if got := strings.Join(genTokens(name), " "); got != want {
			t.Errorf("genTokens(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestGenGenericRules(t *testing.T) {
	src := func(match, value, file string) Signals {
		return Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: value, Match: match, File: file}
	}
	cases := []struct {
		name    string
		s       Signals
		outcome string  // first noise reason ("" for none)
		has     string  // a reason that must be present ("" to skip)
		lacks   string  // a reason that must be absent ("" to skip)
		points  float64 // sum of points
	}{
		// R18 non-credential key name.
		{"unique token identifier", src(`"UniqueTokenIdentifier":"`+genTestTok+`"`, genTestTok, "audit.json"), "noise:non-credential key name", "", "", 0},
		{"key mgmt", src(`wpa_key_mgmt=`+genTestTok, genTestTok, "hostapd.conf"), "noise:non-credential key name", "", "", 0},
		{"session_id has no keyword", src(`session_id = "`+genTestTok+`"`, genTestTok, "app.py"), "", "", "", 0},
		{"secret_id stays", src(`secret_id = "`+genTestTok+`"`, genTestTok, "app.py"), "", "", "", 0},
		{"api session id stays", src(`api_session_id = "`+genTestTok+`"`, genTestTok, "app.py"), "", "", "", 0},
		{"comma separator", src(`key_ids, `+genTestTok, genTestTok, "app.py"), "", "", "", 0},
		{"credential key", src(`api_key = "`+genTestTok+`"`, genTestTok, "app.py"), "", "", "", 0},
		{"code key not in the list", src(`access_code = "`+genTestTok+`"`, genTestTok, "app.py"), "", "", "", 0},

		// R19 GUID identifier.
		{"GUID user key in csv", src(`userKey,`+genTestGUID, genTestGUID, "signins.csv"), "noise:GUID identifier", "", "GUID or hash", 0},
		{"GUID under non-credential key", src(`api_resource = "`+genTestGUID+`"`, genTestGUID, "app.py"), "noise:GUID identifier", "", "GUID or hash", 0},
		{"GUID, unknown key, data file", src("", genTestGUID, "export/a.csv"), "noise:GUID identifier", "", "", 0},
		{"GUID, unknown key, binary blob", Signals{Rule: "generic-api-key", Secret: genTestGUID, File: "bin/tool", Ctx: &locctx.Ctx{Kind: "binary"}}, "noise:GUID identifier", "", "", 0},
		{"GUID, unknown key, source", src("", genTestGUID, "app.py"), "", "GUID or hash", "", -5},
		{"GUID under token key", src(`app_token = "`+genTestGUID+`"`, genTestGUID, "app.py"), "", "GUID or hash", "", -5},
		{"GUID under password in csv", src(`password,`+genTestGUID, genTestGUID, "users.csv"), "", "GUID or hash", "", -5},
		// R20 exemption.
		{"GUID under client_secret", src(`client_secret = "`+genTestGUID+`"`, genTestGUID, "app.py"), "", "hex/GUID under credential key", "GUID or hash", 0},
		{"hex under api_key", src(`api_key: "`+genTestHex+`"`, genTestHex, "verse.js"), "", "hex/GUID under credential key", "GUID or hash", 0},
		{"hex under bearer", src(`auth_bearer: `+genTestHex, genTestHex, "notes.md"), "", "hex/GUID under credential key", "GUID or hash", 0},
		{"hex under hashed api key", src(`api_key_sha256: "`+strings.Repeat("3c9a1f0e", 8)+`"`, strings.Repeat("3c9a1f0e", 8), "app.py"), "", "GUID or hash", "hex/GUID under credential key", -5},
		{"hex, unknown key", src("", "0x"+genTestHex, "app.py"), "", "GUID or hash", "", -5},
		{"hex under non-credential key", src(`key_id = "`+genTestHex+`"`, genTestHex, "app.py"), "noise:non-credential key name", "GUID or hash", "", -5},

		// R19 data-dump identifier.
		{"key id in log", src(`KeyId,`+genTestTok, genTestTok, "audit.log"), "noise:identifier in data dump", "", "", 0},
		{"key name in csv", src(`"Key Name","`+genTestTok+`"`, genTestTok, "events.csv"), "noise:identifier in data dump", "", "", 0},
		{"tab is not a separator", src("Key Name\t"+genTestTok, genTestTok, "events.tsv"), "", "", "", 0},
		{"key id in har is kept", src(`KeyId,`+genTestTok, genTestTok, "session.har"), "", "", "", 0},
		{"session key id in log is kept", src(`SessionKeyId,`+genTestTok, genTestTok, "audit.log"), "", "", "", 0},
		{"plain key in log is kept", src(`api_key=`+genTestTok, genTestTok, "app.log"), "", "", "", 0},

		// R21 code identifier.
		{"camelCase symbol in C", src(`authtype = authTypeBearerToken;`, "authTypeBearerToken", "src/eap.c"), "noise:code identifier", "", "", 0},
		{"symbol under password key", src(`password = authTypeBearerToken;`, "authTypeBearerToken", "src/eap.c"), "", "", "", 0},
		{"upper snake constant", src(`auth = AUTH_TYPE_BEARER`, "AUTH_TYPE_BEARER", "config.yml"), "noise:code identifier", "", "", 0},
		{"unquoted symbol in source", src(`auth_key = getKeyMgmt;`, "getKeyMgmt", "src/wpa.c"), "noise:code identifier", "", "", 0},
		{"quoted string in source", src(`auth_key = "getKeyMgmt";`, "getKeyMgmt", "src/wpa.c"), "", "", "", 0},
		{"unquoted symbol outside source", src(`auth_key = getKeyMgmt`, "getKeyMgmt", "wpa.conf"), "", "", "", 0},
		{"word plus digits tail", src(`api_key = bluehorse42`, "bluehorse42", "app.py"), "", "", "", 0},
		{"random token in source", src(`auth = Xk29pQ7mZ1vR;`, "Xk29pQ7mZ1vR", "src/eap.c"), "", "", "", 0},
		{"kubernetes-style token", src(`token = q7mzpl.2xvb9ktr4nwc8y`, "q7mzpl.2xvb9ktr4nwc8y", "join.sh"), "", "", "", 0},
		{"secret word in key", src(`client_secret_value = authTypeBearerToken`, "authTypeBearerToken", "x.c"), "", "", "", 0},

		// R22 publishable tokens and WebSocket nonces.
		{"stripe publishable", src(`stripe_key = "pk_test_Q7mZpL2xVb9KtR4nWc8Y"`, "pk_test_Q7mZpL2xVb9KtR4nWc8Y", "checkout.js"), "noise:publishable client token", "", "", 0},
		{"mapbox public", src(`accessToken: 'pk.eyJ1IjoicTdteiJ9.Q7mZpL2xVb9KtR4n'`, "pk.eyJ1IjoicTdteiJ9.Q7mZpL2xVb9KtR4n", "map.js"), "noise:publishable client token", "", "", 0},
		{"stripe secret stays", src(`stripe_key = "sk_test_Q7mZpL2xVb9KtR4nWc8Y"`, "sk_test_Q7mZpL2xVb9KtR4nWc8Y", "checkout.js"), "", "", "", 0},
		{"websocket key", src(`Sec-WebSocket-Key: Q7mZpL2xVb9KtR4nWc8YhA==`, "Q7mZpL2xVb9KtR4nWc8YhA==", "ws_test.go"), "noise:WebSocket handshake nonce", "", "", 0},
		{"other header stays", src(`X-Api-Key: Q7mZpL2xVb9KtR4nWc8YhA==`, "Q7mZpL2xVb9KtR4nWc8YhA==", "client.go"), "", "", "", 0},
	}
	for _, c := range cases {
		adjs := genericAdjs(c.s, ClassGeneric)
		if got := genTestOutcome(adjs); got != c.outcome {
			t.Errorf("%s: outcome %q, want %q (%v)", c.name, got, c.outcome, adjs)
		}
		if c.has != "" {
			if _, ok := genTestFind(adjs, c.has); !ok {
				t.Errorf("%s: missing %q (%v)", c.name, c.has, adjs)
			}
		}
		if c.lacks != "" {
			if _, ok := genTestFind(adjs, c.lacks); ok {
				t.Errorf("%s: unexpected %q (%v)", c.name, c.lacks, adjs)
			}
		}
		if got := genTestPoints(adjs); got != c.points {
			t.Errorf("%s: points %g, want %g (%v)", c.name, got, c.points, adjs)
		}
	}
}

func TestGenGenericOnly(t *testing.T) {
	// The generic-only rules never touch other detector classes.
	for _, c := range []struct {
		s     Signals
		class string
	}{
		{Signals{Rule: "Box", Scanner: "trufflehog", Secret: genTestHex, File: "a.csv"}, ClassKeyword},
		{Signals{Rule: "Heroku", Scanner: "trufflehog", Secret: genTestGUID, File: "a.csv"}, ClassSpecific},
		{Signals{Rule: "stripe-access-token", Secret: "pk_test_Q7mZpL2xVb9KtR4nWc8Y", Match: `stripe_key = "pk_test_Q7mZpL2xVb9KtR4nWc8Y"`}, ClassSpecific},
		{Signals{Rule: "slack-webhook", Secret: "AUTH_TYPE_BEARER", Match: "auth = AUTH_TYPE_BEARER"}, ClassSpecific},
	} {
		if adjs := genericAdjs(c.s, c.class); len(adjs) != 0 {
			t.Errorf("%s %s: %v, want none", c.s.Rule, c.s.Secret, adjs)
		}
	}
}

func TestGenTFDummy(t *testing.T) {
	cases := []struct {
		secret, file, upstream string
		outcome                string
		points                 float64
	}{
		{`"changeme123"`, "testdata/main.tf", "", "noise:dummy password in test fixture", -4},
		{`"changeme123"`, "main.tf", "", "", -5},
		{`"changeme123"`, "main.tf", UpstreamProven, "noise:dummy password in test fixture", -4},
		{`"changeme123"`, "main.tf", UpstreamGuessed, "", -5},
		{`"Xk29pQ7mZ1vR"`, "testdata/main.tf", "", "", 0},
		{`"password"`, "modules/db/main_test.tf", "", "noise:dummy password in test fixture", 0},
		{`'my_secret_01'`, "main.tf", "", "", -1},
		{`"test-pass"`, "spec/fixtures/a.tf", "", "noise:dummy password in test fixture", 0},
		{`"zzzzzzzz"`, "main.tf", "", "", -1},
		{`"12345678"`, "main.tf", "", "", -1},
		{`"zzz"`, "main.tf", "", "", 0},
		{`"admin_kafka_prod_8xq"`, "main.tf", "", "", 0},
		{`"Secret_k8Hq3Zp0"`, "main.tf", "", "", 0},
		{`"changeme123"`, "docs/main.tf", "", "", -5}, // docs/ is not a fixture
	}
	for _, c := range cases {
		s := Signals{Rule: "hashicorp-tf-password", Scanner: "gitleaks", Secret: c.secret, File: c.file, Upstream: c.upstream}
		adjs := genericAdjs(s, ClassSpecific)
		if got := genTestOutcome(adjs); got != c.outcome {
			t.Errorf("%s in %s: outcome %q, want %q (%v)", c.secret, c.file, got, c.outcome, adjs)
		}
		if got := genTestPoints(adjs); got != c.points {
			t.Errorf("%s in %s: points %g, want %g (%v)", c.secret, c.file, got, c.points, adjs)
		}
	}
	// Other rules never get the Terraform check.
	if adjs := genericAdjs(Signals{Rule: "generic-password", Secret: "admin123", File: "testdata/a.tf"}, ClassGeneric); len(adjs) != 0 {
		t.Errorf("non-tf rule: %v", adjs)
	}
}

func TestGenIdentShape(t *testing.T) {
	for v, want := range map[string]bool{
		"AUTH_TYPE_BEARER":      true,
		"authTypeBearerToken":   true,
		"AuthTypeBearer2":       true,
		"key_mgmt_suite":        true,
		"key-mgmt-suite":        false, // "mgmt" has no vowel and there is no underscore
		"eap.peer.method":       true,
		"NL80211_CMD_GET_KEY":   true,
		"Asn1Encodable":         true,
		"kqzt-wmbf-rhxn-pdcv":   false, // no vowels
		"Xk29pQ7mZ1vR":          false,
		genTestTok:              false,
		"q7mzpl.2xvb9ktr4nwc8y": false, // too many consonants in a row
		"":                      false,
	} {
		if got := genIdentShape(v); got != want {
			t.Errorf("genIdentShape(%q) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]bool{
		"authTypeBearerToken": true,
		"AUTH_TYPE_BEARER":    true,
		"getKeyMgmt":          false, // "Mgmt" has no vowel
		"EAP_TYPE_PEAP_TLS":   false,
		"blue42horse":         true,
		"abcd1234efgh5678":    false, // too many digit parts
		"HTTPServerName":      false, // "HTTP" has no vowel
		"IOParserNode":        true,
	} {
		if got := genPronounceable(v); got != want {
			t.Errorf("genPronounceable(%q) = %v, want %v", v, got, want)
		}
	}
	if got := strings.Join(genWordParts("HTTPServer2Name_x"), " "); got != "HTTP Server 2 Name x" {
		t.Errorf("genWordParts = %q", got)
	}
}

func TestGenRankIntegration(t *testing.T) {
	// Through Rank: noise outcome, the -5 replaced by noise, a single placeholder.
	r := Rank(Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: genTestGUID, Match: `userKey,` + genTestGUID,
		File: "signins.csv", Scope: collectors.ScopeEmployee, Affiliated: true, InHead: true})
	if r.Outcome != OutcomeNoise || r.Why != "GUID identifier" {
		t.Errorf("GUID in csv: outcome %q %q", r.Outcome, r.Why)
	}
	for _, why := range r.Reasons {
		if why == "GUID or hash" {
			t.Errorf("GUID identifier still has the -5: %v", r.Reasons)
		}
	}
	r = Rank(Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: "fake_abcd1234efgh5678...", File: "app.py"})
	n := 0
	for _, why := range r.Reasons {
		if why == "placeholder value" || why == "elided or truncated value" {
			n++
		}
	}
	if n != 1 || r.Score != -4 {
		t.Errorf("placeholder cap: score %g reasons %v", r.Score, r.Reasons)
	}
	r = Rank(Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: genTestHex, Match: `api_key: "` + genTestHex + `"`,
		File: "verse.js", Scope: collectors.ScopeEmployee, InHead: true})
	if r.Score != 2 || r.Outcome != "" {
		t.Errorf("hex under api_key: score %g outcome %q reasons %v", r.Score, r.Outcome, r.Reasons)
	}
}

// TestGenTruePositives: realistic synthetic credentials that the family must
// neither hide (noise/drop) nor demote.
func TestGenTruePositives(t *testing.T) {
	pemBody := strings.Repeat("Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7mZ1vRbN5cT8wLq3Hs0Jd4Fg6A\n", 3)
	pem := "-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "-----END RSA PRIVATE KEY-----"
	liveJWT := genTestJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"svc-billing","exp":4102444800}`, 43)
	gen := func(match, value, file string) Signals {
		return Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: value, Match: match, File: file,
			Ctx: &locctx.Ctx{Kind: "text", Line: match}}
	}
	cases := []struct {
		name  string
		s     Signals
		class string
	}{
		{"40-char token under API_KEY", gen(`API_KEY = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m"`, "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m", "app/config.py"), ClassGeneric},
		{"django secret key", gen(`SECRET_KEY = 'k8Hq3Zp0vT5wN2rB7yL4mX9cF6jD1sGq'`, "k8Hq3Zp0vT5wN2rB7yL4mX9cF6jD1sGq", "app/settings.py"), ClassGeneric},
		{"azure client secret", gen(`"client_secret": "Q7m~Zp.L2xVb9KtR4nWc8YhJ3sDf6GaE1u"`, "Q7m~Zp.L2xVb9KtR4nWc8YhJ3sDf6GaE1u", "appsettings.json"), ClassGeneric},
		{"human password under DB_PASSWORD", gen(`DB_PASSWORD=Hillsboro2023Admin`, "Hillsboro2023Admin", ".env"), ClassGeneric},
		{"pronounceable password, compound key", gen(`adminpassword=SummerGardenHouse`, "SummerGardenHouse", "app.ini"), ClassGeneric},
		{"pronounceable password, compound pwd key", gen(`rootpwd_key: MorningCoffeeTable`, "MorningCoffeeTable", "conf.yml"), ClassGeneric},
		{"pronounceable secret, compound key", gen(`dbsecret = BlueOceanWave`, "BlueOceanWave", "settings.ini"), ClassGeneric},
		{"pronounceable password after a no-break space", gen("password = SummerGardenHouse", "SummerGardenHouse", "notes.txt"), ClassGeneric},
		{"aws secret key", gen(`aws_secret_access_key = Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u/Xk29pQ`, "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u/Xk29pQ", "home/.aws/credentials"), ClassGeneric},
		{"bearer token in a log", gen(`Authorization: Bearer Q7mZpL2xVb9KtR4nWc8Y`, "Q7mZpL2xVb9KtR4nWc8Y", "logs/app.log"), ClassGeneric},
		{"session token in a log", gen(`session_token=Q7mZpL2xVb9KtR4nWc8Y`, "Q7mZpL2xVb9KtR4nWc8Y", "logs/app.log"), ClassGeneric},
		{"api key column in csv", gen(`api_key,Q7mZpL2xVb9KtR4nWc8YhJ3s`, "Q7mZpL2xVb9KtR4nWc8YhJ3s", "export/keys.csv"), ClassGeneric},
		{"password in json", gen(`"password": "Tr0ub4dor&3"`, "Tr0ub4dor&3", "users.json"), ClassGeneric},
		{"quoted dotted token in go", gen(`token := "q7mzpl.2xvb9ktr4nwc8y"`, "q7mzpl.2xvb9ktr4nwc8y", "cmd/join.go"), ClassGeneric},
		{"stripe secret key", gen(`stripe_key = "sk_live_`+"Q7mZpL2xVb9KtR4nWc8YhJ3s"+`"`, "sk_live_"+"Q7mZpL2xVb9KtR4nWc8YhJ3s", "billing.js"), ClassGeneric},
		{"google api key", gen(`apiKey: "AIza`+"SyQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uX"+`"`, "AIza"+"SyQ7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uX", "src/firebase.ts"), ClassGeneric},
		{"upper-case token in quotes", gen(`AUTH_TOKEN = "Q7MZ_PL2X_VB9K_TR4N"`, "Q7MZ_PL2X_VB9K_TR4N", "deploy.py"), ClassGeneric},
		{"live JWT under a token key", gen(`auth_token = "`+liveJWT+`"`, liveJWT, "client.js"), ClassGeneric},
		{"postgres URI", Signals{Rule: "Postgres", Scanner: "trufflehog", Secret: "postgres://svc_app:Q7mZpL2xVb9K@db-prod.corp.internal:5432/app"}, ClassSpecific},
		{"PEM private key with body", Signals{Rule: "private-key", Scanner: "gitleaks", Secret: pem, File: "deploy/id_rsa", Ctx: &locctx.Ctx{Kind: "text", Line: "-----BEGIN RSA PRIVATE KEY-----"}}, ClassSpecific},
		{"JWT with future exp", Signals{Rule: "JWT", Scanner: "trufflehog", Secret: liveJWT, Ctx: &locctx.Ctx{Kind: "text", Line: "Authorization: Bearer " + liveJWT}}, ClassSpecific},
		{"JWT followed by prose ellipsis", Signals{Rule: "jwt", Scanner: "gitleaks", Secret: liveJWT, Ctx: &locctx.Ctx{Kind: "text", Line: "use " + liveJWT + "... then call /me"}}, ClassSpecific},
		{"github token", Signals{Rule: "Github", Scanner: "trufflehog", Secret: "ghp_Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29", Ctx: &locctx.Ctx{Kind: "text", Line: "token: ghp_Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29"}}, ClassSpecific},
		{"terraform real password", Signals{Rule: "hashicorp-tf-password", Scanner: "gitleaks", Secret: `"Xk29pQ7mZ1vR!"`, File: "main.tf"}, ClassSpecific},
		{"keyword detector token", Signals{Rule: "Box", Scanner: "trufflehog", Secret: "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u", File: "box.py"}, ClassKeyword},
	}
	for _, c := range cases {
		for _, a := range genericAdjs(c.s, c.class) {
			if a.Outcome != "" || a.Points < 0 {
				t.Errorf("%s: true positive hit by %+v", c.name, a)
			}
		}
	}
	// GUID-shaped API keys under credential keys: kept, no -5.
	for _, m := range []string{"X-Api-Key: " + genTestGUID, "HEROKU_API_KEY=" + genTestGUID, "api_key = \"" + genTestGUID + "\""} {
		for _, file := range []string{"deploy.sh", "session.har", "export/a.csv"} {
			adjs := genericAdjs(Signals{Rule: "generic-api-key", Secret: genTestGUID, Match: m, File: file}, ClassGeneric)
			if genTestOutcome(adjs) != "" || genTestPoints(adjs) != 0 {
				t.Errorf("%q in %s: %v", m, file, adjs)
			}
		}
	}
}

// TestGenPasswordKeyGates: compound password keys gate R21 and the R12
// self-describing/sequence check like split ones do.
func TestGenPasswordKeyGates(t *testing.T) {
	for tok, want := range map[string]bool{
		"password": true, "pw": true, "adminpassword": true, "rootpwd": true, "dbpass": true, "rootpw": true,
		"mypasscode": true, "wpapassphrase": true, "pass": true,
		"bypas": false, "api": false, "key": false, "token": false, "compass2": false, "secret": false,
	} {
		if got := genPwWord(tok); got != want {
			t.Errorf("genPwWord(%q) = %v, want %v", tok, got, want)
		}
	}
	gen := func(match, value string) []Adj {
		return genericAdjs(Signals{Rule: "generic-api-key", Secret: value, Match: match, File: "app.ini"}, ClassGeneric)
	}
	for _, c := range []struct {
		match, value, outcome string
		points                float64
	}{
		{`adminpassword = Company123456789`, "Company123456789", "", 0},
		{`app_token = Company123456789`, "Company123456789", "", -4},
		{`usercreds_token = BlueOceanWave`, "BlueOceanWave", "", 0},
		{`bypass_key = BlueOceanWave`, "BlueOceanWave", "", 0}, // ends in "pass": kept visible
		{`auth_key = BlueOceanWave`, "BlueOceanWave", "noise:code identifier", 0},
		{`clientsecretkey = BlueOceanWave`, "BlueOceanWave", "", 0},
	} {
		adjs := gen(c.match, c.value)
		if got := genTestOutcome(adjs); got != c.outcome {
			t.Errorf("%s: outcome %q, want %q (%v)", c.match, got, c.outcome, adjs)
		}
		if got := genTestPoints(adjs); got != c.points {
			t.Errorf("%s: points %g, want %g (%v)", c.match, got, c.points, adjs)
		}
	}
}

// TestGenKeyNameUnicode: the key regex follows Python's Unicode \w and \s.
func TestGenKeyNameUnicode(t *testing.T) {
	for _, c := range []struct{ match, name, sep string }{
		{"api_key = \"" + genTestTok + "\"", "api_key", "="},
		{"password = \"" + genTestTok + "\"", "password", "="},
		{"secret\v= " + genTestTok, "secret", "="},
		{"clé_token = \"" + genTestTok + "\"", "clé_token", "="},
		{"пароль_api_key: " + genTestTok, "пароль_api_key", ":"},
	} {
		name, sep := genKeyName(c.match, genTestTok)
		if name != c.name || sep != c.sep {
			t.Errorf("genKeyName(%q) = %q %q, want %q %q", c.match, name, sep, c.name, c.sep)
		}
	}
}

func TestGenExt(t *testing.T) {
	for file, want := range map[string]string{
		"a/b.CSV": ".csv", ".log": "", "dir/.csv": "", "dir/..csv": "", "x/.hidden.csv": ".csv", "x.tar.gz": ".gz",
		"a.b/c": "", "dir/": "", "": "", "foo.": ".",
	} {
		if got := genExt(file); got != want {
			t.Errorf("genExt(%q) = %q, want %q", file, got, want)
		}
	}
	// Dot files are not data dumps (Python posixpath.splitext semantics).
	adjs := genericAdjs(Signals{Rule: "generic-api-key", Secret: genTestGUID, File: "logs/.log"}, ClassGeneric)
	if _, ok := genTestFind(adjs, "GUID or hash"); !ok {
		t.Errorf("GUID in a dot file: %v", adjs)
	}
}

func TestGenJWTWhole(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	header := enc([]byte(`{"alg":"HS256"}`))
	full := genTestJWT(`{"alg":"HS256"}`, `{"sub":"q7m"}`, 43)
	arrayPayload := header + "." + enc([]byte(`[1,2]`)) + "." + strings.Repeat("Q", 43)
	badUTF8 := enc([]byte("{\"alg\":\"\xff\"}")) + "." + enc([]byte(`{"a":1}`)) + "." + strings.Repeat("Q", 43)
	for _, c := range []struct {
		name, v, line string
		want          bool
	}{
		{"whole HS256", full, full + "...", true},
		{"wrong signature length", genTestJWT(`{"alg":"HS256"}`, `{"sub":"q7m"}`, 44), "x", false},
		{"RS256 342", genTestJWT(`{"alg":"RS256"}`, `{"sub":"q7m"}`, 342), "x", true},
		{"RS256 100", genTestJWT(`{"alg":"RS256"}`, `{"sub":"q7m"}`, 100), "x", false},
		{"unknown alg", genTestJWT(`{"alg":"none"}`, `{"sub":"q7m"}`, 5), "x", true},
		{"alg not a string", genTestJWT(`{"alg":5}`, `{"sub":"q7m"}`, 5), "x", true},
		{"no alg", genTestJWT(`{"typ":"JWT"}`, `{"sub":"q7m"}`, 43), "x", false},
		{"header only, full token later", header, header + "... " + full, true},
		{"header only, alone", header, header + "...", false},
		{"header only, tail right after the ellipsis", header, header + "...a.b", false},
		{"payload is an array", arrayPayload, arrayPayload + "... more", false},
		{"header is not UTF-8", badUTF8, badUTF8 + "...", false},
		{"prefixed pk.", "pk." + full, "pk." + full + "...", false},
		{"not base64", "eyJ!!", "eyJ!!...", false},
		{"too short to decode", "eyJhb", "eyJhb...", false},
		{"no JWT", genTestTok, genTestTok + "...", false},
	} {
		if got := genJWTWhole(c.v, c.line); got != c.want {
			t.Errorf("%s: genJWTWhole = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestGenRobust: odd inputs never panic, for every class and rule kind, and
// huge inputs stay linear.
func TestGenRobust(t *testing.T) {
	values := []string{"", " ", "...", "…", "a", "eyJ", "eyJ.", "eyJ!!.!!.!!", "eyJhbGciOiJIUzI1NiJ9..", "eyJhbGciOiJIUzI1NiJ9.e30.",
		"\xff\xfe\xfd", "пароль…🔑", "🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑", "-----BEGIN", "<", "${", "%%", genTestGUID, "{" + genTestGUID,
		"\"\"", "'", "`zzzzz`", strings.Repeat("Q7mZpL2xVb9KtR4n", 20) + "..."}
	matches := []string{"", "=", "api_key = ", "api_key = \xff", "key\u00a0=\u00a0", "password\u2003: "}
	rules := []struct{ rule, class string }{
		{"generic-api-key", ClassGeneric}, {"jwt", ClassSpecific}, {"JWT", ClassSpecific}, {"Box", ClassKeyword},
		{"hashicorp-tf-password", ClassSpecific}, {"Postgres", ClassSpecific}, {"SQLServer", ClassSpecific}, {"private-key", ClassSpecific},
		{"curl-auth-user", ClassSpecific}, {"", ""},
	}
	for _, v := range values {
		for _, m := range matches {
			for _, r := range rules {
				for _, ctx := range []*locctx.Ctx{nil, {}, {Kind: "binary"}, {Kind: "text", Line: v + "..."}, {Kind: "text", Line: "\xff" + v + "…" + v}} {
					s := Signals{Rule: r.rule, Secret: v, Match: m + v, File: "a/.b", Ctx: ctx}
					_ = genericAdjs(s, r.class)
					_ = genIsPlaceholder(s, r.class)
				}
			}
			_ = GenericKeyName(m, v)
		}
	}
	// Huge values, match texts and lines (1 MiB): no panic, linear time.
	huge := strings.Repeat("Q7mZpL2xVb9KtR4n", 1<<16)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	for _, r := range rules[:4] { // generic, both JWT rules, keyword
		for _, s := range []Signals{
			{Rule: r.rule, Secret: huge, Match: "api_key = " + huge, Ctx: &locctx.Ctx{Line: huge + "..."}},
			{Rule: r.rule, Secret: "Q7mZ", Match: strings.Repeat("api_key = x ", 1<<16) + "Q7mZ"},
			{Rule: r.rule, Secret: header, Ctx: &locctx.Ctx{Line: strings.Repeat(header, 1<<16) + "..."}},
		} {
			_ = genericAdjs(s, r.class)
		}
	}
	// Rank end to end with nil context and empty signals.
	_ = Rank(Signals{})
	_ = Rank(Signals{Rule: "generic-api-key", Secret: huge})
}
