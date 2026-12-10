package report

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// Synthetic values only.
const (
	kwtMixed32 = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u" // Box-shaped, mixed case
	kwtHex32   = "3c9a1f0e7b2d4c6a8e5f1b3d7a9c2e4f"
	kwtGUID    = "4f1c2a9e-7b3d-4e8a-9c21-5d6f7a8b9c0d"
	kwtGitlab  = "Ab3dEf6hIj9kLm2nOp5q" // 20 chars
	kwtH1      = "Zx9QwErTy7uIoP3aSdF6gHjK2lZxCvBnM1qWeRtY4u8"
)

func kwtSig(rule, value, file string, ctx *locctx.Ctx) Signals {
	return Signals{Rule: rule, Scanner: "trufflehog", Secret: value, File: file, Scanners: 1, Ctx: ctx}
}

func kwtLine(line string, prev ...string) *locctx.Ctx {
	return &locctx.Ctx{Kind: "text", Literal: true, Line: line, Prev: prev}
}

func kwtKeys(c *locctx.Ctx, keys ...string) *locctx.Ctx {
	c.Keys = keys
	return c
}

func TestKwDetectorClass(t *testing.T) {
	cases := []struct {
		rule, scanner, value, want string
	}{
		{"Box", "trufflehog", kwtMixed32, ClassKeyword},
		{"Box", "trufflehog", "  " + kwtMixed32 + "\n", ClassKeyword},
		{"Box", "gitleaks", kwtMixed32, ClassSpecific},
		{"Box", "trufflehog", "ghp_" + strings.Repeat("Q7mZpL2x", 5)[:36], ClassSpecific}, // strong format wins
		{"generic-api-key", "gitleaks", kwtMixed32, ClassGeneric},
		{"Gitlab", "trufflehog", "glpat-" + kwtGitlab, ClassSpecific},
		{"Gitlab", "trufflehog", "gldt-Ab3dEf6hIj9k", ClassSpecific}, // prefixed, too short for reStrongValue
		{"Gitlab", "trufflehog", kwtGitlab, ClassKeyword},
		{"Gitlab", "trufflehog", "glossary-term-name-x", ClassKeyword}, // not a GitLab prefix
		{"CloudflareApiToken", "trufflehog", "cfut_" + strings.Repeat("Q7mZpL2x", 5) + "0a1b2c3d", ClassSpecific},
		{"CloudflareApiToken", "trufflehog", strings.Repeat("Q7mZpL2x", 5), ClassKeyword},
		{"Privacy", "trufflehog", kwtGUID, ClassKeyword},
		{"Github", "trufflehog", kwtHex32, ClassSpecific},
		{"Heroku", "trufflehog", kwtGUID, ClassSpecific},
		{"Netlify", "trufflehog", kwtMixed32, ClassSpecific},
		{"Slack", "trufflehog", kwtMixed32, ClassSpecific},
		{"private-key", "gitleaks", "-----BEGIN PRIVATE KEY-----", ClassSpecific},
	}
	for _, c := range cases {
		if got := DetectorClass(c.rule, c.scanner, c.value); got != c.want {
			t.Errorf("DetectorClass(%s, %s, %.12q) = %s, want %s", c.rule, c.scanner, c.value, got, c.want)
		}
	}
}

func TestKwRankBase(t *testing.T) {
	// Box keyword hit: +2, no outcome.
	r := Rank(kwtSig("Box", kwtMixed32, "config.yml", nil))
	if r.Class != ClassKeyword || r.Score != 2 || !slices.Contains(r.Reasons, "keyword detector") || r.Outcome != "" {
		t.Errorf("Box keyword: %+v", r)
	}
	// Same hex value assigned to the Box keyword: +2 +1, not noise.
	r = Rank(kwtSig("Box", kwtHex32, "config.env", kwtLine(`BOX_API_KEY="`+kwtHex32+`"`)))
	if r.Score != 3 || !slices.Contains(r.Reasons, "keyword assigned") || r.Outcome != "" {
		t.Errorf("Box assigned: %+v", r)
	}
	// Prefixed GitLab token: specific +3.
	r = Rank(kwtSig("Gitlab", "glpat-"+kwtGitlab, "ci.yml", nil))
	if r.Class != ClassSpecific || r.Score != 3 {
		t.Errorf("Gitlab glpat: %+v", r)
	}
	// Both scanners: assigned +1 and both scanners +1.
	s := kwtSig("Box", kwtMixed32, "config.yml", nil)
	s.Scanners = 2
	if r = Rank(s); r.Score != 4 || !slices.Contains(r.Reasons, "keyword assigned") {
		t.Errorf("Box both scanners: %+v", r)
	}
}

func TestKwKeywordAssigned(t *testing.T) {
	v := kwtMixed32
	cases := []struct {
		name, rule string
		ctx        *locctx.Ctx
		scanners   int
		want       bool
	}{
		{"no context", "Box", nil, 1, false},
		{"both scanners", "Box", nil, 2, true},
		{"(a) env assignment", "ShodanKey", kwtLine(`SHODAN_API_KEY = "` + v + `"`), 1, true},
		{"(a) json key", "Box", kwtLine(`  "box_client_secret": "` + v + `",`), 1, true},
		{"(a) yaml", "Box", kwtLine(`box_token: ` + v), 1, true},
		{"(a) value continues", "Box", kwtLine(`box_token: ` + v + `+/x`), 1, false},
		{"(a) json-escaped line", "ShodanKey", kwtLine(`"source": "import os\nSHODAN_KEY=\"` + v + `\"\n",`), 1, true},
		{"(b) vendor URL query", "ShodanKey", kwtLine(`curl https://api.shodan.io/shodan/host/search?key=` + v + `&q=x`), 1, true},
		{"(c) constructor", "ShodanKey", kwtLine(`api = shodan.Shodan("` + v + `")`), 1, true},
		{"(c) keyword argument", "ShodanKey", kwtLine(`api = shodan.Shodan(key='` + v + `')`), 1, true},
		{"(d) cli login", "Box", kwtLine(`box login ` + v), 1, true},
		{"(d) cli flag", "ShodanKey", kwtLine(`shodan init --api-key ` + v), 1, true},
		{"(e) credential key, keyword above", "ShodanKey", kwtLine(`  api_key: `+v, `shodan:`, `  enabled: true`), 1, true},
		{"(e) camelCase key", "ShodanKey", kwtLine(`const myShodanKey = "` + v + `";`), 1, true},
		{"(e) credential key, keyword nowhere", "Pepipost", kwtLine(`token: ` + v), 1, false},
		{"(e) zabbix macro value", "ShodanKey", kwtLine(`<value>`+v+`</value>`, `<macro>{$SHODANAPIKEY}</macro>`), 1, true},
		{"(e) value line without keyword", "ShodanKey", kwtLine(`<value>`+v+`</value>`, `<macro>{$OTHER}</macro>`), 1, false},
		{"glued keyword, no operator", "Box", kwtLine(`drawbox   ` + v), 1, false},
		{"uuid element", "ShodanKey", kwtLine(`<uuid>`+v+`</uuid>`, `<name>Shodan API status</name>`), 1, false},
		{"checksum field", "Box", kwtLine(`checksum: ` + v), 1, false},
		{"lockfile h1", "Gitlab", kwtLine(`gitlab.test/x/go-gitlab v0.1.0 h1:` + kwtH1 + `=`), 1, false},
		{"value absent from line", "Box", kwtLine(`box_token: other`), 1, false},
		{"not a keyword detector", "Slack", kwtLine(`slack_token = "` + v + `"`), 1, false},
	}
	for _, c := range cases {
		s := kwtSig(c.rule, v, "x.txt", c.ctx)
		s.Scanners = c.scanners
		if got := keywordAssigned(s); got != c.want {
			t.Errorf("%s: keywordAssigned = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestKwAssignBoundary(t *testing.T) {
	re := kwRegexps("Box")
	for before, want := range map[string]bool{
		`BOX_KEY = `:    true,
		`box.token: "`:  true,
		`xbox_key = `:   false, // keyword glued to a letter
		`XBOX_KEY = `:   false, // (?i) folds the negated class too
		`my-box-key=`:   true,
		`box is good: `: true,
	} {
		if got := re.assign.MatchString(before); got != want {
			t.Errorf("assign(%q) = %v, want %v", before, got, want)
		}
	}
}

func TestKwKeywordAdjs(t *testing.T) {
	letters := "QwErTyUiOpAsDfGhJkLzXcVbNmQwErTy"
	blob := func(head string) *locctx.Ctx {
		return &locctx.Ctx{Kind: "text", Literal: true, Line: head + "...", RunLen: 4096, RunHead: head}
	}
	gitlabSlice := kwtH1[5:26]
	cases := []struct {
		name  string
		s     Signals
		class string
		noise string   // first noise reason, "" for none
		adj   []string // non-zero adjustments, "points reason"
	}{
		// R2
		{"R2 mixed vendor, hex value", kwtSig("Box", kwtHex32, "a.yml", kwtLine("checksum: "+kwtHex32)), ClassKeyword,
			"hash/UUID, not this key format", nil},
		{"R2 mixed vendor, upper hex", kwtSig("ShodanKey", strings.ToUpper(kwtHex32), "a.txt", nil), ClassKeyword,
			"hash/UUID, not this key format", nil},
		{"R2 mixed vendor, assigned", kwtSig("Box", kwtHex32, "a.env", kwtLine(`BOX_API_KEY="`+kwtHex32+`"`)), ClassKeyword, "", nil},
		{"R2 both scanners", func() Signals { s := kwtSig("Box", kwtHex32, "a.txt", nil); s.Scanners = 2; return s }(), ClassKeyword, "", nil},
		{"R2 mixed vendor, other length", kwtSig("Box", kwtHex32+"0a1b2c3d", "a.txt", nil), ClassKeyword, "", []string{"-3 GUID or hash value"}},
		{"R2 mixed-case hex", kwtSig("Box", "3C9a1f0e7b2d4c6a8e5f1b3d7a9c2e4f", "a.txt", nil), ClassKeyword, "", []string{"-3 GUID or hash value"}},
		{"R2 Pepipost hex in text", kwtSig("Pepipost", kwtHex32, "notes.txt", kwtLine("token: "+kwtHex32)), ClassKeyword,
			"", []string{"-3 GUID or hash value"}},
		{"R2 hex-native in text", kwtSig("IpStack", kwtHex32, "geo.py", kwtLine("x = '"+kwtHex32+"'")), ClassKeyword,
			"", []string{"-3 GUID or hash value"}},
		{"R2 hex in archive", kwtSig("Pepipost", kwtHex32, "tools/DeepBlue-master.zip", nil), ClassKeyword,
			"GUID or hash in archive/id field", nil},
		{"R2 hex in binary blob", kwtSig("Audd", kwtHex32, "data/blob", &locctx.Ctx{Kind: "binary"}), ClassKeyword,
			"GUID or hash in archive/id field", nil},
		{"R2 GUID in lockfile, not an integrity token", kwtSig("Shortcut", kwtGUID, "pnpm-lock.yaml", kwtLine(`id: "`+kwtGUID+`"`)), ClassKeyword, "", []string{"-3 GUID or hash value"}},
		{"R2 hex inside a lockfile integrity token", kwtSig("IpStack", kwtHex32, "uv.lock", kwtLine(`hash = "sha256:`+kwtHex32+kwtHex32+`"`)), ClassKeyword,
			"GUID or hash in archive/id field", nil},
		{"R2 not hash-shaped", kwtSig("Pepipost", kwtMixed32, "a.txt", nil), ClassKeyword, "", nil},
		// R3
		{"R3 uuid element", kwtSig("Shortcut", kwtGUID, "t.xml", &locctx.Ctx{Kind: "text", Literal: true, Line: "<uuid>" + kwtGUID + "</uuid>", Keys: []string{"uuid"}}),
			ClassKeyword, "identifier field", nil},
		{"R3 credential-named key", kwtSig("Shortcut", kwtGUID, "t.yml", &locctx.Ctx{Kind: "text", Literal: true, Line: "api_key_id: " + kwtGUID, Keys: []string{"api_key_id"}}),
			ClassKeyword, "", []string{"-3 GUID or hash value"}},
		{"R3 one key is not an id", kwtSig("Shortcut", kwtGUID, "t.yml", &locctx.Ctx{Kind: "text", Literal: true, Keys: []string{"uuid", "token"}}),
			ClassKeyword, "", []string{"-3 GUID or hash value"}},
		{"R3 not literal", kwtSig("Shortcut", kwtGUID, "t.yml", &locctx.Ctx{Kind: "text", Keys: []string{"uuid"}}),
			ClassKeyword, "", []string{"-3 GUID or hash value"}},
		{"R3 generic rule", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: kwtHex32, File: "a.json", Ctx: &locctx.Ctx{Kind: "text", Literal: true, Keys: []string{"SHA256"}}},
			ClassGeneric, "identifier field", nil},
		{"R3 generic, secret_id", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: kwtGUID, File: "a.hcl", Ctx: &locctx.Ctx{Kind: "text", Literal: true, Keys: []string{"secret_id"}}},
			ClassGeneric, "", nil},
		{"R3 generic, not hash-shaped", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: kwtMixed32, File: "a.json", Ctx: &locctx.Ctx{Kind: "text", Literal: true, Keys: []string{"id"}}},
			ClassGeneric, "", nil},
		// R4
		{"R4 docs URL path", kwtSig("Privacy", kwtGUID, "README.md", kwtLine("see https://docs.vendor-sample.test/guide/"+kwtGUID+"/ for privacy notes")), ClassKeyword,
			"path segment of an unrelated URL", []string{"-3 GUID or hash value"}},
		{"R4 keyword glued into host", kwtSig("Privacy", kwtGUID, "README.md", kwtLine("[opt out](https://privacyportal-cdn.vendor.test/form/"+kwtGUID+".html)")), ClassKeyword,
			"path segment of an unrelated URL", []string{"-3 GUID or hash value"}},
		{"R4 keyword in eTLD+1", kwtSig("Privacy", kwtGUID, "README.md", kwtLine("https://api.privacy.com/v1/cards/"+kwtGUID)), ClassKeyword,
			"", []string{"-3 GUID or hash value"}},
		{"R4 host label is keyword", kwtSig("Box", kwtMixed32, "README.md", kwtLine("https://box.vendor.test/files/"+kwtMixed32)), ClassKeyword, "", nil},
		{"R4 keyword before the URL", kwtSig("Box", kwtMixed32, "README.md", kwtLine("box key https://files.vendor.test/k/"+kwtMixed32)), ClassKeyword, "", nil},
		{"R4 credential query parameter", kwtSig("Box", kwtMixed32, "README.md", kwtLine("https://files.vendor.test/k/"+kwtMixed32+" or ?token="+kwtMixed32)), ClassKeyword, "", nil},
		{"R4 value continues", kwtSig("Box", kwtMixed32, "README.md", kwtLine("https://files.vendor.test/k/"+kwtMixed32+"Zz")), ClassKeyword, "", nil},
		// R5
		{"R5 slice of PE base64", kwtSig("Box", kwtMixed32, "MailTool.ps1", blob("TVqQAAMAAAAEAAAA")), ClassKeyword, "slice of embedded encoded blob", nil},
		{"R5 DER key container", kwtSig("Box", kwtMixed32, "MailTool.ps1", blob("MIIEvQIBADANBgkq")), ClassKeyword, "", nil},
		{"R5 short run", kwtSig("Box", kwtMixed32, "a.ps1", &locctx.Ctx{Kind: "text", Literal: true, RunLen: 900, RunHead: "TVqQAAMAAAAEAAAA"}), ClassKeyword, "", nil},
		{"R5 not literal", kwtSig("Box", kwtMixed32, "a.ps1", &locctx.Ctx{Kind: "text", RunLen: 4096, RunHead: "TVqQAAMAAAAEAAAA"}), ClassKeyword, "", nil},
		{"R5 value is half the run", kwtSig("Aiven", strings.Repeat("Q7mZpL2x", 75), "a.ps1", &locctx.Ctx{Kind: "text", Literal: true, RunLen: 1100, RunHead: "QWJjZGVmZ2hpamtsbW5v"}), ClassKeyword, "", nil},
		// R6b
		{"R6b base64 PE file", kwtSig("Miro", "Ah1Eq7mZpL2xVb9KtR4nWc8YhJ3", "tool.exe.b64", &locctx.Ctx{Kind: "text", B64Head: "TVqQAAMA"}), ClassKeyword, "keyword match in compiled/media binary", nil},
		{"R6b base64 text file", kwtSig("Miro", "Ah1Eq7mZpL2xVb9KtR4nWc8YhJ3", "notes.b64", &locctx.Ctx{Kind: "text", B64Head: "SGVsbG8g"}), ClassKeyword, "", nil},
		{"R6b compiled extension", kwtSig("Box", kwtMixed32, "bin/x64/helper.dll", nil), ClassKeyword, "keyword match in compiled/media binary", nil},
		{"R6b binary without extension", kwtSig("Box", kwtMixed32, "bin/helper", &locctx.Ctx{Kind: "binary"}), ClassKeyword, "keyword match in compiled/media binary", nil},
		{"R6b binary office file", kwtSig("Box", kwtMixed32, "notes.docx", &locctx.Ctx{Kind: "binary"}), ClassKeyword, "", nil},
		{"R6b binary archive", kwtSig("Box", kwtMixed32, "release/app.zip", &locctx.Ctx{Kind: "binary"}), ClassKeyword, "", nil},
		{"R6b utf16 text", kwtSig("Box", kwtMixed32, "logs/a.evtx.txt", &locctx.Ctx{Kind: "utf16"}), ClassKeyword, "", nil},
		// R7
		{"R7 go.sum h1", kwtSig("Gitlab", gitlabSlice, "tools/go.sum", kwtLine("example.test/mod v1.2.3 h1:"+kwtH1+"=")), ClassKeyword, "lockfile integrity hash", nil},
		{"R7 same line in source", kwtSig("Gitlab", gitlabSlice, "main.go", kwtLine("example.test/mod v1.2.3 h1:"+kwtH1+"=")), ClassKeyword, "", nil},
		{"R7 npm integrity", kwtSig("Box", kwtMixed32, "package-lock.json", kwtLine(`"integrity": "sha512-`+kwtMixed32+`AbCd=="`)), ClassKeyword, "lockfile integrity hash", nil},
		{"R7 token in URL userinfo", kwtSig("Box", kwtMixed32, "package-lock.json", kwtLine(`"resolved": "https://u:sha512-`+kwtMixed32+`@registry.test/p.tgz"`)), ClassKeyword, "", nil},
		{"R7 resolved URL token", kwtSig("Box", kwtMixed32, "yarn.lock", kwtLine(`resolved "https://registry.test/p.tgz?token=`+kwtMixed32+`"`)), ClassKeyword, "", nil},
		// R27
		{"R27 letters only", kwtSig("Box", letters, "a.txt", nil), ClassKeyword, "", []string{"-3 no digits"}},
		{"R27 letters-only detector", kwtSig("Timezoneapi", letters[:20], "a.txt", nil), ClassKeyword, "", nil},
		{"R27 detector with a letters-only token", kwtSig("Plivo", strings.ToUpper(letters[:20]), "a.txt", nil), ClassKeyword, "", nil},
		{"R27 has digits", kwtSig("Box", kwtMixed32, "a.txt", nil), ClassKeyword, "", nil},
		// Class gating
		{"specific class", kwtSig("Box", kwtHex32, "a.dll", &locctx.Ctx{Kind: "binary", Literal: true, Keys: []string{"uuid"}}), ClassSpecific, "", nil},
		{"generic class, keyword-only rules", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: letters, File: "a.dll", Ctx: blob("TVqQAAMAAAAEAAAA")}, ClassGeneric, "", nil},
	}
	for _, c := range cases {
		adjs := keywordAdjs(c.s, c.class)
		var noise string
		var adj []string
		for _, a := range adjs {
			if a.Placeholder || a.Outcome == OutcomeDrop || (a.Outcome == OutcomeNoise && a.Points != 0) {
				t.Errorf("%s: unexpected adj %+v", c.name, a)
			}
			switch {
			case a.Outcome == OutcomeNoise && noise == "":
				noise = a.Reason
			case a.Outcome == "" && a.Points != 0:
				adj = append(adj, fmt.Sprintf("%g %s", a.Points, a.Reason))
			}
		}
		if noise != c.noise {
			t.Errorf("%s: noise %q, want %q (%+v)", c.name, noise, c.noise, adjs)
		}
		if !slices.Equal(adj, c.adj) {
			t.Errorf("%s: adjustments %q, want %q", c.name, adj, c.adj)
		}
	}
}

func TestKwDetectorsTable(t *testing.T) {
	if len(kwDetectors) < 400 {
		t.Fatalf("kwDetectors has %d entries", len(kwDetectors))
	}
	for name, d := range kwDetectors {
		if len(d.Keywords) == 0 || len(d.Tokens) == 0 {
			t.Errorf("%s: empty keywords or tokens", name)
		}
		for _, k := range d.Keywords {
			if k != strings.ToLower(k) || k == "" {
				t.Errorf("%s: keyword %q", name, k)
			}
		}
		for _, tok := range d.Tokens {
			if tok.Min < 1 || (tok.Max != 0 && tok.Max < tok.Min) || tok.Charset == "" || (tok.UUID && tok.Min != 36) {
				t.Errorf("%s: token %+v", name, tok)
			}
		}
		// Every keyword list is a valid Go regexp: no literal fallback.
		if _, err := kwCompile(strings.Join(d.Keywords, "|")); err != nil {
			t.Errorf("%s: keywords do not compile: %v", name, err)
		}
		if kwRegexps(name) == nil {
			t.Errorf("%s: no regexps", name)
		}
	}
	// Keyword detectors seen in practice.
	for _, name := range []string{"Box", "Pepipost", "Audd", "ShodanKey", "IpStack", "Privacy", "TLy", "Aiven", "Miro",
		"Honeycomb", "Shortcut", "Host", "Eraser", "Gitlab", "CloudflareApiToken", "Timezoneapi", "Plivo"} {
		if _, ok := kwDetectors[name]; !ok {
			t.Errorf("%s missing from kwDetectors", name)
		}
	}
	// Fixed-prefix, separator and legacy-hex detectors stay specific.
	for _, name := range []string{"Github", "Heroku", "DatadogApikey", "HubSpotApiKey", "SentryToken", "Circle",
		"Netlify", "Dropbox", "Square", "Langfuse", "PortainerToken", "PlaidKey", "AirtablePersonalAccessToken",
		"DeepSeek", "TelegramBotToken", "DiscordBotToken", "Ngrok", "Loggly", "LDAP", "Alchemy", "Generic"} {
		if _, ok := kwDetectors[name]; ok {
			t.Errorf("%s must not be a keyword detector", name)
		}
	}
	// The hand-verified mixed-case lengths are lengths the detector can match,
	// and the detector's token really is mixed case.
	for name, lens := range kwMixed {
		d, ok := kwDetectors[name]
		if !ok {
			t.Errorf("kwMixed %s is not a keyword detector", name)
			continue
		}
		for _, n := range lens {
			fits := false
			for _, tok := range d.Tokens {
				if n >= tok.Min && (tok.Max == 0 || n <= tok.Max) && kwCharsetHas(tok.Charset, 'Q') && kwCharsetHas(tok.Charset, 'q') {
					fits = true
				}
			}
			if !fits {
				t.Errorf("kwMixed %s length %d does not fit %+v", name, n, d.Tokens)
			}
		}
	}
	box := kwDetectors["Box"]
	if !slices.Equal(box.Keywords, []string{"box"}) || len(box.Tokens) != 1 || box.Tokens[0] != (kwToken{"0-9A-Za-z", 32, 32, false}) {
		t.Errorf("Box entry %+v", box)
	}
	if g := kwDetectors["Gitlab"].Tokens; len(g) != 1 || g[0].Min != 20 || g[0].Max != 22 {
		t.Errorf("Gitlab tokens %+v", g)
	}
	if p := kwDetectors["Privacy"].Tokens; len(p) != 1 || !p[0].UUID {
		t.Errorf("Privacy tokens %+v", p)
	}
}

func TestKwCharset(t *testing.T) {
	cases := []struct {
		cs   string
		in   string
		out  string
		digs bool
	}{
		{"0-9A-Za-z", "09AZaqz", "-_+/ ", true},
		{"-_0-9A-Za-z", "-_5Mm", "+/=.", true},
		{"+/=0-9A-Za-z", "+/=0Zz", "-_", true},
		{"0-9Aa-z", "0Aaz", "BZ-", true},
		{"A-Z", "AMZ", "a0-", false},
		{"A-Za-z", "AzQ", "09-", false},
		{"/:0-9a-z", "/:5k", "A-", true},
		{"- !\"#$%&'()*+,./:;<=>?@[\\]^_`{|}~0-9A-Za-z", "- ~\\\"9Zz", "", true},
	}
	for _, c := range cases {
		for i := 0; i < len(c.in); i++ {
			if !kwCharsetHas(c.cs, c.in[i]) {
				t.Errorf("%q should hold %q", c.cs, c.in[i])
			}
		}
		for i := 0; i < len(c.out); i++ {
			if kwCharsetHas(c.cs, c.out[i]) {
				t.Errorf("%q should not hold %q", c.cs, c.out[i])
			}
		}
		if kwCharsetHasDigit(c.cs) != c.digs {
			t.Errorf("%q digits = %v", c.cs, !c.digs)
		}
	}
}

func TestKwHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"tool.exe.b64": ".b64", "A/B/App.DLL": ".dll", ".bin": "", "dir.v2/README": "", "x.tar.gz": ".gz", "go.sum": ".sum",
	} {
		if got := kwExt(in); got != want {
			t.Errorf("kwExt(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]bool{kwtHex32: true, strings.ToUpper(kwtHex32): true, "3C9a": false, "0123": true, "": false, "3c9g": false} {
		if kwSingleCaseHex(in) != want {
			t.Errorf("kwSingleCaseHex(%q) = %v", in, !want)
		}
	}
	if got := kwIndexAll("aXaXa", "a"); !slices.Equal(got, []int{0, 2, 4}) {
		t.Errorf("kwIndexAll = %v", got)
	}
	if got := kwIndexAll("aaaaa", "aa"); !slices.Equal(got, []int{0, 2}) {
		t.Errorf("kwIndexAll non-overlapping = %v", got)
	}
	if got := kwIndexAll(strings.Repeat("ab", 1000), "ab"); len(got) != kwMaxOcc {
		t.Errorf("kwIndexAll cap = %d", len(got))
	}
	if !kwBoundary("", "") || !kwBoundary(`"`, "+/=") || kwBoundary("=", "+/=") || kwBoundary("a", "") || !kwBoundary("=", "") {
		t.Error("kwBoundary")
	}
}

// The fp_rules.md TESTS cases for this family, through Rank.
func TestKwRankSpecCases(t *testing.T) {
	cases := []struct {
		name    string
		s       Signals
		outcome string
		why     string
		reason  string // a reason that must be present, "" for none
	}{
		{"R2 checksum line", kwtSig("Box", kwtHex32, "a.yml", kwtLine("checksum: "+kwtHex32)), OutcomeNoise, "hash/UUID, not this key format", ""},
		// As captured, with the key in front of the value: R3 fires too, R2's reason stays first.
		{"R2 checksum line, keys", kwtSig("Box", kwtHex32, "a.yml", kwtKeys(kwtLine("checksum: "+kwtHex32), "checksum")), OutcomeNoise, "hash/UUID, not this key format", ""},
		{"R3 uuid element, keys", kwtSig("Shortcut", kwtGUID, "t.xml", kwtKeys(kwtLine("<uuid>"+kwtGUID+"</uuid>"), "uuid")), OutcomeNoise, "identifier field", ""},
		{"R3 IpStack hex uuid field", kwtSig("IpStack", kwtHex32, "template.yaml", kwtKeys(kwtLine("    uuid: "+kwtHex32), "uuid")), OutcomeNoise, "identifier field", ""},
		{"R3 ShodanKey hex uuid field", kwtSig("ShodanKey", kwtHex32, "template.yaml", kwtKeys(kwtLine("    uuid: "+kwtHex32), "uuid")), OutcomeNoise, "hash/UUID, not this key format", ""},
		{"R3 api_key_id", kwtSig("Shortcut", kwtGUID, "t.yml", kwtKeys(kwtLine("api_key_id: "+kwtGUID), "api_key_id")), "", "", "GUID or hash value"},
		{"R2 assigned", kwtSig("Box", kwtHex32, "a.env", kwtLine(`BOX_API_KEY="`+kwtHex32+`"`)), "", "", "keyword assigned"},
		{"R2 Pepipost token line", kwtSig("Pepipost", kwtHex32, "notes.txt", kwtLine("token: "+kwtHex32)), "", "", "GUID or hash value"},
		{"R3 uuid element", kwtSig("Shortcut", kwtGUID, "t.xml", &locctx.Ctx{Kind: "text", Literal: true, Line: "<uuid>" + kwtGUID + "</uuid>", Keys: []string{"uuid"}}), OutcomeNoise, "identifier field", ""},
		{"R4 docs URL", kwtSig("Privacy", kwtGUID, "README.md", kwtLine("see https://docs.vendor-sample.test/guide/"+kwtGUID+"/ for privacy notes")), OutcomeNoise, "path segment of an unrelated URL", ""},
		{"R5 PE blob", kwtSig("Box", kwtMixed32, "MailTool.ps1", &locctx.Ctx{Kind: "text", Literal: true, RunLen: 4096, RunHead: "TVqQAAMAAAAEAAAA"}), OutcomeNoise, "slice of embedded encoded blob", ""},
		{"R6b exe.b64", kwtSig("Miro", "Ah1Eq7mZpL2xVb9KtR4nWc8YhJ3", "tool.exe.b64", &locctx.Ctx{Kind: "text", B64Head: "TVqQAAMA"}), OutcomeNoise, "keyword match in compiled/media binary", ""},
		{"R7 go.sum", kwtSig("Gitlab", kwtH1[5:26], "go.sum", kwtLine("example.test/mod v1.2.3 h1:"+kwtH1+"=")), OutcomeNoise, "lockfile integrity hash", ""},
		{"R27 no digits", kwtSig("Box", "QwErTyUiOpAsDfGhJkLzXcVbNmQwErTy", "a.txt", nil), "", "", "no digits"},
	}
	for _, c := range cases {
		r := Rank(c.s)
		if r.Outcome != c.outcome || (c.why != "" && r.Why != c.why) {
			t.Errorf("%s: outcome %q why %q, want %q %q (%v)", c.name, r.Outcome, r.Why, c.outcome, c.why, r.Reasons)
		}
		if c.reason != "" && !slices.Contains(r.Reasons, c.reason) {
			t.Errorf("%s: reasons %v lack %q", c.name, r.Reasons, c.reason)
		}
	}
}

// Realistic-looking synthetic real secrets: none may be noise, and none may
// lose points through this family.
func TestKwTruePositives(t *testing.T) {
	const (
		cf40     = "Xk29pQ7mZ1vRb4Nc8Wd3Lf6Hg0Jt5Ys2Ue7Ia9Ko"
		ipHex32  = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
		infura32 = "q7m2zp4xvb9kt8rn3wc6yhj5sdf1gae0"
		vtHex64  = kwtHex32 + "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	)
	aiven := strings.Repeat("Q7mZpL2xVb9KtR4n", 23) + "Wc8Y"
	for name, n := range map[string]int{"cf40": len(cf40), "ipHex32": len(ipHex32), "infura32": len(infura32), "vtHex64": len(vtHex64), "aiven": len(aiven)} {
		if want := map[string]int{"cf40": 40, "ipHex32": 32, "infura32": 32, "vtHex64": 64, "aiven": 372}[name]; n != want {
			t.Fatalf("%s has length %d, want %d", name, n, want)
		}
	}
	keyList := &locctx.Ctx{Kind: "text", Literal: true, Line: kwtMixed32, RunLen: 40*33 - 1, RunHead: kwtMixed32[:16]}
	cases := []struct {
		name     string
		s        Signals
		assigned bool
	}{
		{"CloudflareApiToken env export", kwtSig("CloudflareApiToken", cf40, "deploy/deploy.sh", kwtLine(`export CLOUDFLARE_API_TOKEN="`+cf40+`"`)), true},
		{"ShodanKey constructor", kwtSig("ShodanKey", kwtMixed32, "app/scan.py", kwtLine(`api = shodan.Shodan("`+kwtMixed32+`")`)), true},
		{"Box nested yaml", kwtSig("Box", kwtMixed32, "config/settings.yml", kwtKeys(kwtLine(`  client_secret: `+kwtMixed32, `box:`, `  client_id: abc`), "client_secret")), true},
		{"IpStack hex key in query", kwtSig("IpStack", ipHex32, "geo.py", kwtLine(`url = "http://api.ipstack.com/check?access_key=`+ipHex32+`&format=1"`)), true},
		{"IpStack hex key assigned", kwtSig("IpStack", ipHex32, "geo/.env", kwtKeys(kwtLine(`IPSTACK_ACCESS_KEY=`+ipHex32), "IPSTACK_ACCESS_KEY")), true},
		{"Infura key in its own RPC URL", kwtSig("Infura", infura32, "src/chain.js", kwtLine(`const rpc = "https://mainnet.infura.io/v3/`+infura32+`";`)), false},
		{"VirusTotal hex key assigned", kwtSig("VirusTotal", vtHex64, "vt.yml", kwtKeys(kwtLine(`virustotal_api_key: `+vtHex64), "virustotal_api_key")), true},
		{"Aiven token alone", kwtSig("Aiven", aiven, "ci/env.sh", &locctx.Ctx{Kind: "text", Literal: true, Line: "AIVEN_TOKEN=" + aiven, RunLen: len(aiven), RunHead: aiven[:16]}), true},
		{"Gitlab v1 in ci file", kwtSig("Gitlab", kwtGitlab, ".gitlab-ci.yml", kwtLine(`  GITLAB_TOKEN: `+kwtGitlab)), true},
		{"Box key in UTF-16 script", kwtSig("Box", kwtMixed32, "scripts/sync.ps1", &locctx.Ctx{Kind: "utf16", Literal: true, Line: `$BoxToken = "` + kwtMixed32 + `"`}), true},
		{"Box key in a lockfile resolved URL", kwtSig("Box", kwtMixed32, "package-lock.json", kwtLine(`"resolved": "https://box.registry.test/pkg/-/pkg-1.0.0.tgz?token=`+kwtMixed32+`",`)), true},
		{"Box key in a lockfile resolved URL userinfo", kwtSig("Box", kwtMixed32, "yarn.lock", kwtLine(`  resolved "https://ci:`+kwtMixed32+`@registry.test/pkg/-/pkg-1.0.0.tgz"`)), false},
		{"Privacy UUID key assigned", kwtSig("Privacy", kwtGUID, "billing/.env", kwtKeys(kwtLine(`PRIVACY_API_KEY=`+kwtGUID), "PRIVACY_API_KEY")), true},
		{"Shortcut UUID token header", kwtSig("Shortcut", kwtGUID, "README.md", kwtLine(`curl -H "Shortcut-Token: `+kwtGUID+`" https://api.app.shortcut.com/api/v3/member`)), true},
		{"Box keys one per line", kwtSig("Box", kwtMixed32, "keys.txt", keyList), false},
		{"Box key in a vendor URL path", kwtSig("Box", kwtMixed32, "README.md", kwtLine("https://api.vendor.test/box/"+kwtMixed32)), false},
		{"ShodanKey json notebook", kwtSig("ShodanKey", kwtMixed32, "scan.ipynb", kwtLine(`    "api = shodan.Shodan(\"`+kwtMixed32+`\")\n",`)), true},
	}
	for _, c := range cases {
		if got := keywordAssigned(c.s); got != c.assigned {
			t.Errorf("%s: keywordAssigned = %v, want %v", c.name, got, c.assigned)
		}
		for _, a := range keywordAdjs(c.s, ClassKeyword) {
			t.Errorf("%s: unexpected adjustment %+v", c.name, a)
		}
		r := Rank(c.s)
		want := 2.0
		if c.assigned {
			want = 3
		}
		if r.Class != ClassKeyword || r.Outcome != "" || r.Score != want {
			t.Errorf("%s: Rank = %+v, want keyword, no outcome, score %g", c.name, r, want)
		}
	}
	// Other classes: this family stays out (generic only through R3).
	others := []struct {
		name  string
		s     Signals
		class string
	}{
		{"generic secret in app/config.py", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: cf40, File: "app/config.py",
			Ctx: kwtKeys(kwtLine(`SECRET_KEY = "`+cf40+`"`), "SECRET_KEY")}, ClassGeneric},
		{"generic GUID client secret", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: kwtGUID, File: "app/settings.json",
			Ctx: kwtKeys(kwtLine(`"client_secret": "`+kwtGUID+`"`), "client_secret")}, ClassGeneric},
		{"generic hex under secret_id", Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: kwtHex32, File: "vault.hcl",
			Ctx: kwtKeys(kwtLine(`secret_id = "`+kwtHex32+`"`), "secret_id")}, ClassGeneric},
		{"specific token in a binary", Signals{Rule: "Slack", Scanner: "trufflehog", Secret: "xoxb-" + cf40, File: "app.dll",
			Ctx: &locctx.Ctx{Kind: "binary"}}, ClassSpecific},
		{"specific value from a keyword detector", kwtSig("Gitlab", "glpat-"+kwtGitlab, "tools.zip", &locctx.Ctx{Kind: "binary"}), ClassSpecific},
	}
	for _, c := range others {
		if got := DetectorClass(c.s.Rule, c.s.Scanner, c.s.Secret); got != c.class {
			t.Errorf("%s: class %s, want %s", c.name, got, c.class)
		}
		if adjs := keywordAdjs(c.s, c.class); len(adjs) != 0 {
			t.Errorf("%s: unexpected adjustments %+v", c.name, adjs)
		}
	}
}

// Nothing in this family may panic on missing, empty, huge or odd input.
func TestKwRobustness(t *testing.T) {
	huge := strings.Repeat("Q7mZpL2xVb9KtR4n", 1<<16) // 1 MiB
	hugeHex := strings.Repeat("0a1b2c3d", 1<<17)
	ctxs := map[string]*locctx.Ctx{
		"nil":         nil,
		"zero":        {},
		"binary":      {Kind: "binary", Line: "\x00\x01box\x00" + kwtMixed32 + "\xff\xfe"},
		"too big":     {Kind: "too_big"},
		"unicode":     kwtLine("ключ box_key: «" + kwtMixed32 + "» 🔑 https://bücher.test/ü/" + kwtMixed32 + "/ü"),
		"bad escapes": kwtLine(`"box_key\": \"` + kwtMixed32 + `\u12\"\` + "\\"),
		"lone escape": kwtLine(`\`),
		"blob":        {Kind: "text", Literal: true, Line: kwtMixed32, RunLen: 1 << 30, RunHead: "TVqQ"},
		"keys only":   {Kind: "text", Literal: true, Keys: []string{"", "uuid", "UUID"}},
		"b64 head":    {Kind: "text", B64Head: "T"},
	}
	values := []string{"", "   \n", kwtMixed32, kwtHex32, kwtGUID, "a+b/c=d(e)[f]*g?^$|\\", "ü" + kwtMixed32, "\x00\xff"}
	rules := []string{"Box", "ShodanKey", "Aiven", "Privacy", "Gitlab", "CloudflareApiToken", "Timezoneapi", "Plivo", "NotADetector", "generic-api-key", ""}
	files := []string{"", ".", "/", "go.sum", "a/b/package-lock.json", "x.exe.b64", "tool.zip", "a.DLL", "dir.v2/README"}
	run := func(name string, s Signals) {
		t.Helper()
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("panic %s rule=%q file=%q len(v)=%d: %v", name, s.Rule, s.File, len(s.Secret), p)
			}
		}()
		_ = DetectorClass(s.Rule, "trufflehog", s.Secret)
		_ = DetectorClass(s.Rule, "gitleaks", s.Secret)
		_ = keywordAssigned(s)
		for _, class := range []string{ClassGeneric, ClassKeyword, ClassSpecific, ""} {
			_ = keywordAdjs(s, class)
		}
		_ = Rank(s)
	}
	for cn, c := range ctxs {
		for _, v := range values {
			for _, rule := range rules {
				for _, f := range files {
					for _, sc := range []int{0, 1, 2} {
						run(cn, Signals{Rule: rule, Scanner: "trufflehog", Secret: v, File: f, Scanners: sc, Ctx: c})
					}
				}
			}
		}
	}
	// Huge values and lines (1-3 MiB): no panic, bounded work.
	hugeLine := kwtLine("https://cdn.vendor.test/x/" + huge + " box_key=" + huge + " h1:" + huge)
	hugeLine.Prev = []string{"box:", huge}
	for _, c := range []*locctx.Ctx{nil, hugeLine, {Kind: "text", Literal: true, Line: huge, RunLen: len(huge), RunHead: huge[:16]}} {
		for _, v := range []string{huge, hugeHex, kwtMixed32} {
			for _, f := range []string{"go.sum", "README.md", "x.bin"} {
				run("huge", Signals{Rule: "Box", Scanner: "trufflehog", Secret: v, File: f, Scanners: 1, Ctx: c})
			}
		}
	}
	// Empty and blank values: no adjustments, never assigned.
	for _, v := range []string{"", " \t\n"} {
		s := kwtSig("Box", v, "go.sum", kwtLine("box_key = "+v))
		if keywordAssigned(s) || len(keywordAdjs(s, ClassKeyword)) != 0 || len(keywordAdjs(s, ClassGeneric)) != 0 {
			t.Errorf("blank value %q: assigned or adjusted", v)
		}
	}
	if kwIndexAll("abc", "") != nil {
		t.Error("kwIndexAll with an empty needle")
	}
}

// R4 details: the scheme is matched as in the spec (lowercase http/https),
// every occurrence of the value is considered, and the keyword window is
// measured from the occurrence inside the URL.
func TestKwURLPathSegmentDetails(t *testing.T) {
	cases := []struct {
		name string
		line string
		want bool
	}{
		{"vendor URL earlier, beyond the window", "privacy: https://api.privacy.com/v1/x https://docs.vendor-sample.test/guide/" + kwtGUID, true},
		{"keyword in the window, outside the host", "privacy https://docs.vendor-sample.test/g/" + kwtGUID, false},
		{"keyword in path within 50 chars", "https://docs.vendor-sample.test/privacy/" + kwtGUID, false},
		{"keyword more than 50 chars before", "privacy notes " + strings.Repeat("x", 60) + " https://docs.vendor-sample.test/guide/" + kwtGUID, true},
		{"value in path twice", "https://docs.vendor-sample.test/a/" + kwtGUID + "/b/" + kwtGUID + ".html", true},
		{"value in path and in a credential parameter", "https://docs.vendor-sample.test/a/" + kwtGUID + "?api_key=" + kwtGUID, false},
		{"uppercase credential parameter", "https://docs.vendor-sample.test/a/" + kwtGUID + " https://x.test/?API_KEY=" + kwtGUID, false},
		{"uppercase scheme", "HTTPS://docs.vendor-sample.test/guide/" + kwtGUID, false},
		{"userinfo and port", "https://user@docs.vendor-sample.test:8443/guide/" + kwtGUID + "#top", true},
		{"value after an equals sign", "https://docs.vendor-sample.test/guide?id=" + kwtGUID, false},
		{"not a URL", "see /guide/" + kwtGUID, false},
		{"value is a host label", "https://" + kwtGUID + ".vendor-sample.test/", false},
	}
	for _, c := range cases {
		s := kwtSig("Privacy", kwtGUID, "README.md", kwtLine(c.line))
		if got := kwURLPathSegment(s, kwtGUID); got != c.want {
			t.Errorf("%s: kwURLPathSegment = %v, want %v", c.name, got, c.want)
		}
	}
}
