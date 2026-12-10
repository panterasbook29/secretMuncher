package report

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/locctx"
)

// All tokens below are synthetic: headers and claims are built here and the
// signatures are a fixed character pattern, never a real signature.

var jwtTestRun = time.Date(2026, 12, 8, 13, 9, 48, 0, time.UTC)

const (
	jwtTestHS256 = `{"alg":"HS256","typ":"JWT"}`
	jwtTestUser  = `{"sub":"u-4821","iss":"https://auth.q7mz.dev","exp":4102444800}`
)

func jwtTestSeg(obj string) string { return base64.RawURLEncoding.EncodeToString([]byte(obj)) }

// jwtTestSig is a synthetic base64url signature of n characters; from 36
// characters on it holds both '_' and '-'.
func jwtTestSig(n int) string {
	const alpha = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk0oIyTe5rNwBvCq-_"
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(alpha[(i*7+3)%len(alpha)])
	}
	return b.String()
}

func jwtTestToken(hdr, claims string, sigLen int) string {
	return jwtTestSeg(hdr) + "." + jwtTestSeg(claims) + "." + jwtTestSig(sigLen)
}

func jwtTestLine(line string) *locctx.Ctx {
	return &locctx.Ctx{Kind: "text", Literal: true, Line: line}
}

func TestJWTAdjs(t *testing.T) {
	hdr := jwtTestSeg(jwtTestHS256)
	pay := jwtTestSeg(jwtTestUser)
	sig43 := jwtTestSig(43)
	frag := "eyJhbGciOiJIUzI1NiJ9" // {"alg":"HS256"}
	full := frag + ".eyJzdWIiOiJ4In0." + sig43
	tok20 := jwtTestToken(jwtTestHS256, jwtTestUser, 20)
	escaped := strings.NewReplacer("_", `\_`, "-", `\-`).Replace(jwtTestToken(jwtTestHS256, jwtTestUser, 43))
	longClaims := jwtTestSeg(`{"sub":"svc-ingest","scope":"read write admin billing reports","aud":"https://api.q7mz.dev","iss":"https://auth.q7mz.dev","exp":4102444800}`)

	fragDrop := []Adj{{Reason: "JWT fragment (header only)", Outcome: OutcomeDrop}}
	fragUnverified := []Adj{{Points: -4, Reason: "JWT fragment"}}
	malformed := []Adj{{Reason: "malformed JWT signature", Outcome: OutcomeNoise}}
	expired := []Adj{{Points: -3, Reason: "expired JWT"}}
	demo := []Adj{{Points: -4, Reason: "placeholder claims", Placeholder: true}}

	cases := []struct {
		name string
		s    Signals
		want []Adj
	}{
		// (a) header-only fragments
		{"a: header only, no longer token on the line", Signals{Rule: "generic-api-key", Secret: frag, Ctx: jwtTestLine("session_token: " + frag)}, fragDrop},
		{"a: header only, line also holds the full token", Signals{Rule: "generic-api-key", Secret: frag, Ctx: jwtTestLine("hdr: " + frag + " full: " + full)}, nil},
		{"a: header only, no context", Signals{Rule: "generic-api-key", Secret: frag}, fragUnverified},
		{"a: header only, binary blob without a line", Signals{Rule: "generic-api-key", Secret: frag, Ctx: &locctx.Ctx{Kind: "binary"}}, fragUnverified},
		{"a: header only, line does not show the token", Signals{Rule: "generic-api-key", Secret: frag, Ctx: jwtTestLine("token: see vault")}, fragUnverified},
		{"a: header then ellipsis", Signals{Rule: "generic-api-key", Secret: hdr + "...", Ctx: jwtTestLine("session_token=" + hdr + "...")}, fragDrop},
		{"a: header only, token runs into the clipped line end", Signals{Rule: "generic-api-key", Secret: hdr, Ctx: jwtTestLine("Authorization: Bearer " + hdr + "." + longClaims[:150])}, nil},
		{"a: header and payload, line holds the signature", Signals{Rule: "generic-api-key", Secret: hdr + "." + pay, Ctx: jwtTestLine("token = " + hdr + "." + pay + "." + sig43 + " # api")}, nil},
		{"a: no signature", Signals{Rule: "jwt", Secret: hdr + "." + pay + ".", Ctx: jwtTestLine("jwt: " + hdr + "." + pay + ".")}, []Adj{{Reason: "JWT fragment (no signature)", Outcome: OutcomeDrop}}},
		{"a: detached payload", Signals{Rule: "generic-api-key", Secret: hdr + ".." + sig43, Ctx: jwtTestLine("x-jws-signature: " + hdr + ".." + sig43)}, []Adj{{Reason: "JWT fragment (no payload)", Outcome: OutcomeDrop}}},
		{"a: header cut by a standard-base64 char", Signals{Rule: "generic-api-key", Secret: hdr + "/Zm9v", Ctx: jwtTestLine("k: " + hdr + "/Zm9v")}, nil},
		{"a: payload is not JSON but signed: not a fragment", Signals{Rule: "jwt", Secret: hdr + ".Zm9vYmFyYmF6." + sig43, Ctx: jwtTestLine("t: " + hdr + ".Zm9vYmFyYmF6." + sig43)}, nil},

		// (b) the jwt.io sample signature
		{"b: sample signature", Signals{Rule: "jwt", Secret: hdr + "." + jwtTestSeg(`{"sub":"u-4821"}`) + "." + jwtSampleSig, RunCreated: jwtTestRun}, []Adj{{Reason: "published sample JWT", Outcome: OutcomeDrop}}},

		// (c) expiry against run.json created
		{"c: exp in seconds before the run", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","exp":1600000000}`, 43), RunCreated: jwtTestRun}, expired},
		{"c: exp in milliseconds before the run", Signals{Rule: "JWT", Scanner: "trufflehog", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","exp":1600000000000}`, 43), RunCreated: jwtTestRun}, expired},
		{"c: exp after the run", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","exp":4102444800}`, 43), RunCreated: jwtTestRun}, nil},
		{"c: run time unknown", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","exp":1600000000}`, 43)}, nil},
		{"c: exp as a string is ignored", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","exp":"1600000000"}`, 43), RunCreated: jwtTestRun}, nil},
		{"c: bearer prefix in a curl header value", Signals{Rule: "curl-auth-header", Secret: "Bearer " + jwtTestToken(jwtTestHS256, `{"sub":"u-4821","exp":1600000000}`, 43), RunCreated: jwtTestRun}, expired},

		// (d) signature length per alg
		{"d: HS256 with a 20-char signature", Signals{Rule: "jwt", Secret: tok20, RunCreated: jwtTestRun}, malformed},
		{"d: HS256 with a 43-char signature", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, jwtTestUser, 43), RunCreated: jwtTestRun}, nil},
		{"d: HS256 with '=' padding", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, jwtTestUser, 43) + "=", RunCreated: jwtTestRun}, nil},
		{"d: RS256 with a 342-char signature", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"RS256","kid":"k1"}`, jwtTestUser, 342), RunCreated: jwtTestRun}, nil},
		{"d: RS256 with a 343-char signature", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"RS256","kid":"k1"}`, jwtTestUser, 343), RunCreated: jwtTestRun}, malformed},
		{"d: RS512 from a 4096-bit key", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"RS512"}`, jwtTestUser, 683), RunCreated: jwtTestRun}, nil},
		{"d: PS256 from a 3072-bit key", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"PS256"}`, jwtTestUser, 512), RunCreated: jwtTestRun}, nil},
		{"d: ES256 with a 64-char signature", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"ES256"}`, jwtTestUser, 64), RunCreated: jwtTestRun}, malformed},
		{"d: EdDSA with an Ed448 signature", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"EdDSA"}`, jwtTestUser, 152), RunCreated: jwtTestRun}, nil},
		{"d: unknown alg is not judged", Signals{Rule: "jwt", Secret: jwtTestToken(`{"alg":"ES256K"}`, jwtTestUser, 20), RunCreated: jwtTestRun}, nil},
		{"d: signature followed by a URL path is not judged", Signals{Rule: "generic-api-key", Secret: "https://app.q7mz.dev/auth/" + tok20 + "/callback", RunCreated: jwtTestRun}, nil},
		{"d: escaped \\_ and \\- are normalised", Signals{Rule: "jwt", Secret: escaped, RunCreated: jwtTestRun}, nil},

		// (f) placeholder claims
		{"f: sub 1234567890 and Jane Doe", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"1234567890","name":"Jane Doe"}`, 43), RunCreated: jwtTestRun}, demo},
		{"f: John Doe", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","name":"John Doe"}`, 43), RunCreated: jwtTestRun}, demo},
		{"f: email on .test", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","email":"ops@corp.test"}`, 43), RunCreated: jwtTestRun}, demo},
		{"f: upn on example.com", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","upn":"a.b@example.com"}`, 43), RunCreated: jwtTestRun}, demo},
		{"f: email on a real-looking domain", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","email":"ops@q7mz.dev"}`, 43), RunCreated: jwtTestRun}, nil},
		{"f: Admin User is a real seed account name", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"u-4821","name":"Admin User"}`, 43), RunCreated: jwtTestRun}, nil},
		{"c+d+f together", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"sub":"1234567890","exp":1600000000}`, 22), RunCreated: jwtTestRun},
			[]Adj{malformed[0], expired[0], demo[0]}},

		// not JWTs, or wrapped in a vendor format
		{"skip: Mapbox pk.", Signals{Rule: "generic-api-key", Secret: "pk." + tok20, RunCreated: jwtTestRun}, nil},
		{"skip: Mapbox sk.", Signals{Rule: "generic-api-key", Secret: "sk." + tok20, RunCreated: jwtTestRun}, nil},
		{"skip: Grafana glc_", Signals{Rule: "generic-api-key", Secret: "glc_" + frag, Ctx: jwtTestLine("token: glc_" + frag)}, nil},
		{"skip: base64 JSON without alg", Signals{Rule: "generic-api-key", Secret: jwtTestSeg(`{"auths":{"registry.q7mz.dev":{}}}`), Ctx: jwtTestLine("cfg: x")}, nil},
		{"skip: base64url JWK with alg", Signals{Rule: "generic-api-key", Secret: jwtTestSeg(`{"kty":"oct","alg":"HS256","k":"c3ludGhldGlj"}`), Ctx: jwtTestLine("JWT_KEY=x")}, nil},
		{"skip: config blob with a secret key", Signals{Rule: "generic-api-key", Secret: jwtTestSeg(`{"alg":"HS256","client_secret":"c3ludGhldGlj"}`), Ctx: jwtTestLine("cfg: x")}, nil},
		{"skip: alg is not a string", Signals{Rule: "generic-api-key", Secret: jwtTestSeg(`{"alg":1}`), Ctx: jwtTestLine("cfg: x")}, nil},
		{"skip: JWE", Signals{Rule: "generic-api-key", Secret: jwtTestSeg(`{"alg":"dir","enc":"A256GCM"}`) + ".." + jwtTestSig(16) + "." + jwtTestSig(60) + "." + jwtTestSig(22), Ctx: jwtTestLine("session-token=x")}, nil},
		{"skip: no eyJ", Signals{Rule: "generic-api-key", Secret: "Q7mZpL2xVb9KtR4nWc8Y"}, nil},

		// true positive: a well-formed, unexpired token with real-looking claims
		{"tp: valid token", Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, jwtTestUser, 43), Ctx: jwtTestLine("API_TOKEN=" + jwtTestToken(jwtTestHS256, jwtTestUser, 43)), RunCreated: jwtTestRun}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := jwtAdjs(c.s, DetectorClass(c.s.Rule, c.s.Scanner, c.s.Secret))
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("jwtAdjs = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestJWTOnLine(t *testing.T) {
	cases := []struct {
		line, prefix  string
		found, longer bool
	}{
		{"", "eyJx", false, false},
		{"a eyJx b", "eyJx", true, false},
		{"a eyJx... b", "eyJx", true, false},
		{"a eyJx.eyJy.c2ln b", "eyJx", true, true},
		{"a eyJx.eyJy b", "eyJx", true, false},
		{"a eyJx.eyJy", "eyJx", true, true}, // runs into the (clipped) line end
		{"a eyJx.", "eyJx", true, false},
		{"a eyJx b eyJx.eyJy.c2ln", "eyJx", true, true},
		{"a eyJx.eyJy.c2ln\r\n", "eyJx.eyJy.c2ln", true, false},
	}
	for _, c := range cases {
		found, longer := jwtOnLine(c.line, c.prefix)
		if found != c.found || longer != c.longer {
			t.Errorf("jwtOnLine(%q, %q) = %v, %v, want %v, %v", c.line, c.prefix, found, longer, c.found, c.longer)
		}
	}
}

func TestJWTRank(t *testing.T) {
	// Outcomes reach the location.
	r := Rank(Signals{Rule: "generic-api-key", Scanner: "gitleaks", Secret: "eyJhbGciOiJIUzI1NiJ9", Ctx: jwtTestLine("t: eyJhbGciOiJIUzI1NiJ9")})
	if r.Outcome != OutcomeDrop || r.Why != "JWT fragment (header only)" {
		t.Errorf("fragment: outcome %q why %q", r.Outcome, r.Why)
	}
	r = Rank(Signals{Rule: "jwt", Scanner: "gitleaks", Secret: jwtTestToken(jwtTestHS256, jwtTestUser, 20), RunCreated: jwtTestRun})
	if r.Outcome != OutcomeNoise || r.Why != "malformed JWT signature" {
		t.Errorf("malformed: outcome %q why %q", r.Outcome, r.Why)
	}

	// Placeholder claims count once with the other placeholder signals: the
	// "your_" prefix is a placeholder value for the generic family.
	// The same value with real-looking claims is the baseline: whether or not
	// the generic family flags the prefix, the demo claims add no second -4.
	placeholders := func(r Ranked) int {
		n := 0
		for _, why := range r.Reasons {
			if strings.HasPrefix(why, "placeholder") {
				n++
			}
		}
		return n
	}
	sig := Signals{Rule: "generic-api-key", Scanner: "gitleaks", RunCreated: jwtTestRun}
	sig.Secret = "your_" + jwtTestToken(jwtTestHS256, jwtTestUser, 43)
	base := Rank(sig)
	sig.Secret = "your_" + jwtTestToken(jwtTestHS256, `{"sub":"1234567890","name":"Jane Doe"}`, 43)
	r = Rank(sig)
	if n := placeholders(r); n != 1 {
		t.Errorf("placeholder reasons = %d (%v), want 1", n, r.Reasons)
	}
	want := 4.0
	if placeholders(base) > 0 {
		want = 0
	}
	if got := base.Score - r.Score; got != want {
		t.Errorf("placeholder penalty = %v, want %v (base %v, got %v)", got, want, base.Reasons, r.Reasons)
	}
}

// TestJWTSafety: real-looking secrets (synthetic values) that R11 must not
// drop, mark as noise or demote, and non-JWT key material that only looks
// like a header-only fragment.
func TestJWTSafety(t *testing.T) {
	hdr := jwtTestSeg(jwtTestHS256)
	pay := jwtTestSeg(jwtTestUser)
	sig43 := jwtTestSig(43)
	keyCfg := jwtTestSeg(`{"alg":"HS256","key":"c3ludGhldGljLWtleS1tYXRlcmlhbA"}`)
	passCfg := jwtTestSeg(`{"alg":"HS256","passphrase":"Q7mZpL2xVb9KtR4n"}`)
	privJWK := jwtTestSeg(`{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"Zm9v","y":"YmFy","d":"YmF6"}}`)
	pubJWK := jwtTestSeg(`{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"Zm9v","y":"YmFy"}}`)
	k8s := jwtTestToken(`{"alg":"RS256","kid":"Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1u"}`, `{"iss":"kubernetes/serviceaccount","kubernetes.io/serviceaccount/namespace":"payments","sub":"system:serviceaccount:payments:deployer"}`, 342)
	svcRole := jwtTestToken(jwtTestHS256, `{"iss":"supabase","ref":"q7mzpl2xvb9ktr4nwc8y","role":"service_role","iat":1700000000,"exp":2015576000}`, 43)
	future := jwtTestToken(`{"alg":"RS256","kid":"k-2024-07","typ":"JWT"}`, `{"sub":"8f14e45f","email":"ops@q7mz.dev","aud":"api","exp":4102444800}`, 342)
	tok20 := jwtTestToken(jwtTestHS256, jwtTestUser, 20)
	tok30 := hdr + "." + pay + "." + jwtTestSig(30)

	cases := []struct {
		name string
		s    Signals
		want []Adj
	}{
		// Not JWTs at all: other families' true positives pass through.
		{"tp: 40-char API key", Signals{Rule: "generic-api-key", Secret: "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m", Ctx: jwtTestLine(`API_KEY = "Q7mZpL2xVb9KtR4nWc8YhJ3sDf6GaE1uXk29pQ7m"`), File: "app/config.py"}, nil},
		{"tp: postgres URI", Signals{Rule: "Postgres", Scanner: "trufflehog", Secret: "postgres://svc_billing:Xk29pQ7mZ1vRtB4n@db-prod.q7mz.dev:5432/billing"}, nil},
		{"tp: PEM private key", Signals{Rule: "private-key", Secret: "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat(jwtTestSig(64)+"\n", 3) + "-----END RSA PRIVATE KEY-----"}, nil},
		{"tp: generic secret in app/config.py", Signals{Rule: "generic-api-key", Secret: "Wc8YhJ3sDf6GaE1uXk29", File: "app/config.py", Ctx: jwtTestLine(`SECRET_KEY = "Wc8YhJ3sDf6GaE1uXk29"`)}, nil},

		// Real-looking JWTs.
		{"tp: RS256 with a future exp and a company email", Signals{Rule: "jwt", Secret: future, Ctx: jwtTestLine("Authorization: Bearer " + future), RunCreated: jwtTestRun}, nil},
		{"tp: service-account token without exp", Signals{Rule: "JWT", Scanner: "trufflehog", Secret: k8s, Ctx: jwtTestLine("token: " + k8s), RunCreated: jwtTestRun}, nil},
		{"tp: service-role key valid until 2033", Signals{Rule: "jwt", Secret: svcRole, Ctx: jwtTestLine(`SUPABASE_SERVICE_ROLE_KEY="` + svcRole + `"`), RunCreated: jwtTestRun}, nil},
		{"tp: token in a URL query", Signals{Rule: "generic-api-key", Secret: future, Ctx: jwtTestLine("https://app.q7mz.dev/sso?access_token=" + future + "&next=/"), RunCreated: jwtTestRun}, nil},
		{"tp: curl bearer header", Signals{Rule: "curl-auth-header", Secret: "Authorization: Bearer " + future, RunCreated: jwtTestRun}, nil},

		// Key material that decodes to JSON with "alg" is not a header-only fragment.
		{"keep: config blob with key", Signals{Rule: "generic-api-key", Secret: keyCfg, Ctx: jwtTestLine("JWT_CONF=" + keyCfg)}, nil},
		{"keep: config blob with passphrase", Signals{Rule: "generic-api-key", Secret: passCfg, Ctx: jwtTestLine("JWT_CONF=" + passCfg)}, nil},
		{"keep: config blob with key, no line", Signals{Rule: "generic-api-key", Secret: keyCfg}, nil},
		{"keep: header embedding a private JWK", Signals{Rule: "generic-api-key", Secret: privJWK, Ctx: jwtTestLine("X=" + privJWK)}, nil},
		{"drop: header embedding a public JWK (DPoP)", Signals{Rule: "generic-api-key", Secret: pubJWK, Ctx: jwtTestLine("dpop_header: " + pubJWK)}, []Adj{{Reason: "JWT fragment (header only)", Outcome: OutcomeDrop}}},

		// The token goes on past the value: not a fragment, signature not judged.
		{"keep: header-only slice of a standard-base64 run", Signals{Rule: "generic-api-key", Secret: hdr, Ctx: jwtTestLine("blob: " + hdr + "/Zm9vYmFy+YmF6")}, nil},
		{"keep: signature cut at '/' by the scanner", Signals{Rule: "JWT", Scanner: "trufflehog", Secret: tok30, Ctx: jwtTestLine("t=" + tok30 + "/Ab+Cd9xZ"), RunCreated: jwtTestRun}, nil},
		{"keep: signature cut at '+' by the scanner", Signals{Rule: "JWT", Scanner: "trufflehog", Secret: tok30, Ctx: jwtTestLine("t=" + tok30 + "+Ab/Cd9xZ"), RunCreated: jwtTestRun}, nil},
		{"noise: malformed signature ends at a quote", Signals{Rule: "jwt", Secret: tok20, Ctx: jwtTestLine(`t="` + tok20 + `"`), RunCreated: jwtTestRun}, []Adj{{Reason: "malformed JWT signature", Outcome: OutcomeNoise}}},
		{"noise: malformed signature then a sentence period", Signals{Rule: "jwt", Secret: tok20, Ctx: jwtTestLine("use " + tok20 + ". Then"), RunCreated: jwtTestRun}, []Adj{{Reason: "malformed JWT signature", Outcome: OutcomeNoise}}},
		{"drop: header-only then a sentence period", Signals{Rule: "generic-api-key", Secret: hdr, Ctx: jwtTestLine("header " + hdr + ". The payload follows")}, []Adj{{Reason: "JWT fragment (header only)", Outcome: OutcomeDrop}}},
		{"drop: header and payload, line shows no signature", Signals{Rule: "generic-api-key", Secret: hdr + "." + pay, Ctx: jwtTestLine("h.p = " + hdr + "." + pay + " (unsigned)")}, []Adj{{Reason: "JWT fragment (no signature)", Outcome: OutcomeDrop}}},
		{"keep: full token with sig43 on the line, value h.p", Signals{Rule: "generic-api-key", Secret: hdr + "." + pay, Ctx: jwtTestLine(hdr + "." + pay + "." + sig43)}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := jwtAdjs(c.s, DetectorClass(c.s.Rule, c.s.Scanner, c.s.Secret))
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("jwtAdjs = %+v, want %+v", got, c.want)
			}
		})
	}

	// Through Rank: a real-looking token keeps its full score.
	r := Rank(Signals{Rule: "jwt", Scanner: "gitleaks", Secret: future, Ctx: jwtTestLine("Authorization: Bearer " + future), RunCreated: jwtTestRun})
	if r.Outcome != "" || r.Score != 3 {
		t.Errorf("valid token: outcome %q score %v reasons %v", r.Outcome, r.Score, r.Reasons)
	}
}

// TestJWTRobust: odd input must not panic and must not drop.
func TestJWTRobust(t *testing.T) {
	hdr := jwtTestSeg(jwtTestHS256)
	huge := jwtTestToken(jwtTestHS256, `{"sub":"u-4821","pad":"`+strings.Repeat("Q7mZ", 1<<16)+`"}`, 43)
	values := []string{
		"",
		"eyJ",
		"eyJ.",
		"eyJ....",
		"eyJhbGciOiJIUzI1NiJ9" + strings.Repeat(".", 50),
		strings.Repeat("eyJ", 100000),
		strings.Repeat("eyJhbGciOiJIUzI1NiJ9.", 5000),
		huge,
		"eyJéé.\xff\xfe",
		"été eyJhbGciOiJIUzI1NiJ9 …",
		"eyJhbGciOiJIUzI1NiJ9.Zm9v!!.c2ln",       // payload not base64
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4.c2ln", // payload JSON cut short
		hdr + "." + jwtTestSeg(`[1,2,3]`) + "." + jwtTestSig(43), // payload is an array
		hdr + "." + jwtTestSeg(`{"exp":1e400}`) + "." + jwtTestSig(43),
		hdr + "." + jwtTestSeg(`{"exp":null,"sub":null,"name":7}`) + "." + jwtTestSig(43),
		jwtTestSeg(`["alg"]`) + "." + jwtTestSeg(`{}`) + ".x",
		jwtTestSeg(`{"alg":null}`),
		jwtTestSeg(`{"alg":"HS256","jwk":"not-an-object"}`) + "." + jwtTestSeg(`{}`) + "." + jwtTestSig(43),
		jwtTestSeg("{\"alg\":\"HS256\",\"typ\":\"\xff\"}") + "." + jwtTestSeg(`{"email":"a@b@corp.test"}`) + "." + jwtTestSig(43),
		`\_\-eyJhbGciOiJIUzI1NiJ9\_\-`,
	}
	ctxs := []*locctx.Ctx{nil, {}, {Kind: "binary"}, jwtTestLine("eyJ"), jwtTestLine(strings.Repeat("eyJhbGciOiJIUzI1NiJ9", 2000)), jwtTestLine("é…\xff")}
	for _, v := range values {
		for _, c := range ctxs {
			s := Signals{Rule: "jwt", Secret: v, Ctx: c, RunCreated: jwtTestRun}
			var adjs []Adj
			func() {
				defer func() {
					if e := recover(); e != nil {
						t.Fatalf("panic on %.40q: %v", v, e)
					}
				}()
				adjs = jwtAdjs(s, ClassSpecific)
				if c == nil {
					_ = Rank(s)
				}
			}()
			if v == huge && adjs != nil {
				t.Errorf("huge valid token: %+v", adjs)
			}
		}
	}
	// A run without a known time never marks a token expired.
	if a := jwtAdjs(Signals{Rule: "jwt", Secret: jwtTestToken(jwtTestHS256, `{"exp":0}`, 43)}, ""); a != nil {
		t.Errorf("zero RunCreated: %+v", a)
	}
}
