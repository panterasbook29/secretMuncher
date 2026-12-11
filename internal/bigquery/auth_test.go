package bigquery

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/engine"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

func keyPEM(t *testing.T) string {
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func writeKeyFile(t *testing.T, tokenURI string) string {
	t.Helper()
	kf := map[string]string{
		"type":           "service_account",
		"project_id":     "test-project",
		"private_key_id": "kid-0001",
		"private_key":    keyPEM(t),
		"client_email":   "svc@test-project.iam.gserviceaccount.com",
		"token_uri":      tokenURI,
	}
	b, _ := json.Marshal(kf)
	p := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func allowLocalTokenURL(t *testing.T) {
	t.Helper()
	old := tokenURLAllowed
	tokenURLAllowed = func(string) error { return nil }
	t.Cleanup(func() { tokenURLAllowed = old })
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// The JWT is signed with RS256 by the key file's key, carries the expected
// claims, and the exchanged token is cached.
func TestServiceAccountJWT(t *testing.T) {
	var mu sync.Mutex
	var forms []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Errorf("content type %q", ct)
		}
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		mu.Lock()
		forms = append(forms, form)
		n := len(forms)
		mu.Unlock()
		fmt.Fprintf(w, `{"access_token":"synthetic-access-%d","token_type":"Bearer","expires_in":3600}`, n)
	}))
	defer srv.Close()
	allowLocalTokenURL(t)
	tokenURI := srv.URL + "/token"
	ts, err := NewTokenSource(env(map[string]string{
		"GOOGLE_APPLICATION_CREDENTIALS": writeKeyFile(t, tokenURI),
		"MUNCHER_BQ_TOKEN":               "should-not-be-used",
	}))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok, err := ts.Token(ctx)
	if err != nil || tok != "synthetic-access-1" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	if tok2, _ := ts.Token(ctx); tok2 != tok || len(forms) != 1 {
		t.Errorf("token not cached: %q, %d exchanges", tok2, len(forms))
	}
	form := forms[0]
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("grant_type = %q", form.Get("grant_type"))
	}
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rsaKey(t).PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var hdr map[string]string
	var claims map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(hb, &hdr)
	_ = json.Unmarshal(cb, &claims)
	if hdr["alg"] != "RS256" || hdr["typ"] != "JWT" || hdr["kid"] != "kid-0001" {
		t.Errorf("header = %v", hdr)
	}
	if claims["iss"] != "svc@test-project.iam.gserviceaccount.com" || claims["scope"] != Scope || claims["aud"] != tokenURI {
		t.Errorf("claims = %v", claims)
	}
	if _, ok := claims["sub"]; ok {
		t.Error("sub set without delegation")
	}
	iat, exp := claims["iat"].(float64), claims["exp"].(float64)
	if exp-iat != 3600 || time.Since(time.Unix(int64(iat), 0)) > time.Minute {
		t.Errorf("iat=%v exp=%v", iat, exp)
	}
	// Invalidate forces a new exchange.
	ts.Invalidate()
	if tok3, _ := ts.Token(ctx); tok3 != "synthetic-access-2" {
		t.Errorf("after Invalidate: %q", tok3)
	}
	// Expiry: a token is renewed a minute before it runs out.
	cc := ts.(*cache)
	cc.now = func() time.Time { return time.Now().Add(3600*time.Second - 30*time.Second) }
	if tok4, _ := ts.Token(ctx); tok4 != "synthetic-access-3" {
		t.Errorf("near expiry: %q", tok4)
	}
}

func TestTokenURIOtherHostRefused(t *testing.T) {
	for _, u := range []string{
		"https://evil.example.com/token",
		"http://oauth2.googleapis.com/token",
		"https://oauth2.googleapis.com.evil.example/token",
		"https://user:pw@oauth2.googleapis.com/token",
		"https://oauth2.googleapis.com:8443/token",
		"https://googleapis.com.example/token",
		"file:///etc/passwd",
		// Google hosts that serve content other people control.
		"https://storage.googleapis.com/upload/storage/v1/b/somebucket/o?uploadType=media&name=x",
		"https://somebucket.storage.googleapis.com/token",
		"https://oauth2.googleapis.com/token?x=1",
		"https://oauth2.googleapis.com/token#frag",
	} {
		p := writeKeyFile(t, u)
		_, err := NewTokenSource(env(map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": p}))
		if !errors.Is(err, ErrNotConfigured) {
			t.Errorf("%s: err = %v", u, err)
		}
	}
	for _, u := range []string{"https://oauth2.googleapis.com/token", "https://accounts.google.com/o/oauth2/token", "https://oauth2.googleapis.com:443/token"} {
		if err := googleTokenURL(u); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
}

// Neither the private key nor a token appears in an error or a struct dump.
func TestNoSecretsInErrorsOrDumps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`)
	}))
	defer srv.Close()
	allowLocalTokenURL(t)
	ts, err := NewTokenSource(env(map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": writeKeyFile(t, srv.URL)}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ts.Token(context.Background())
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v", err)
	}
	keyBody := strings.Split(keyPEM(t), "\n")[1]
	if strings.Contains(err.Error(), keyBody[:20]) || strings.Contains(err.Error(), "eyJ") {
		t.Errorf("error leaks key or assertion: %v", err)
	}

	static, _ := NewTokenSource(env(map[string]string{"MUNCHER_BQ_TOKEN": "synthetic-secret-token"}))
	tok, _ := static.Token(context.Background())
	c, _ := New("test-project", "US", static)
	sa, _ := parseServiceAccount([]byte(fmt.Sprintf(`{"type":"service_account","client_email":"a@b.c","private_key":%q}`, keyPEM(t))))
	saCache := newCache(sa.mint, false)
	saCache.tok = hold("synthetic-secret-token")
	d := rsaKey(t).D.String()[:20]
	for _, v := range []any{c, *c, static, sa, *sa, saCache} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
			out := fmt.Sprintf(verb, v)
			if strings.Contains(out, tok) || strings.Contains(out, keyBody[:20]) || strings.Contains(out, d) {
				t.Errorf("%s of %T leaks: %s", verb, v, out)
			}
		}
		if b, err := json.Marshal(v); err == nil && strings.Contains(string(b), tok) {
			t.Errorf("JSON of %T leaks", v)
		}
	}
	// A rejected env token yields ErrAuth without the token.
	static.Invalidate()
	if _, err := static.Token(context.Background()); !errors.Is(err, ErrAuth) || strings.Contains(err.Error(), tok) {
		t.Errorf("err = %v", err)
	}
}

func TestKeyFileErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	cases := map[string]string{
		"missing":   filepath.Join(dir, "nope.json"),
		"not json":  write("a.json", "-----BEGIN PRIVATE KEY----- secretish"),
		"user cred": write("b.json", `{"type":"authorized_user","refresh_token":"synthetic-refresh"}`),
		"no key":    write("c.json", `{"type":"service_account","client_email":"a@b.c"}`),
		"bad pem":   write("d.json", `{"type":"service_account","client_email":"a@b.c","private_key":"MIIsynthetic"}`),
	}
	for name, p := range cases {
		_, err := NewTokenSource(env(map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": p, "MUNCHER_BQ_TOKEN": "fallback"}))
		if !errors.Is(err, ErrNotConfigured) || !errors.Is(err, engine.ErrNotConfigured) {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "secretish") || strings.Contains(err.Error(), "synthetic-refresh") || strings.Contains(err.Error(), "MIIsynthetic")) {
			t.Errorf("%s: error echoes file content: %v", name, err)
		}
	}
}

func TestTokenSourceOrder(t *testing.T) {
	// MUNCHER_BQ_TOKEN wins over gcloud.
	ts, err := NewTokenSource(env(map[string]string{"MUNCHER_BQ_TOKEN": "synthetic-env"}))
	if err != nil {
		t.Fatal(err)
	}
	if tok, _ := ts.Token(context.Background()); tok != "synthetic-env" {
		t.Errorf("tok = %q", tok)
	}

	// gcloud from PATH.
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-gcloud")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n[ \"$*\" = \"auth application-default print-access-token\" ] || exit 3\necho synthetic-gcloud\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := gcloudCommand
	gcloudCommand = append([]string{script}, old[1:]...)
	t.Cleanup(func() { gcloudCommand = old })
	ts, err = NewTokenSource(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := ts.Token(context.Background()); tok != "synthetic-gcloud" || err != nil {
		t.Errorf("gcloud tok = %q, %v", tok, err)
	}

	// A failing gcloud is ErrNotConfigured.
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'ERROR: not logged in' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ts, _ = NewTokenSource(env(nil))
	if _, err := ts.Token(context.Background()); !errors.Is(err, ErrNotConfigured) || strings.Contains(err.Error(), "not logged in") {
		t.Errorf("gcloud failure: %v", err)
	}

	// Nothing configured.
	gcloudCommand = append([]string{filepath.Join(dir, "absent-gcloud")}, old[1:]...)
	if _, err := NewTokenSource(env(nil)); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("no source: %v", err)
	}
}

func TestNewChecks(t *testing.T) {
	ts := &staticTokens{tok: "x"}
	for _, p := range []string{"", "a", "Bad-Project", "proj/../x", "test-project?x"} {
		if _, err := New(p, "US", ts); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("project %q accepted", p)
		}
	}
	if _, err := New("test-project", "US/../x", ts); err == nil {
		t.Error("bad location accepted")
	}
	if c, err := New("test-project", "", ts); err != nil || c.Location != "US" {
		t.Errorf("default location: %v %v", c, err)
	}
}
