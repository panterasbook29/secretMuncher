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
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Scope is the only OAuth scope requested.
const Scope = "https://www.googleapis.com/auth/bigquery"

// TokenSource hands out a bearer token. Invalidate drops a cached token after
// the API rejected it.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
	Invalidate()
}

// gcloudCommand prints an application-default access token. Tests replace it.
var gcloudCommand = []string{"gcloud", "auth", "application-default", "print-access-token"}

// gcloudTTL is how long a gcloud token is reused. Its real lifetime is about an
// hour (UNVERIFIED), and a 401 refreshes it early anyway.
const gcloudTTL = 45 * time.Minute

// refreshMargin renews a token this long before it expires.
const refreshMargin = 60 * time.Second

// NewTokenSource picks the first configured credential, in order:
// GOOGLE_APPLICATION_CREDENTIALS (a service-account key), MUNCHER_BQ_TOKEN,
// then gcloud on PATH. get reads a variable (keys.Get in production).
//
// A key file that is set but unusable is an error, not a reason to fall
// through: running as a different identity than the operator chose would be
// a surprise.
func NewTokenSource(get func(string) string) (TokenSource, error) {
	if path := strings.TrimSpace(get("GOOGLE_APPLICATION_CREDENTIALS")); path != "" {
		sa, err := loadServiceAccount(path)
		if err != nil {
			return nil, err
		}
		return newCache(sa.mint, false), nil
	}
	if tok := strings.TrimSpace(get("MUNCHER_BQ_TOKEN")); tok != "" {
		return newCache(func(context.Context) (string, time.Duration, error) {
			return tok, 0, nil
		}, true), nil
	}
	if bin, err := exec.LookPath(gcloudCommand[0]); err == nil {
		return newCache(func(ctx context.Context) (string, time.Duration, error) {
			return runGcloud(ctx, bin)
		}, false), nil
	}
	return nil, fmt.Errorf("%w: no BigQuery credentials (set GOOGLE_APPLICATION_CREDENTIALS to a service-account key, MUNCHER_BQ_TOKEN, or install gcloud and run gcloud auth application-default login)", ErrNotConfigured)
}

// Credentials (tokens, the private key) are held only inside closures. fmt
// and encoding/json walk struct fields, even unexported ones and the targets
// of pointers in some verbs, but they print a func as an address. So no dump
// of a client or source can show a credential.
type secret func() string

func hold(v string) secret { return func() string { return v } }

// mintFunc returns a token and its lifetime (0 = no known expiry).
type mintFunc func(ctx context.Context) (string, time.Duration, error)

// cache serializes minting and reuses a token until shortly before expiry.
type cache struct {
	mu     sync.Mutex
	mint   mintFunc
	tok    secret    // nil = none yet
	exp    time.Time // zero = no expiry
	static bool      // a fixed token: Invalidate makes it fail instead of re-minting the same value
	now    func() time.Time
}

func newCache(m mintFunc, static bool) *cache {
	return &cache{mint: m, static: static, now: time.Now}
}

func (c *cache) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok != nil && (c.exp.IsZero() || c.now().Before(c.exp)) {
		return c.tok(), nil
	}
	if c.static && c.tok != nil {
		return "", fmt.Errorf("%w: MUNCHER_BQ_TOKEN was rejected (expired?)", ErrAuth)
	}
	v, ttl, err := c.mint(ctx)
	if err != nil {
		return "", err
	}
	c.tok, c.exp = hold(v), time.Time{}
	if ttl > 0 {
		c.exp = c.now().Add(ttl - refreshMargin)
	}
	return v, nil
}

func (c *cache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.static {
		// Keep tok set but expired, so the next Token call reports ErrAuth.
		if c.tok != nil {
			c.exp = c.now().Add(-time.Second)
		}
		return
	}
	c.tok, c.exp = nil, time.Time{}
}

func runGcloud(ctx context.Context, bin string) (string, time.Duration, error) {
	// Only the exit status of a failure is reported. gcloud's stderr could
	// name the account, and it is not needed to fix the setup.
	out, err := exec.CommandContext(ctx, bin, gcloudCommand[1:]...).Output()
	if err != nil {
		return "", 0, fmt.Errorf("%w: gcloud auth application-default print-access-token failed (%v), run gcloud auth application-default login", ErrNotConfigured, exitOnly(err))
	}
	tok := strings.TrimSpace(string(out))
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", 0, fmt.Errorf("%w: gcloud printed no usable access token", ErrNotConfigured)
	}
	return tok, gcloudTTL, nil
}

// exitOnly keeps the exit status of a command error and drops anything else.
func exitOnly(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ProcessState.String()
	}
	return "could not start gcloud"
}

// serviceAccount is a parsed key file. The private key lives only inside the
// sign closure (see secret).
type serviceAccount struct {
	email    string
	keyID    string
	tokenURI string
	sign     func(digest []byte) ([]byte, error)
	http     *http.Client
	now      func() time.Time
}

type keyFile struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// defaultTokenURI is used when a key file names none. It is a variable like
// DefaultBaseURL, though tests override tokenURLAllowed and the key file.
var defaultTokenURI = "https://oauth2.googleapis.com/token"

// loadServiceAccount reads and checks a key file. No error text includes the
// file contents: the JSON and PEM parsers' own messages are dropped.
func loadServiceAccount(path string) (*serviceAccount, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: GOOGLE_APPLICATION_CREDENTIALS: cannot open the key file", ErrNotConfigured)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: GOOGLE_APPLICATION_CREDENTIALS: cannot read the key file", ErrNotConfigured)
	}
	return parseServiceAccount(data)
}

func parseServiceAccount(data []byte) (*serviceAccount, error) {
	var kf keyFile
	if json.Unmarshal(data, &kf) != nil {
		return nil, fmt.Errorf("%w: GOOGLE_APPLICATION_CREDENTIALS is not a JSON key file", ErrNotConfigured)
	}
	if kf.Type != "service_account" {
		return nil, fmt.Errorf("%w: GOOGLE_APPLICATION_CREDENTIALS has type %q, only service_account keys are supported (unset it to use gcloud)", ErrNotConfigured, truncate(kf.Type, 40))
	}
	if kf.ClientEmail == "" || kf.PrivateKey == "" {
		return nil, fmt.Errorf("%w: service-account key lacks client_email or private_key", ErrNotConfigured)
	}
	if kf.TokenURI == "" {
		kf.TokenURI = defaultTokenURI
	}
	if err := tokenURLAllowed(kf.TokenURI); err != nil {
		return nil, fmt.Errorf("%w: service-account token_uri refused: %v", ErrNotConfigured, err)
	}
	key, err := parseRSAKey(kf.PrivateKey)
	if err != nil {
		return nil, err
	}
	return &serviceAccount{
		email:    kf.ClientEmail,
		keyID:    kf.PrivateKeyID,
		tokenURI: kf.TokenURI,
		sign: func(digest []byte) ([]byte, error) {
			return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
		},
		http: noRedirectClient(30 * time.Second),
		now:  time.Now,
	}, nil
}

func parseRSAKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, fmt.Errorf("%w: service-account private_key is not PEM", ErrNotConfigured)
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, fmt.Errorf("%w: service-account private_key is not an RSA key", ErrNotConfigured)
	}
	if rk, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rk, nil
	}
	return nil, fmt.Errorf("%w: service-account private_key does not parse as PKCS#8 or PKCS#1", ErrNotConfigured)
}

// tokenURLAllowed is replaced by tests that serve the token endpoint locally.
var tokenURLAllowed = googleTokenURL

// tokenHosts are the OAuth token endpoints Google key files name. A wildcard
// such as *.googleapis.com would admit storage.googleapis.com, where anyone's
// bucket can receive the POSTed assertion.
var tokenHosts = map[string]bool{
	"oauth2.googleapis.com": true,
	"accounts.google.com":   true,
	"www.googleapis.com":    true,
}

// googleTokenURL accepts only https on the default port of a Google token
// host, with no query or fragment. A key file is data, and its token_uri
// decides where a signed assertion goes.
func googleTokenURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a URL")
	}
	if u.Scheme != "https" {
		return errors.New("scheme is not https")
	}
	if u.User != nil {
		return errors.New("URL has userinfo")
	}
	if p := u.Port(); p != "" && p != "443" {
		return errors.New("non-default port")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("URL has a query or fragment")
	}
	h := strings.ToLower(u.Hostname())
	if tokenHosts[h] {
		return nil
	}
	return fmt.Errorf("host %q is not a Google token host", truncate(h, 80))
}

// assertion builds the RS256 JWT of the jwt-bearer grant.
func (sa *serviceAccount) assertion() (string, error) {
	hdr := map[string]string{"alg": "RS256", "typ": "JWT"}
	if sa.keyID != "" {
		hdr["kid"] = sa.keyID
	}
	now := sa.now().Unix()
	claims := map[string]any{
		"iss":   sa.email,
		"scope": Scope,
		"aud":   sa.tokenURI,
		"iat":   now,
		"exp":   now + 3600,
	}
	h, err := json.Marshal(hdr)
	if err != nil {
		return "", fmt.Errorf("bigquery: encode JWT header: %w", err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("bigquery: encode JWT claims: %w", err)
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(input))
	sig, err := sa.sign(sum[:])
	if err != nil {
		return "", errors.New("bigquery: sign JWT failed")
	}
	return input + "." + enc.EncodeToString(sig), nil
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// mint exchanges a fresh assertion for an access token.
func (sa *serviceAccount) mint(ctx context.Context) (string, time.Duration, error) {
	jwt, err := sa.assertion()
	if err != nil {
		return "", 0, err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {jwt},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sa.tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("bigquery: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := sa.http.Do(req)
	if err != nil {
		// The url.Error would repeat nothing secret, but its cause is enough.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return "", 0, fmt.Errorf("%w: token exchange: %v", ErrTransient, err)
	}
	defer resp.Body.Close()
	var tr tokenResponse
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if json.Unmarshal(data, &tr) != nil && resp.StatusCode/100 == 2 {
		return "", 0, fmt.Errorf("%w: token endpoint sent no JSON", ErrTransient)
	}
	if resp.StatusCode/100 != 2 || tr.AccessToken == "" {
		if resp.StatusCode >= 500 {
			return "", 0, fmt.Errorf("%w: token endpoint HTTP %d", ErrTransient, resp.StatusCode)
		}
		return "", 0, fmt.Errorf("%w: token exchange HTTP %d %s: %s", ErrAuth, resp.StatusCode, truncate(tr.Error, 40), truncate(tr.Description, 200))
	}
	if tr.ExpiresIn <= 0 {
		tr.ExpiresIn = 3600 // the documented lifetime of this grant
	}
	return tr.AccessToken, time.Duration(tr.ExpiresIn) * time.Second, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
