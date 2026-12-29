package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"claimcheck/internal/shared"
)

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestVerifyAccessJWT(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := b64u(key.PublicKey.N.Bytes())
	e := b64u(big.NewInt(int64(key.PublicKey.E)).Bytes())
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			{"kty": "RSA", "kid": "test-kid", "n": n, "e": e},
		}})
	}))
	defer server.Close()
	oldClient := httpClient
	httpClient = server.Client()
	defer func() { httpClient = oldClient }()
	jwksMu.Lock()
	jwksCache = map[string]*jwksEntry{}
	jwksMu.Unlock()

	now := time.Now()
	sign := func(payload map[string]any, kid string) string {
		header := b64u([]byte(`{"alg":"RS256","typ":"JWT","kid":"` + kid + `"}`))
		pBytes, _ := json.Marshal(payload)
		body := b64u(pBytes)
		digest := sha256.Sum256([]byte(header + "." + body))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return header + "." + body + "." + b64u(sig)
	}
	base := map[string]any{
		"iss": server.URL, "aud": []string{"aud-test"}, "sub": "user-1",
		"email": "Person@Example.com", "name": "Person",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	token := sign(base, "test-kid")
	id, err := VerifyAccessJWT(token, server.URL, "aud-test", now)
	if err != nil || id == nil || id.Email != "person@example.com" || id.Sub != "user-1" || id.Source != "access" {
		t.Fatalf("valid token rejected: id=%+v err=%v", id, err)
	}
	bad := map[string]any{}
	for k, v := range base {
		bad[k] = v
	}
	bad["aud"] = []string{"other"}
	if _, err := VerifyAccessJWT(sign(bad, "test-kid"), server.URL, "aud-test", now); err == nil {
		t.Fatal("wrong audience accepted")
	}
	expired := map[string]any{}
	for k, v := range base {
		expired[k] = v
	}
	expired["exp"] = now.Add(-time.Minute).Unix()
	if _, err := VerifyAccessJWT(sign(expired, "test-kid"), server.URL, "aud-test", now); err == nil {
		t.Fatal("expired token accepted")
	}
	if _, err := VerifyAccessJWT(sign(base, "unknown"), server.URL, "aud-test", now); err == nil {
		t.Fatal("unknown kid accepted")
	}

	cfg := Config{AdminEmails: "person@example.com"}
	if !IsAdmin(id, cfg) {
		t.Fatal("admin email allowlist failed")
	}
	if IsAdmin(id, Config{AdminEmails: "other@example.com"}) {
		t.Fatal("unexpected admin match")
	}
}

func TestDevAuthRequiresExplicitOptIn(t *testing.T) {
	req := httptest.NewRequest("GET", "http://localhost/", nil)
	req.Header.Set("X-Dev-Email", "admin@example.com")
	cfg := Config{Environment: "development"}
	if id, err := Authenticate(req, cfg); err != nil || id != nil {
		t.Fatalf("dev auth should be disabled without opt-in: id=%+v err=%v", id, err)
	}
	cfg.AllowInsecureDevAuth = true
	id, err := Authenticate(req, cfg)
	if err != nil || id == nil || id.Email != "admin@example.com" {
		t.Fatalf("dev auth with opt-in failed: id=%+v err=%v", id, err)
	}
	cfg.Environment = "production"
	if id, err := Authenticate(req, cfg); err != nil || id != nil {
		t.Fatalf("dev auth must never enable in production: id=%+v err=%v", id, err)
	}
}

func TestCSRF(t *testing.T) {
	req := httptest.NewRequest("POST", "https://vault.example/api/x", nil)
	req.Header.Set("Origin", "https://vault.example")
	rec := httptest.NewRecorder()
	token := EnsureCSRF(req, rec, true)
	cookie := rec.Result().Cookies()[0]
	if cookie.Name != "__Host-vault_csrf" || !cookie.Secure || !cookie.HttpOnly {
		t.Fatalf("unexpected csrf cookie: %+v", cookie)
	}
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF-Token", token)
	if err := VerifyCSRF(req, "https://vault.example", ""); err != nil {
		t.Fatalf("valid csrf rejected: %v", err)
	}
	req.Header.Set("Origin", "https://evil.example")
	if err := VerifyCSRF(req, "https://vault.example", ""); err == nil {
		t.Fatal("cross-origin csrf accepted")
	}
}

func TestLogoutURLClearsApplicationAndTeamCookies(t *testing.T) {
	cfg := Config{AccessTeamDomain: "https://team.cloudflareaccess.com"}
	got := LogoutURL(cfg, "https://app.example.com", "https://app.example.com/admin/connections/new")
	outer, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if outer.Host != "app.example.com" || outer.Path != "/cdn-cgi/access/logout" {
		t.Fatalf("logout must start on application domain: %s", got)
	}
	teamRaw := outer.Query().Get("returnTo")
	inner, err := url.Parse(teamRaw)
	if err != nil {
		t.Fatal(err)
	}
	if inner.Host != "team.cloudflareaccess.com" || inner.Path != "/cdn-cgi/access/logout" {
		t.Fatalf("logout must chain to team-domain logout: %q", teamRaw)
	}
	if gotReturn := inner.Query().Get("returnTo"); gotReturn != "https://app.example.com/admin/connections/new" {
		t.Fatalf("unexpected final returnTo: %q", gotReturn)
	}
	if fallback := LogoutURL(Config{}, "https://app.example.com", "https://app.example.com/"); fallback != "https://app.example.com/" {
		t.Fatalf("logout without Access config should return fallback: %q", fallback)
	}
}

func TestSharedEncodingAndValidation(t *testing.T) {
	token := shared.RandomToken(32)
	if len(token) != 43 || shared.SHA256Base64URL(token) == token {
		t.Fatal("unexpected token/hash shape")
	}
	if !shared.ConstantTimeEqualStrings(token, token) || shared.ConstantTimeEqualStrings(token, token+"x") {
		t.Fatal("constant-time compare failed")
	}
	if _, err := shared.BuildTargetURL("https://api.cloudflare.com", "/client/v4/", "/zones", "?x=1"); err != nil {
		t.Fatal(err)
	} else {
		u, _ := shared.BuildTargetURL("https://api.cloudflare.com", "/client/v4/", "/zones", "?x=1")
		if u != "https://api.cloudflare.com/client/v4/zones?x=1" {
			t.Fatalf("unexpected url %s", u)
		}
	}
	if _, err := shared.ValidateRelativePath("/x/%2e%2e/y"); err == nil {
		t.Fatal("traversal accepted")
	}
}
