package vault

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"claimcheck/internal/crypto"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

func TestEndToEndVaultFlowWithPostgres(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Pool().Exec(ctx, `TRUNCATE sessions, sessions_index, relay_connections, relays, connection_versions, connections, permissions, group_members, groups, users, audit_events, rate_limits, settings, agent_login_requests, agent_tokens, user_passkeys, passkey_challenges RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateKeyConfig("testkey")
	if err != nil {
		t.Fatal(err)
	}
	keyJSON, _ := json.Marshal(key)
	if err := os.Setenv("VAULT_KEY_CURRENT", string(keyJSON)); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("VAULT_KEY_PREVIOUS", ""); err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://" + listener.Addr().String()
	cfg := Config{
		Environment:          "development",
		Role:                 "vault",
		VaultPublicURL:       origin,
		ProxyPublicURL:       "https://relay.example.test",
		WebAuthnOrigin:       origin,
		WebAuthnRPID:         "127.0.0.1",
		DevAuthEmail:         "admin@example.com",
		AdminEmails:          "admin@example.com",
		PendingTTLSeconds:    600,
		DeliveryTTLSeconds:   120,
		DefaultTTLSeconds:    300,
		BlockedUpstreamHosts: "blocked.example",
		AllowInsecureDevAuth: true,
	}
	app := NewApp(cfg, st, nil)
	app.Start(ctx)
	server := &http.Server{Handler: app}
	go func() { _ = server.Serve(listener) }()
	defer server.Shutdown(context.Background())

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	var csrf string
	meBody := doRequest(t, client, "GET", origin+"/api/me", nil, nil, 200)
	var me struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(meBody, &me); err != nil || me.CSRF == "" {
		t.Fatalf("me response missing csrf: %s", meBody)
	}
	csrf = me.CSRF
	authHeaders := func(extra map[string]string) map[string]string {
		h := map[string]string{"Origin": origin, "X-CSRF-Token": csrf}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	// Onboarding-status bootstrap admin is refused on admin mutations until a
	// passkey is registered and onboarding is completed.
	onboardingDenied := doRequest(t, client, "GET", origin+"/api/admin/connections", nil, nil, 403)
	assertErrorCode(t, onboardingDenied, "onboarding_required")
	doRequest(t, client, "POST", origin+"/api/account/onboarding/complete", []byte(`{}`), authHeaders(nil), 409)
	// Uninvited identities are rejected without a token/header fallback bypass.
	notInvited := doRequest(t, client, "GET", origin+"/api/me", nil, map[string]string{"X-Dev-Email": "stranger@example.com"}, 403)
	assertErrorCode(t, notInvited, "not_invited")
	if _, err := st.Pool().Exec(ctx, `UPDATE users SET status = 'active' WHERE email = $1`, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	adminKey, adminCredID := seedTestPasskey(t, st, "dev:admin@example.com", "cred-admin")

	sealKeyBody := doRequest(t, client, "GET", origin+"/api/admin/seal-key", nil, nil, 200)
	var sealKey struct {
		Kid       string `json:"kid"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(sealKeyBody, &sealKey); err != nil || sealKey.Kid != "testkey" {
		t.Fatalf("seal-key response: %s", sealKeyBody)
	}
	body := map[string]any{
		"v": 1, "kind": "http", "service": "github", "origin": "https://api.github.com",
		"basePath": "/", "injection": map[string]any{"header": "Authorization", "scheme": "Bearer", "secret": "unit-secret"},
		"capabilities":  map[string]any{"read": map[string]any{"methods": []string{"GET"}}},
		"maxTtlSeconds": 900, "defaultTtlSeconds": 300, "allowedRequestHeaders": []string{"Accept"}, "maxBodyBytes": 1024,
	}
	plain, _ := json.Marshal(body)
	envelope, err := crypto.SealToPublicKey(plain, sealKey.PublicKey, sealKey.Kid, shared.RecordAad(shared.RecordAadInput{
		ConnectionID: "github-read", Version: 1, Service: "github", Kind: "http", Kid: sealKey.Kid,
	}))
	if err != nil {
		t.Fatal(err)
	}
	createPayload, _ := json.Marshal(map[string]any{
		"id": "github-read", "name": "GitHub", "description": "test", "service": "github", "kind": "http", "envelope": envelope,
	})
	doRequest(t, client, "POST", origin+"/api/admin/connections", createPayload, authHeaders(nil), 201)

	relayPayload, _ := json.Marshal(map[string]any{
		"name": "test-relay", "url": "https://relay.example.test", "connectionIds": []string{"github-read"},
	})
	relayBody := doRequest(t, client, "POST", origin+"/api/admin/relays", relayPayload, authHeaders(nil), 201)
	var relayResp struct {
		Created struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"created"`
	}
	if err := json.Unmarshal(relayBody, &relayResp); err != nil || relayResp.Created.Token == "" {
		t.Fatalf("relay create response: %s", relayBody)
	}

	// Grant the admin user read permission.
	grantPayload, _ := json.Marshal(map[string]any{
		"subject": "user:dev:admin@example.com", "resource": "github-read:read",
	})
	doRequest(t, client, "POST", origin+"/api/admin/access", grantPayload, authHeaders(nil), 200)

	// Agent login flow.
	loginBody := doRequest(t, client, "POST", origin+"/v1/login", []byte(`{"label":"e2e-agent"}`), nil, 201)
	var loginResp struct {
		LoginID   string `json:"loginId"`
		PollToken string `json:"pollToken"`
		LoginURL  string `json:"loginUrl"`
		Code      string `json:"code"`
	}
	if err := json.Unmarshal(loginBody, &loginResp); err != nil || loginResp.LoginID == "" {
		t.Fatalf("login response: %s", loginBody)
	}
	if loginResp.Code == "" || strings.Contains(loginResp.LoginURL, loginResp.Code) {
		t.Fatalf("login response missing out-of-band verification code: %s", loginBody)
	}
	loginInfoBody := doRequest(t, client, "GET", origin+"/api/account/login/"+loginResp.LoginID, nil, nil, 200)
	var loginInfo struct {
		Login struct {
			Code      string `json:"code"`
			IPMatches bool   `json:"ipMatches"`
		} `json:"login"`
	}
	if err := json.Unmarshal(loginInfoBody, &loginInfo); err != nil || loginInfo.Login.Code != loginResp.Code || !loginInfo.Login.IPMatches {
		t.Fatalf("login info: %s", loginInfoBody)
	}
	pollLogin := doRequest(t, client, "GET", origin+"/v1/login/"+loginResp.LoginID, nil, map[string]string{"Authorization": "Bearer " + loginResp.PollToken}, 202)
	_ = pollLogin
	// Approving an agent login without a passkey assertion is refused.
	noPasskey := doRequest(t, client, "POST", origin+"/api/account/login/"+loginResp.LoginID, []byte(`{"action":"approve"}`), authHeaders(nil), 403)
	assertErrorCode(t, noPasskey, "passkey_required")
	// A valid passkey assertion approves the login.
	approveLoginPayload := loginPasskeyApprovePayload(t, client, origin, "127.0.0.1", loginResp.LoginID, adminCredID, adminKey, authHeaders(nil))
	doRequest(t, client, "POST", origin+"/api/account/login/"+loginResp.LoginID, approveLoginPayload, authHeaders(nil), 200)
	loginTokenBody := doRequest(t, client, "GET", origin+"/v1/login/"+loginResp.LoginID, nil, map[string]string{"Authorization": "Bearer " + loginResp.PollToken}, 200)
	var loginToken struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginTokenBody, &loginToken); err != nil || !strings.HasPrefix(loginToken.Token, "va_") {
		t.Fatalf("login token: %s", loginTokenBody)
	}
	doRequest(t, client, "GET", origin+"/v1/login/"+loginResp.LoginID, nil, map[string]string{"Authorization": "Bearer " + loginResp.PollToken}, 410)

	// Catalog.
	catalogBody := doRequest(t, client, "GET", origin+"/v1/catalog", nil, map[string]string{"Authorization": "Bearer " + loginToken.Token}, 200)
	var catalog struct {
		Connections []shared.CatalogConnection `json:"connections"`
	}
	if err := json.Unmarshal(catalogBody, &catalog); err != nil || len(catalog.Connections) != 1 || catalog.Connections[0].ID != "github-read" || len(catalog.Connections[0].Relays) != 1 {
		t.Fatalf("catalog: %s", catalogBody)
	}

	// Exercise admin/account dashboard API reads.
	doRequest(t, client, "GET", origin+"/api/admin/connections", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/admin/connections/github-read", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/admin/relays", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/admin/relays/"+relayResp.Created.ID, nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/admin/access", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/admin/sessions", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/admin/audit", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/account/sessions", nil, nil, 200)
	doRequest(t, client, "GET", origin+"/api/account/passkeys", nil, nil, 200)

	// Invite user, first login enters onboarding, then adding a passkey activates.
	invitePayload, _ := json.Marshal(map[string]any{"email": "bob@example.com", "name": "Bob"})
	doRequest(t, client, "POST", origin+"/api/admin/users/invite", invitePayload, authHeaders(nil), 201)
	bobHeaders := func(extra map[string]string) map[string]string {
		h := map[string]string{"Origin": origin, "X-CSRF-Token": csrf, "X-Dev-Email": "bob@example.com"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	bobMeBody := doRequest(t, client, "GET", origin+"/api/me", nil, map[string]string{"X-Dev-Email": "bob@example.com"}, 200)
	var bobMe struct {
		Status     string `json:"status"`
		Onboarding bool   `json:"onboarding"`
		CSRF       string `json:"csrf"`
	}
	if err := json.Unmarshal(bobMeBody, &bobMe); err != nil || bobMe.Status != "onboarding" || !bobMe.Onboarding || bobMe.CSRF == "" {
		t.Fatalf("bob me response: %s", bobMeBody)
	}
	doRequest(t, client, "GET", origin+"/api/admin/connections", nil, map[string]string{"X-Dev-Email": "bob@example.com"}, 403)
	grantBobPayload, _ := json.Marshal(map[string]any{"subject": "user:dev:bob@example.com", "resource": "github-read:read"})
	doRequest(t, client, "POST", origin+"/api/admin/access", grantBobPayload, authHeaders(nil), 400)
	doRequest(t, client, "POST", origin+"/api/account/onboarding/complete", []byte(`{}`), bobHeaders(nil), 409)
	if _, err := st.Pool().Exec(ctx, `INSERT INTO user_passkeys (id, user_id, credential_id, public_key_jwk, alg, sign_count, transports, name, aaguid, backed_up, created_at)
		VALUES ('pk-bob', 'dev:bob@example.com', 'cred-bob', '{}', -7, 0, '[]', 'Test passkey', '', 0, $1)`, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	doRequest(t, client, "POST", origin+"/api/account/onboarding/complete", []byte(`{}`), bobHeaders(nil), 200)
	// Active users need an existing-passkey step-up before adding another passkey.
	doRequest(t, client, "POST", origin+"/api/account/passkeys/register", []byte(`{"challengeId":"dummy"}`), bobHeaders(nil), 403)
	doRequest(t, client, "POST", origin+"/api/account/passkeys/pk-bob/delete", []byte(`{}`), bobHeaders(nil), 409)
	doRequest(t, client, "POST", origin+"/api/admin/access", grantBobPayload, authHeaders(nil), 200)

	// Request + approve.
	reqPayload, _ := json.Marshal(map[string]any{
		"reason": "read repos", "label": "e2e-agent",
		"items": []map[string]any{{"connection": "github-read", "capability": "read", "ttlSeconds": 120}},
	})
	reqBody := doRequest(t, client, "POST", origin+"/v1/requests", reqPayload, map[string]string{"Authorization": "Bearer " + loginToken.Token}, 201)
	var reqResp struct {
		RequestID string `json:"requestId"`
		PollToken string `json:"pollToken"`
	}
	if err := json.Unmarshal(reqBody, &reqResp); err != nil || reqResp.RequestID == "" {
		t.Fatalf("request response: %s", reqBody)
	}
	doRequest(t, client, "GET", origin+"/api/approve/"+reqResp.RequestID, nil, nil, 200)

	// Long-poll waiter should wake on approval.
	type pollOutcome struct {
		status int
		body   []byte
	}
	done := make(chan pollOutcome, 1)
	go func() {
		pollReq, _ := http.NewRequest("GET", origin+"/v1/requests/"+reqResp.RequestID+"?wait=10", nil)
		pollReq.Header.Set("Authorization", "Bearer "+reqResp.PollToken)
		resp, err := client.Do(pollReq)
		if err != nil {
			done <- pollOutcome{500, []byte(err.Error())}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		done <- pollOutcome{resp.StatusCode, b}
	}()
	time.Sleep(150 * time.Millisecond)
	approvePayload, _ := json.Marshal(map[string]any{"action": "approve", "items": []string{"github-read:read"}})
	doRequest(t, client, "POST", origin+"/api/approve/"+reqResp.RequestID, approvePayload, authHeaders(nil), 200)
	select {
	case out := <-done:
		if out.status != 200 {
			t.Fatalf("long-poll status %d body %s", out.status, out.body)
		}
		var tok struct {
			Status string `json:"status"`
			Token  string `json:"token"`
		}
		if err := json.Unmarshal(out.body, &tok); err != nil || tok.Status != "approved" || !strings.HasPrefix(tok.Token, "vs_") {
			t.Fatalf("long-poll body %s", out.body)
		}
		sessionToken := tok.Token
		doRequest(t, client, "GET", origin+"/v1/requests/"+reqResp.RequestID, nil, map[string]string{"Authorization": "Bearer " + reqResp.PollToken}, 410)

		// Relay authorize.
		authPayload, _ := json.Marshal(map[string]any{
			"sessionToken": sessionToken, "connection": "github-read", "method": "GET",
			"rawPath": "/user", "rawQuery": "?x=1", "mode": "http",
		})
		authBody := doRequest(t, client, "POST", origin+"/v1/relay/authorize", authPayload, map[string]string{"X-Vault-Relay-Token": relayResp.Created.Token}, 200)
		var authResp struct {
			Allow bool            `json:"allow"`
			Plan  json.RawMessage `json:"plan"`
		}
		if err := json.Unmarshal(authBody, &authResp); err != nil || !authResp.Allow {
			t.Fatalf("authorize: %s", authBody)
		}
		var plan shared.HTTPPlan
		if err := json.Unmarshal(authResp.Plan, &plan); err != nil || plan.URL != "https://api.github.com/user?x=1" || plan.Headers["Authorization"] != "Bearer unit-secret" {
			t.Fatalf("plan: %s", authResp.Plan)
		}
		// Revoke.
		revokePayload, _ := json.Marshal(map[string]any{"token": sessionToken})
		doRequest(t, client, "POST", origin+"/v1/revoke", revokePayload, nil, 200)
		authBody2 := doRequest(t, client, "POST", origin+"/v1/relay/authorize", authPayload, map[string]string{"X-Vault-Relay-Token": relayResp.Created.Token}, 200)
		var authResp2 struct {
			Allow  bool   `json:"allow"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(authBody2, &authResp2); err != nil || authResp2.Allow || authResp2.Reason != "session_revoked" {
			t.Fatalf("authorize after revoke: %s", authBody2)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not wake after approval")
	}
}

func seedTestPasskey(t *testing.T, st *store.Store, userID, credentialID string) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := make([]byte, 32)
	y := make([]byte, 32)
	key.PublicKey.X.FillBytes(x)
	key.PublicKey.Y.FillBytes(y)
	jwk, _ := json.Marshal(map[string]any{
		"kty": "EC", "crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
		"ext": true,
	})
	if _, err := st.Pool().Exec(context.Background(), `INSERT INTO user_passkeys (id, user_id, credential_id, public_key_jwk, alg, sign_count, transports, name, aaguid, backed_up, created_at)
		VALUES ($1, $2, $3, $4, -7, 0, '[]', 'Test passkey', '', 0, $5)`,
		store.NewUUID(), userID, credentialID, string(jwk), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	return key, credentialID
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func loginPasskeyApprovePayload(t *testing.T, client *http.Client, origin, rpID, loginID, credentialID string, key *ecdsa.PrivateKey, headers map[string]string) []byte {
	t.Helper()
	optionsBody := doRequest(t, client, "POST", origin+"/api/account/login/"+loginID+"/passkey/options", []byte(`{}`), headers, 200)
	var options struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsBody, &options); err != nil || options.ChallengeID == "" || options.PublicKey.Challenge == "" {
		t.Fatalf("passkey options: %s", optionsBody)
	}
	clientData, _ := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": options.PublicKey.Challenge, "origin": origin, "crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x05)       // user present | user verified
	authData = append(authData, 0, 0, 0, 1) // signature counter
	clientHash := sha256.Sum256(clientData)
	digestInput := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(digestInput)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	payload, _ := json.Marshal(map[string]any{
		"action":                   "approve",
		"passkeyChallengeId":       options.ChallengeID,
		"passkeyId":                credentialID,
		"passkeyClientDataJSON":    b64url(clientData),
		"passkeyAuthenticatorData": b64url(authData),
		"passkeySignature":         b64url(sig),
		"passkeyUserHandle":        "",
	})
	return payload
}

func assertErrorCode(t *testing.T, body []byte, want string) {
	t.Helper()
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("expected JSON error body, got %s", body)
	}
	if resp.Error != want {
		t.Fatalf("error code = %q, want %q (body %s)", resp.Error, want, body)
	}
}

func doRequest(t *testing.T, client *http.Client, method, target string, body []byte, headers map[string]string, wantStatus int) []byte {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s: got %d want %d body=%s", method, target, resp.StatusCode, wantStatus, data)
	}
	return data
}

var _ = url.Parse
