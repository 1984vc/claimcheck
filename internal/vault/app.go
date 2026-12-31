package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"claimcheck/internal/auth"
	"claimcheck/internal/crypto"
	"claimcheck/internal/session"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
	"claimcheck/internal/webauthn"
	"claimcheck/internal/version"
)

const (
	placeholderVault = "https://vault.claimcheck.invalid"
	placeholderRelay = "https://relay.claimcheck.invalid"
)

type App struct {
	cfg      Config
	store    *store.Store
	sessions *session.Manager
	keyring  *crypto.Keyring
	webAuthn webauthn.Config
	webReady bool
	webFS    fs.FS
	mux      *http.ServeMux
}

func NewApp(cfg Config, st *store.Store, webFS fs.FS) *App {
	if cfg.Role == "" {
		cfg.Role = os.Getenv("CLAIMCHECK_ROLE")
	}
	if cfg.Role == "" {
		cfg.Role = "vault"
	}
	keyring, err := crypto.LoadKeyringFromEnv()
	if err != nil {
		log.Printf("[vault] keyring unavailable: %s", shared.SanitizeErrorMessage(err))
		keyring = nil
	}
	waCfg, waErr := webauthn.LoadConfig(webauthn.ConfigInput{
		PublicURL: cfg.VaultPublicURL,
		RPID:      cfg.WebAuthnRPID,
		Origin:    cfg.WebAuthnOrigin,
	})
	webReady := waErr == nil
	if waErr != nil {
		log.Printf("[vault] webauthn config unavailable: %s", shared.SanitizeErrorMessage(waErr))
	}
	a := &App{
		cfg: cfg, store: st, sessions: session.NewManager(st),
		keyring: keyring, webAuthn: waCfg, webReady: webReady,
		webFS: webFS, mux: http.NewServeMux(),
	}
	a.registerRoutes()
	return a
}

func (a *App) Start(ctx context.Context) {
	a.sessions.Start(ctx)
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[vault] panic path=%s: %v", r.URL.Path, rec)
			shared.WriteJSON(w, 500, map[string]string{"error": "internal_error"})
		}
	}()
	a.mux.ServeHTTP(w, r)
}

func (a *App) registerRoutes() {
	m := a.mux
	m.HandleFunc("GET /health", a.handleHealth)
	m.HandleFunc("GET /{$}", a.handleGuide)
	m.HandleFunc("GET /guide", a.handleGuide)
	m.HandleFunc("GET /guide/", a.handleGuide)
	m.HandleFunc("GET /llms.txt", a.handleGuide)
	m.HandleFunc("GET /docs", a.handleDocs)
	m.HandleFunc("GET /docs/", a.handleDocs)
	m.HandleFunc("GET /cli.mjs", a.handleCLI)
	m.HandleFunc("GET /v1/cli.mjs", a.handleCLI)
	m.HandleFunc("GET /v1", a.handleGuideJSON)
	m.HandleFunc("GET /v1/guide", a.handleGuideJSON)
	m.HandleFunc("GET /v1/docs", a.handleDocsJSON)

	m.HandleFunc("POST /v1/login", a.handleCreateAgentLogin)
	m.HandleFunc("GET /v1/login/{id}", a.handlePollAgentLogin)
	m.HandleFunc("GET /v1/whoami", a.handleWhoami)
	m.HandleFunc("GET /v1/catalog", a.handleCatalog)
	m.HandleFunc("POST /v1/requests", a.handleCreateRequest)
	m.HandleFunc("GET /v1/requests/{id}", a.handlePollRequest)
	m.HandleFunc("GET /v1/requests/{id}/ws", a.handleRequestWS)
	m.HandleFunc("POST /v1/revoke", a.handleRevoke)
	m.HandleFunc("POST /v1/relay/authorize", a.handleRelayAuthorize)

	m.HandleFunc("GET /api/me", a.handleAPIMe)

	m.HandleFunc("GET /api/admin/connections", a.handleAdminConnections)
	m.HandleFunc("POST /api/admin/kill-switch", a.handleAdminKillSwitch)
	m.HandleFunc("GET /api/admin/seal-key", a.handleAdminSealKey)
	m.HandleFunc("GET /admin/api/seal-key", a.handleAdminSealKey)
	m.HandleFunc("POST /api/admin/connections", a.handleAdminCreateConnection)
	m.HandleFunc("GET /api/admin/connections/{id}", a.handleAdminConnectionDetail)
	m.HandleFunc("POST /api/admin/connections/{id}/versions", a.handleAdminRotateConnection)
	m.HandleFunc("POST /api/admin/connections/{id}/revoke", a.handleAdminRevokeConnection)
	m.HandleFunc("POST /api/admin/connections/{id}/versions/{version}/revoke", a.handleAdminRevokeVersion)
	m.HandleFunc("POST /api/admin/connections/{id}/relays", a.handleAdminConnectionRelays)

	m.HandleFunc("GET /api/admin/relays", a.handleAdminRelays)
	m.HandleFunc("POST /api/admin/relays", a.handleAdminCreateRelay)
	m.HandleFunc("GET /api/admin/relays/{id}", a.handleAdminRelayDetail)
	m.HandleFunc("POST /api/admin/relays/{id}", a.handleAdminUpdateRelay)
	m.HandleFunc("POST /api/admin/relays/{id}/rotate", a.handleAdminRotateRelay)
	m.HandleFunc("POST /api/admin/relays/{id}/revoke", a.handleAdminRevokeRelay)

	m.HandleFunc("GET /api/admin/access", a.handleAdminAccess)
	m.HandleFunc("POST /api/admin/groups", a.handleAdminCreateGroup)
	m.HandleFunc("POST /api/admin/groups/{id}/members", a.handleAdminAddGroupMember)
	m.HandleFunc("POST /api/admin/groups/{id}/members/{userId}/remove", a.handleAdminRemoveGroupMember)
	m.HandleFunc("POST /api/admin/access", a.handleAdminGrantAccess)
	m.HandleFunc("POST /api/admin/access/{permissionId}/delete", a.handleAdminDeletePermission)
	m.HandleFunc("POST /api/admin/users/invite", a.handleAdminInviteUser)
	m.HandleFunc("POST /api/admin/users/{id}/cancel", a.handleAdminCancelInvite)
	m.HandleFunc("POST /api/admin/users/{id}/status", a.handleAdminUserStatus)
	m.HandleFunc("POST /api/admin/users/{id}/passkeys/reset", a.handleAdminResetPasskeys)
	m.HandleFunc("GET /api/admin/sessions", a.handleAdminSessions)
	m.HandleFunc("POST /api/admin/sessions/{id}/revoke", a.handleAdminRevokeSession)
	m.HandleFunc("GET /api/admin/audit", a.handleAdminAudit)

	m.HandleFunc("GET /api/account/sessions", a.handleAccountSessions)
	m.HandleFunc("POST /api/account/sessions/{id}/revoke", a.handleAccountRevokeSession)
	m.HandleFunc("POST /api/account/agent-tokens/{id}/revoke", a.handleAccountRevokeAgentToken)
	m.HandleFunc("GET /api/account/login/{id}", a.handleAccountLoginGet)
	m.HandleFunc("POST /api/account/login/{id}/passkey/options", a.handleAccountLoginPasskeyOptions)
	m.HandleFunc("POST /api/account/login/{id}", a.handleAccountLoginPost)
	m.HandleFunc("POST /api/account/onboarding/complete", a.handleAccountOnboardingComplete)
	m.HandleFunc("GET /api/account/passkeys", a.handleAccountPasskeys)
	m.HandleFunc("POST /api/account/passkeys/options", a.handleAccountPasskeyOptions)
	m.HandleFunc("POST /api/account/passkeys/register", a.handleAccountPasskeyRegister)
	m.HandleFunc("POST /api/account/passkeys/manage/options", a.handleAccountPasskeyManageOptions)
	m.HandleFunc("POST /api/account/passkeys/{id}/delete", a.handleAccountPasskeyDelete)

	m.HandleFunc("GET /api/approve/{id}", a.handleApproveGet)
	m.HandleFunc("POST /api/approve/{id}/passkey/options", a.handleApprovePasskeyOptions)
	m.HandleFunc("POST /api/approve/{id}", a.handleApprovePost)

	m.HandleFunc("GET /assets/{file}", a.handleAsset)
	m.HandleFunc("GET /admin", a.handleSPA)
	m.HandleFunc("GET /admin/{path...}", a.handleSPA)
	m.HandleFunc("GET /account", a.handleSPA)
	m.HandleFunc("GET /account/{path...}", a.handleSPA)
	m.HandleFunc("GET /approve/{id}", a.handleSPA)

	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
	})
}

func (a *App) publicURLs(r *http.Request) (string, string) {
	return a.cfg.PublicURLs(r)
}

func (a *App) handleHealth(w http.ResponseWriter, r *http.Request) {
	vaultURL, _ := a.publicURLs(r)
	vaultURL = strings.TrimRight(vaultURL, "/")
	keyLoaded := a.keyring != nil
	shared.WriteJSON(w, 200, map[string]any{
		"ok": true, "service": "claimcheck", "keyLoaded": keyLoaded,
		"role": a.cfg.Role, "accessConfigured": auth.IsAccessConfigured(a.cfg.AuthConfig()),
		"version": version.Version, "commit": version.Commit, "buildDate": version.BuildDate,
		"agentGuide": vaultURL + "/", "guideAlias": vaultURL + "/guide",
		"docs": vaultURL + "/docs", "docsJson": vaultURL + "/v1/docs",
		"llmsTxt": vaultURL + "/llms.txt",
		"guideJson": vaultURL + "/v1", "catalog": vaultURL + "/v1/catalog",
	})
}

func replaceURLPlaceholders(content, vaultURL, relayURL string) string {
	vaultURL = strings.TrimRight(vaultURL, "/")
	relayURL = strings.TrimRight(relayURL, "/")
	vaultWS := strings.Replace(vaultURL, "https://", "wss://", 1)
	vaultWS = strings.Replace(vaultWS, "http://", "ws://", 1)
	relayWS := strings.Replace(relayURL, "https://", "wss://", 1)
	relayWS = strings.Replace(relayWS, "http://", "ws://", 1)
	content = strings.ReplaceAll(content, "wss://vault.claimcheck.invalid", vaultWS)
	content = strings.ReplaceAll(content, "ws://vault.claimcheck.invalid", vaultWS)
	content = strings.ReplaceAll(content, "wss://relay.claimcheck.invalid", relayWS)
	content = strings.ReplaceAll(content, "ws://relay.claimcheck.invalid", relayWS)
	content = strings.ReplaceAll(content, "https://vault.claimcheck.invalid", vaultURL)
	content = strings.ReplaceAll(content, "http://vault.claimcheck.invalid", vaultURL)
	content = strings.ReplaceAll(content, "https://relay.claimcheck.invalid", relayURL)
	content = strings.ReplaceAll(content, "http://relay.claimcheck.invalid", relayURL)
	return content
}

func (a *App) readDist(name string) (string, error) {
	if a.webFS == nil {
		return "", errors.New("web assets not embedded")
	}
	data, err := fs.ReadFile(a.webFS, name)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (a *App) renderedStatic(name string, r *http.Request) (string, error) {
	content, err := a.readDist(name)
	if err != nil {
		return "", err
	}
	vaultURL, relayURL := a.publicURLs(r)
	return replaceURLPlaceholders(content, vaultURL, relayURL), nil
}

func requestedDocKind(r *http.Request) string {
	format := strings.ToLower(r.URL.Query().Get("format"))
	accept := strings.ToLower(r.Header.Get("Accept"))
	if format == "json" || (format == "" && strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")) {
		return "json"
	}
	if format == "html" || (format == "" && strings.Contains(accept, "text/html")) {
		return "html"
	}
	return "text"
}

func (a *App) handleGuide(w http.ResponseWriter, r *http.Request) {
	a.writeStaticDoc(w, r, "guide", requestedDocKind(r))
}

func (a *App) handleGuideJSON(w http.ResponseWriter, r *http.Request) {
	a.writeStaticDoc(w, r, "guide", "json")
}

func (a *App) handleDocs(w http.ResponseWriter, r *http.Request) {
	a.writeStaticDoc(w, r, "docs", requestedDocKind(r))
}

func (a *App) handleDocsJSON(w http.ResponseWriter, r *http.Request) {
	a.writeStaticDoc(w, r, "docs", "json")
}

func (a *App) writeStaticDoc(w http.ResponseWriter, r *http.Request, prefix, kind string) {
	filename := prefix + ".txt"
	if kind == "json" {
		filename = prefix + ".json"
	} else if kind == "html" {
		filename = prefix + ".html"
	}
	content, err := a.renderedStatic(filename, r)
	if err != nil {
		log.Printf("[vault] %s static missing: %s", prefix, shared.SanitizeErrorMessage(err))
		shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	switch kind {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(content))
	case "html":
		shared.ApplyHeaders(w, shared.HTMLResponseHeaders)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(content))
	default:
		shared.WriteText(w, 200, "text/plain; charset=utf-8", content)
	}
}

func (a *App) handleCLI(w http.ResponseWriter, r *http.Request) {
	content, err := a.renderedStatic("cli.mjs", r)
	if err != nil {
		log.Printf("[vault] cli static missing: %s", shared.SanitizeErrorMessage(err))
		shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(content))
}

func (a *App) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := path.Base(r.PathValue("file"))
	if name == "." || name == "/" || name == "" {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(a.webFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	contentType := "application/octet-stream"
	switch {
	case strings.HasSuffix(name, ".js"):
		contentType = "text/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		contentType = "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".svg"):
		contentType = "image/svg+xml"
	case strings.HasSuffix(name, ".png"):
		contentType = "image/png"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (a *App) handleSPA(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentHuman(w, r, false); !ok {
		return
	}
	content, err := a.readDist("index.html")
	if err != nil {
		shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	shared.ApplyHeaders(w, shared.HTMLResponseHeaders)
	w.WriteHeader(200)
	_, _ = w.Write([]byte(content))
}

func (a *App) handleHealthz() {}

func (a *App) handleCreateAgentLogin(w http.ResponseWriter, r *http.Request) {
	vaultURL, _ := a.publicURLs(r)
	status, body, headers := a.createAgentLogin(r.Context(), r, vaultURL)
	shared.WriteJSONHeaders(w, status, body, headers)
}

func (a *App) handlePollAgentLogin(w http.ResponseWriter, r *http.Request) {
	status, body, headers := a.pollAgentLogin(r.Context(), r, r.PathValue("id"))
	shared.WriteJSONHeaders(w, status, body, headers)
}

func (a *App) handleWhoami(w http.ResponseWriter, r *http.Request) {
	status, body, headers := a.whoami(r.Context(), r)
	shared.WriteJSONHeaders(w, status, body, headers)
}

func (a *App) handleCatalog(w http.ResponseWriter, r *http.Request) {
	status, body, headers := a.catalogResponse(r.Context(), r)
	shared.WriteJSONHeaders(w, status, body, headers)
}

func (a *App) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	vaultURL, _ := a.publicURLs(r)
	status, body, headers := a.createAccessRequest(r.Context(), r, vaultURL)
	shared.WriteJSONHeaders(w, status, body, headers)
}

func (a *App) handlePollRequest(w http.ResponseWriter, r *http.Request) {
	status, body, headers := a.pollAccessRequest(r.Context(), r, r.PathValue("id"))
	shared.WriteJSONHeaders(w, status, body, headers)
}

func (a *App) handleRevoke(w http.ResponseWriter, r *http.Request) {
	status, body := a.revokeSessionWithToken(r.Context(), r)
	shared.WriteJSON(w, status, body)
}

func (a *App) handleRelayAuthorize(w http.ResponseWriter, r *http.Request) {
	if retry, err := a.store.CheckRateLimit(r.Context(), "relay-authorize:ip:"+a.clientIP(r), 1200, 60); err == nil && retry != nil {
		shared.WriteJSONHeaders(w, 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)})
		return
	}
	presented := strings.TrimSpace(r.Header.Get("X-Vault-Relay-Token"))
	relay, err := a.store.VerifyRelayToken(r.Context(), presented)
	if err != nil {
		log.Printf("[relay] token verification failed: %s", shared.SanitizeErrorMessage(err))
		shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	if relay == nil {
		shared.WriteJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	data, ok := readBounded(r, 16384)
	if !ok {
		shared.WriteJSON(w, 413, map[string]string{"error": "request_too_large"})
		return
	}
	input, err := decodeJSONMap(data)
	if err != nil {
		shared.WriteJSON(w, 400, map[string]string{"error": "invalid_json"})
		return
	}
	mode := "http"
	if stringValue(input["mode"]) == "sql" {
		mode = "sql"
	} else if stringValue(input["mode"]) == "tunnel" {
		mode = "tunnel"
	}
	authInput := shared.AuthorizeInput{
		SessionToken: stringValue(input["sessionToken"]),
		Connection:   stringValue(input["connection"]),
		Method:       stringValue(input["method"]),
		RawPath:      stringValue(input["rawPath"]),
		RawQuery:     stringValue(input["rawQuery"]),
		Mode:         mode,
	}
	result := a.authorizeRequest(r.Context(), authInput, relay.ID)
	shared.WriteJSON(w, 200, result)
}

func (a *App) requestOrigin(r *http.Request) string {
	return requestOrigin(r, a.cfg)
}

func safeLocalReturnPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return ""
	}
	if strings.HasPrefix(raw, "/cdn-cgi/") || strings.ContainsAny(raw, "\r\n\\") {
		return ""
	}
	return raw
}

func (a *App) reauthURLForPath(r *http.Request, returnPath string) string {
	if safe := safeLocalReturnPath(returnPath); safe != "" {
		returnPath = safe
	} else {
		returnPath = "/"
	}
	origin := a.requestOrigin(r)
	return auth.LogoutURL(a.cfg.AuthConfig(), origin, origin+returnPath)
}

func (a *App) reauthURL(r *http.Request, fallbackPath string) string {
	returnPath := fallbackPath
	if referer := r.Header.Get("Referer"); referer != "" {
		if idx := strings.Index(referer, "://"); idx >= 0 {
			rest := referer[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				if candidate := safeLocalReturnPath(rest[slash:]); candidate != "" {
					returnPath = candidate
				}
			}
		}
	}
	return a.reauthURLForPath(r, returnPath)
}

// currentHuman authenticates the Access identity and records the login. It
// accepts active and onboarding users; suspended and uninvited accounts are
// rejected here.
func (a *App) currentHuman(w http.ResponseWriter, r *http.Request, isAPI bool) (*shared.Identity, string, bool) {
	identity, err := auth.Authenticate(r, a.cfg.AuthConfig())
	if err != nil || identity == nil {
		if isAPI {
			shared.WriteJSON(w, 401, map[string]string{"error": "access_required"})
		} else {
			shared.WriteHTML(w, 401, standaloneMessageHTML("Access required", "Access required", "This page is protected by Cloudflare Access. Sign in to continue.", "Sign in", r.URL.Path))
		}
		return nil, "", false
	}
	status, err := a.store.EnsureUser(r.Context(), store.IdentityLike{Sub: identity.Sub, Email: identity.Email, Name: identity.Name}, auth.IsAdmin(identity, a.cfg.AuthConfig()))
	if err != nil {
		log.Printf("[auth] could not upsert user: %s", shared.SanitizeErrorMessage(err))
		if isAPI {
			shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
		} else {
			shared.WriteHTML(w, 503, standaloneMessageHTML("Service unavailable", "Service unavailable", "The vault is temporarily unavailable. Try again shortly.", "", ""))
		}
		return nil, "", false
	}
	if status == "not_invited" {
		if isAPI {
			shared.WriteJSON(w, 403, map[string]any{
				"error":  "not_invited",
				"detail": "This account has not been invited. Ask an administrator to invite your email first.",
			})
		} else {
			shared.WriteHTML(w, 403, standaloneMessageHTML("Not invited", "Not invited", "This account has not been invited to this vault. Ask an administrator to invite your email first.", "", ""))
		}
		return nil, "", false
	}
	if status == "identity_mismatch" {
		if isAPI {
			shared.WriteJSON(w, 403, map[string]any{
				"error":  "identity_mismatch",
				"detail": "This email is already linked to a different sign-in identity. Ask an administrator to resolve the account.",
			})
		} else {
			shared.WriteHTML(w, 403, standaloneMessageHTML("Identity mismatch", "Identity mismatch", "This email is already linked to a different sign-in identity. Ask an administrator to resolve the account.", "", ""))
		}
		return nil, "", false
	}
	if status == "suspended" {
		if isAPI {
			shared.WriteJSON(w, 403, map[string]string{"error": "account_suspended"})
		} else {
			shared.WriteHTML(w, 403, standaloneMessageHTML("Suspended", "Account suspended", "Your access to this vault has been suspended.", "", ""))
		}
		return nil, "", false
	}
	if status != "active" && status != "onboarding" {
		if isAPI {
			shared.WriteJSON(w, 403, map[string]string{"error": "account_inactive"})
		} else {
			shared.WriteHTML(w, 403, standaloneMessageHTML("Inactive", "Account inactive", "Your account is not active.", "", ""))
		}
		return nil, "", false
	}
	return identity, status, true
}

// requireHuman requires an active (onboarded) account.
func (a *App) requireHuman(w http.ResponseWriter, r *http.Request, isAPI bool) (*shared.Identity, bool) {
	identity, status, ok := a.currentHuman(w, r, isAPI)
	if !ok {
		return nil, false
	}
	if status != "active" {
		if isAPI {
			shared.WriteJSON(w, 403, map[string]any{
				"error":  "onboarding_required",
				"detail": "Finish onboarding and add at least one passkey before using the vault.",
			})
		} else {
			shared.WriteHTML(w, 403, standaloneMessageHTML("Onboarding", "Finish onboarding", "Add at least one passkey to activate your account.", "Continue", "/account/onboarding"))
		}
		return nil, false
	}
	return identity, true
}

// requireHumanAccount allows both onboarding and active accounts. Used for
// /api/me, onboarding, and passkey management routes.
func (a *App) requireHumanAccount(w http.ResponseWriter, r *http.Request) (*shared.Identity, bool) {
	identity, _, ok := a.currentHuman(w, r, true)
	if !ok {
		return nil, false
	}
	return identity, true
}

func (a *App) requireAdmin(w http.ResponseWriter, r *http.Request) (*shared.Identity, bool) {
	identity, ok := a.requireHuman(w, r, true)
	if !ok {
		return nil, false
	}
	if !auth.IsAdmin(identity, a.cfg.AuthConfig()) {
		shared.WriteJSON(w, 403, map[string]string{"error": "admin_required"})
		return nil, false
	}
	return identity, true
}

func (a *App) requireAdminMutation(w http.ResponseWriter, r *http.Request) (*shared.Identity, bool) {
	identity, ok := a.requireAdmin(w, r)
	if !ok {
		return nil, false
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		if !auth.IsFreshIdentity(identity, 15*time.Minute) {
			shared.WriteJSON(w, 403, map[string]any{
				"error":     "reauthentication_required",
				"detail":    "Re-authenticate through Access before making admin changes.",
				"reauthUrl": a.reauthURL(r, "/admin"),
			})
			return nil, false
		}
		if !a.checkCSRF(w, r) {
			return nil, false
		}
	}
	return identity, true
}

func (a *App) checkCSRF(w http.ResponseWriter, r *http.Request) bool {
	origin := a.requestOrigin(r)
	if err := auth.VerifyCSRF(r, origin, ""); err != nil {
		shared.WriteJSON(w, 403, map[string]string{"error": "forbidden", "detail": "Request origin or CSRF token did not match."})
		return false
	}
	return true
}

func (a *App) requireHumanMutation(w http.ResponseWriter, r *http.Request) (*shared.Identity, bool) {
	identity, ok := a.requireHuman(w, r, true)
	if !ok {
		return nil, false
	}
	if !a.checkCSRF(w, r) {
		return nil, false
	}
	return identity, true
}

// requireAccountMutation allows onboarding and active accounts with CSRF.
func (a *App) requireAccountMutation(w http.ResponseWriter, r *http.Request) (*shared.Identity, bool) {
	identity, ok := a.requireHumanAccount(w, r)
	if !ok {
		return nil, false
	}
	if !a.checkCSRF(w, r) {
		return nil, false
	}
	return identity, true
}

func standaloneMessageHTML(title, heading, message, actionLabel, actionHref string) string {
	action := ""
	if actionLabel != "" && actionHref != "" {
		action = `<a class="button primary" href="` + htmlEscape(actionHref) + `">` + htmlEscape(actionLabel) + `</a>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` +
		htmlEscape(title) + ` — Claimcheck</title><link rel="icon" href="/assets/icon.svg" type="image/svg+xml"><link rel="stylesheet" href="/assets/app.css"></head><body><main class="public-main"><section class="card card-accent"><div class="approve-header"><div><h1>` +
		htmlEscape(heading) + `</h1><p class="page-subtitle">` + htmlEscape(message) + `</p></div></div><div class="actions">` + action +
		`<a class="button ghost" href="/">Back home</a></div></section></main></body></html>`
}

func htmlEscape(value string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(value)
}

func queryInt(r *http.Request, name string, fallback int) int {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

func writeStoreError(w http.ResponseWriter, err error) {
	var se *store.Error
	if errors.As(err, &se) {
		shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		return
	}
	log.Printf("[vault] unexpected store error: %s", shared.SanitizeErrorMessage(err))
	shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
}

func (a *App) handleAssetDirect(w http.ResponseWriter, r *http.Request) {}

var _ = json.Marshal
