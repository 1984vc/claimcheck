package vault

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"claimcheck/internal/session"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

type sessionInit = session.InitInput

var loginPollBearerRe = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]{43})$`)

func cleanLabel(raw any) string {
	var b strings.Builder
	for _, r := range stringValue(raw) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > 100 {
		out = string(runes[:100])
	}
	if out == "" {
		return "agent"
	}
	return out
}

const loginCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// loginCode returns a glanceable 8-character confirmation code (XXXX-XXXX)
// shown by the agent and on the browser approval card. It is never placed in
// the login URL.
func loginCode() string {
	b := shared.RandomBytes(8)
	out := make([]byte, 0, 9)
	for i, v := range b {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, loginCodeAlphabet[int(v)%len(loginCodeAlphabet)])
	}
	return string(out)
}

func (a *App) verifyAgentToken(ctx context.Context, r *http.Request) (*store.VerifiedAgentToken, error) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	rawToken := ""
	if m := agentBearerRe.FindStringSubmatch(authHeader); m != nil {
		rawToken = m[1]
	} else {
		alt := strings.TrimSpace(r.Header.Get("X-Vault-Agent-Token"))
		if strings.HasPrefix(alt, "va_") {
			rawToken = alt
		}
	}
	if rawToken == "" {
		return nil, nil
	}
	return a.store.VerifyAgentToken(ctx, rawToken)
}

func (a *App) createAgentLogin(ctx context.Context, r *http.Request, publicBaseURL string) (int, any, map[string]string) {
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "login:ip:"+ip, 30, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	}
	data, ok := readBounded(r, 4096)
	if !ok {
		return 413, map[string]any{"error": "request_too_large"}, nil
	}
	input := map[string]any{}
	if strings.TrimSpace(string(data)) != "" {
		parsed, err := decodeJSONMap(data)
		if err != nil {
			return 400, map[string]any{"error": "invalid_json"}, nil
		}
		input = parsed
	}
	label := cleanLabel(input["label"])
	ttlDays := 30
	if rawTTL, exists := input["ttlDays"]; exists && rawTTL != nil {
		v, ok := parseNumberInt(rawTTL)
		if !ok || v < 1 || v > 90 {
			return 400, map[string]any{"error": "invalid_ttl_days", "detail": "ttlDays must be an integer between 1 and 90"}, nil
		}
		ttlDays = v
	}
	loginID := store.NewUUID()
	code := loginCode()
	pollToken := shared.RandomToken(32)
	now := time.Now().UnixMilli()
	expiresAt := now + 10*60*1000
	if err := a.store.CreateAgentLogin(ctx, loginID, label, ip, code, shared.SHA256Base64URL(pollToken), ttlDays, now, expiresAt); err != nil {
		log.Printf("[agent-login] create failed: %s", shared.SanitizeErrorMessage(err))
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	if shared.RandomBytes(1)[0] < 13 {
		a.store.PruneAgentLogins(ctx, now-24*60*60*1000)
	}
	base := strings.TrimRight(publicBaseURL, "/")
	return 201, map[string]any{
		"loginId":   loginID,
		"loginUrl":  base + "/account/login/" + loginID,
		"pollUrl":   base + "/v1/login/" + loginID,
		"pollToken": pollToken,
		"code":      code,
		"ttlDays":   ttlDays,
		"expiresAt": expiresAt,
	}, nil
}

func (a *App) pollAgentLogin(ctx context.Context, r *http.Request, loginID string) (int, any, map[string]string) {
	if !shared.UUIDRe.MatchString(loginID) {
		return 404, map[string]any{"error": "not_found"}, nil
	}
	match := loginPollBearerRe.FindStringSubmatch(strings.TrimSpace(r.Header.Get("Authorization")))
	if match == nil {
		return 401, map[string]any{"error": "invalid_poll_token"}, nil
	}
	pollToken := match[1]
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "login-poll:"+loginID+":"+ip, 90, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	}
	row, err := a.store.GetAgentLogin(ctx, loginID)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	if row == nil {
		return 410, map[string]any{"status": "expired"}, nil
	}
	if !shared.ConstantTimeEqualStrings(shared.SHA256Base64URL(pollToken), row.PollTokenHash) {
		return 410, map[string]any{"status": "expired"}, nil
	}
	now := time.Now().UnixMilli()
	if row.Status == "pending" {
		if now >= row.ExpiresAt {
			_ = a.store.MarkAgentLoginExpired(ctx, loginID, "pending")
			return 410, map[string]any{"status": "expired"}, nil
		}
		return 202, map[string]any{"status": "pending", "expiresAt": row.ExpiresAt}, nil
	}
	if row.Status == "denied" {
		return 403, map[string]any{"status": "denied"}, nil
	}
	if row.Status == "delivered" {
		return 410, map[string]any{"status": "delivered"}, nil
	}
	if row.Status != "approved" || row.UserID == nil {
		return 410, map[string]any{"status": "expired"}, nil
	}
	if row.DeliveryExpiresAt != nil && now >= *row.DeliveryExpiresAt {
		_ = a.store.MarkAgentLoginExpired(ctx, loginID, "approved")
		return 410, map[string]any{"status": "expired"}, nil
	}
	claimed, token, tokenID, tokenExpiresAt, delivered, err := a.store.ClaimAgentLoginDelivery(ctx, loginID)
	if err != nil {
		log.Printf("[agent-login] poll failed login=%s error=%s", loginID, shared.SanitizeErrorMessage(err))
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	if delivered && claimed != nil {
		return 200, map[string]any{
			"status":    "approved",
			"token":     token,
			"tokenId":   tokenID,
			"label":     claimed.Label,
			"expiresAt": tokenExpiresAt,
		}, nil
	}
	if claimed == nil {
		return 410, map[string]any{"status": "expired"}, nil
	}
	switch claimed.Status {
	case "expired":
		return 410, map[string]any{"status": "expired"}, nil
	case "denied":
		return 403, map[string]any{"status": "denied"}, nil
	case "delivered":
		return 410, map[string]any{"status": "delivered"}, nil
	default:
		if claimed.DeliveredAt != nil {
			return 410, map[string]any{"status": "delivered"}, nil
		}
		return 410, map[string]any{"status": "expired"}, nil
	}
}

var errNotObject = errors.New("not an object")

func (a *App) whoami(ctx context.Context, r *http.Request) (int, any, map[string]string) {
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "whoami:ip:"+ip, 120, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	}
	vaultURL, _ := a.cfg.PublicURLs(r)
	vaultURL = strings.TrimRight(vaultURL, "/")
	agent, err := a.verifyAgentToken(ctx, r)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	if agent == nil {
		return 401, map[string]any{
			"authenticated": false, "valid": false, "error": "authentication_required",
			"message": "No valid agent catalog token was supplied. Start a login and poll for a 30-day va_... token.",
			"howToLogin": map[string]string{
				"1_start":   fmt.Sprintf(`POST %s/v1/login with {"label":"my-agent"} (optional ttlDays 1-90, default 30)`, vaultURL),
				"2_approve": "Show the returned loginUrl to the human. They sign in via Cloudflare Access and click Authorize.",
				"3_poll":    fmt.Sprintf(`GET %s/v1/login/<loginId> with Authorization: Bearer <pollToken> until HTTP 200 returns your 30-day va_... catalog token.`, vaultURL),
				"4_whoami":  fmt.Sprintf(`GET %s/v1/whoami with Authorization: Bearer <va_...>`, vaultURL),
			},
			"guide": vaultURL + "/",
		}, map[string]string{"WWW-Authenticate": `Bearer realm="claimcheck-catalog"`}
	}
	token := map[string]any{
		"id": agent.TokenID, "label": agent.Label, "scopes": []string{"catalog"},
		"createdAt": agent.CreatedAt, "expiresAt": agent.ExpiresAt,
	}
	if agent.LastUsedAt != nil {
		token["lastUsedAt"] = *agent.LastUsedAt
	}
	return 200, map[string]any{
		"service": "claimcheck", "authenticated": true, "valid": true,
		"account":      map[string]any{"email": agent.Email},
		"token":        token,
		"catalogScope": "permitted connections and capabilities for this account",
		"guide":        vaultURL + "/",
		"catalog":      vaultURL + "/v1/catalog",
	}, nil
}

func (a *App) catalogResponse(ctx context.Context, r *http.Request) (int, any, map[string]string) {
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "catalog:ip:"+ip, 120, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	}
	vaultURL, _ := a.cfg.PublicURLs(r)
	vaultURL = strings.TrimRight(vaultURL, "/")
	agent, err := a.verifyAgentToken(ctx, r)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	if agent == nil {
		return 401, map[string]any{
			"authenticated": false, "error": "authentication_required",
			"message": "Sign in first to list available credentials. Unauthenticated access to /v1/catalog is disabled.",
			"howToLogin": map[string]string{
				"1_start":   fmt.Sprintf(`POST %s/v1/login with {"label":"my-agent"} (optional ttlDays 1-90, default 30)`, vaultURL),
				"2_approve": "Show the returned loginUrl to the human. They sign in via Cloudflare Access and click Authorize.",
				"3_poll":    fmt.Sprintf(`GET %s/v1/login/<loginId> with Authorization: Bearer <pollToken> until HTTP 200 returns your 30-day va_... catalog token.`, vaultURL),
				"4_whoami":  fmt.Sprintf(`GET %s/v1/whoami with Authorization: Bearer <va_...>`, vaultURL),
				"5_catalog": fmt.Sprintf(`GET %s/v1/catalog with Authorization: Bearer <va_...>`, vaultURL),
			},
			"guide": vaultURL + "/",
		}, map[string]string{"WWW-Authenticate": `Bearer realm="claimcheck-catalog"`}
	}
	serviceFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	if serviceFilter == "" {
		serviceFilter = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("for")))
	}
	allowed, err := a.store.EffectivePermissions(ctx, agent.UserID)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	all, err := a.catalogForEnv(ctx)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	permitted := []shared.CatalogConnection{}
	for _, entry := range all {
		caps := shared.CapabilityMap{}
		for name, info := range entry.Capabilities {
			if allowed[entry.ID+":"+name] {
				caps[name] = info
			}
		}
		if len(caps) > 0 {
			entry.Capabilities = caps
			permitted = append(permitted, entry)
		}
	}
	connections := []shared.CatalogConnection{}
	if serviceFilter == "" {
		connections = permitted
	} else {
		for _, entry := range permitted {
			if entry.Service == serviceFilter {
				connections = append(connections, entry)
			}
		}
	}
	relaysByID := map[string]shared.RelayInfo{}
	for _, entry := range connections {
		for _, relay := range entry.Relays {
			relaysByID[relay.ID] = relay
		}
	}
	relays := make([]shared.RelayInfo, 0, len(relaysByID))
	for _, relay := range relaysByID {
		relays = append(relays, relay)
	}
	sortRelayInfos(relays)
	noPermitted := len(permitted) == 0
	serviceMiss := serviceFilter != "" && len(permitted) > 0 && len(connections) == 0
	var emptyReason any
	var emptyMessage any
	if noPermitted {
		emptyReason = "no_permitted_connections"
		emptyMessage = fmt.Sprintf("No connections are permitted for this account yet. Ask a human admin to add a connection and grant your account access at %s/admin.", vaultURL)
	} else if serviceMiss {
		emptyReason = "no_service_match"
		emptyMessage = fmt.Sprintf(`No permitted connection matches service "%s". Ask a human admin to add it and grant your account access at %s/admin.`, serviceFilter, vaultURL)
	}
	listGuidance := "Pick a connection whose service matches the target; note its id, capabilities, basePath, and relays[] (choose one of its relay URLs for requests). If relays[] is empty, ask an admin to assign an active relay to that connection."
	if noPermitted {
		listGuidance = fmt.Sprintf("No connections are permitted for this account yet. Ask a human admin to add a connection and grant your account access at %s/admin.", vaultURL)
	} else if serviceMiss {
		listGuidance = fmt.Sprintf(`No permitted connection matches service "%s". Ask a human admin to add it and grant your account access at %s/admin.`, serviceFilter, vaultURL)
	}
	var filter any
	if serviceFilter != "" {
		filter = serviceFilter
	}
	return 200, map[string]any{
		"service": "claimcheck", "authenticated": true,
		"account":      map[string]any{"email": agent.Email},
		"catalogScope": "permitted connections and capabilities for this account",
		"user":         agent.Email,
		"description":  "Human-approved credential broker for agents. Connections below are filtered to what your account is permitted to approve and use; each connection lists the active relays allowed to relay it. Send a request for the credential(s) you want, have a human approve it in a browser, wait/poll for a short-lived vs_... session token, then call an allowed relay with that token.",
		"guide":        vaultURL + "/",
		"llmsTxt":      vaultURL + "/llms.txt",
		"guideJson":    vaultURL + "/v1",
		"relays":       relays,
		"howTo": map[string]string{
			"1_login_and_list": fmt.Sprintf("Authenticated as %s. Read connections[] here for the credentials you are permitted to use and each connection's relays[] for the relay name and URL to call. %s", agent.Email, listGuidance),
			"2_request":        fmt.Sprintf(`Send a request for the credential(s) you want to use: POST %s/v1/requests with Authorization: Bearer <va_...> and {"reason":"...","label":"...","items":[{"connection":"<id>","capability":"<capability>"}]}`, vaultURL),
			"3_approve":        "Show the returned approveUrl to the human. They approve in a browser (Cloudflare Access + passkey). Agents cannot approve their own request.",
			"4_poll":           fmt.Sprintf(`GET %s/v1/requests/<requestId>?wait=55 with Authorization: Bearer <pollToken> (or connect to wsUrl) until HTTP 200 returns the one-time token.`, vaultURL),
			"5_use":            "Use a relay listed in the connection's relays[] (name and URL): curl -H 'X-Vault-Session: <token>' <relay.url>/v1/http/<connection>/<path>. The relay secret is held only by the relay; the relay redeems your session token for a one-request signed plan.",
			"6_revoke":         fmt.Sprintf(`POST %s/v1/revoke with {"token":"<token>"}`, vaultURL),
			"fullGuide":        vaultURL + "/",
		},
		"filter":      filter,
		"connections": connections,
		"empty":       len(connections) == 0,
		"emptyReason": emptyReason,
		"message":     emptyMessage,
	}, nil
}

func sortRelayInfos(relays []shared.RelayInfo) {
	for i := 1; i < len(relays); i++ {
		for j := i; j > 0 && strings.ToLower(relays[j].Name) < strings.ToLower(relays[j-1].Name); j-- {
			relays[j], relays[j-1] = relays[j-1], relays[j]
		}
	}
}
