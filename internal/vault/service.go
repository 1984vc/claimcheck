package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strings"
	"time"

	"claimcheck/internal/crypto"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

func parseCapabilities(raw string) shared.CapabilityMap {
	out := shared.CapabilityMap{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return shared.CapabilityMap{}
	}
	return out
}

func connectionCapabilities(kind, raw string) shared.CapabilityMap {
	if kind == "postgres" {
		return shared.PostgresCapabilities()
	}
	return parseCapabilities(raw)
}

func catalogEntry(row *store.ActiveConnection) shared.CatalogConnection {
	return shared.CatalogConnection{
		ID:                row.ID,
		Name:              row.Name,
		Description:       row.Description,
		Service:           row.Service,
		Kind:              row.Kind,
		Version:           row.Version,
		Capabilities:      connectionCapabilities(row.Kind, row.Capabilities),
		MaxTtlSeconds:     row.MaxTtlSeconds,
		DefaultTtlSeconds: row.DefaultTtlSeconds,
		RequirePasskey:    row.RequirePasskey != 0,
		Relays:            []shared.RelayInfo{},
	}
}

func (a *App) catalogWithRelays(ctx context.Context, entries []shared.CatalogConnection) ([]shared.CatalogConnection, error) {
	byConn, err := a.store.ActiveRelaysByConnection(ctx)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if relays := byConn[entries[i].ID]; relays != nil {
			entries[i].Relays = relays
		} else {
			entries[i].Relays = []shared.RelayInfo{}
		}
	}
	return entries, nil
}

func (a *App) catalog(ctx context.Context) ([]shared.CatalogConnection, error) {
	rows, err := a.store.ListActiveConnections(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]shared.CatalogConnection, 0, len(rows))
	for i := range rows {
		entries = append(entries, catalogEntry(&rows[i]))
	}
	return a.catalogWithRelays(ctx, entries)
}

func (a *App) catalogForEnv(ctx context.Context) ([]shared.CatalogConnection, error) {
	rows, err := a.store.ListActiveConnections(ctx)
	if err != nil {
		return nil, err
	}
	blocked := a.cfg.BlockedHosts()
	entries := make([]shared.CatalogConnection, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		entry := catalogEntry(row)
		if a.keyring != nil && row.Kind == "http" {
			body, err := a.keyring.DecryptRecord(row.Envelope, row.ID, row.Version, row.Service, row.Kind, blocked)
			if err == nil {
				entry.BasePath = body.BasePath
			} else {
				log.Printf("[catalog] could not read path hint connection=%s error=%s", row.ID, shared.SanitizeErrorMessage(err))
			}
		}
		entries = append(entries, entry)
	}
	return a.catalogWithRelays(ctx, entries)
}

func parseSessionToken(token string) (sessionID string, secret string, ok bool) {
	m := shared.SessionTokenRe.FindStringSubmatch(strings.TrimSpace(token))
	if m == nil {
		return "", "", false
	}
	if !shared.UUIDRe.MatchString(m[1]) {
		return "", "", false
	}
	return m[1], m[2], true
}

func deny(reason string) *shared.AuthorizeResult {
	return &shared.AuthorizeResult{Allow: false, Reason: reason}
}

func (a *App) authorizeRequest(ctx context.Context, input shared.AuthorizeInput, relayID string) *shared.AuthorizeResult {
	activeSecrets := []string{}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[authorize] panic recovered: %v", r)
		}
	}()
	mode := "http"
	if input.Mode == "sql" {
		mode = "sql"
	} else if input.Mode == "tunnel" {
		mode = "tunnel"
	}
	method := strings.ToUpper(input.Method)
	allowedMethod := false
	for _, m := range shared.AllowedMethods {
		if m == method {
			allowedMethod = true
			break
		}
	}
	if !allowedMethod {
		return deny("method_not_allowed")
	}
	connectionID := strings.TrimSpace(input.Connection)
	if !shared.ConnectionIDRe.MatchString(connectionID) {
		return deny("invalid_connection")
	}
	relativePath, err := shared.ValidateRelativePath(defaultString(input.RawPath, "/"))
	if err != nil {
		return deny("invalid_path")
	}
	rawQuery, err := shared.ValidateRawQuery(input.RawQuery)
	if err != nil {
		return deny("invalid_path")
	}
	kill, err := a.store.IsKillSwitchOn(ctx)
	if err != nil {
		log.Printf("[authorize] kill switch read failed: %s", shared.SanitizeErrorMessage(err))
		return deny("internal_error")
	}
	if kill {
		return deny("kill_switch")
	}
	sessionID, secret, ok := parseSessionToken(input.SessionToken)
	if !ok {
		return deny("invalid_session")
	}
	activeSecrets = append(activeSecrets, input.SessionToken)
	check, err := a.sessions.CheckSession(ctx, sessionID, shared.SHA256Base64URL(secret))
	if err != nil {
		log.Printf("[authorize] session check failed: %s", shared.SanitizeErrorMessage(err, activeSecrets...))
		return deny("internal_error")
	}
	if !check.Valid || check.User == nil {
		reason := check.Reason
		if reason == "" {
			reason = "invalid_session"
		}
		return deny(reason)
	}
	var grant *shared.Grant
	for i := range check.Grants {
		if check.Grants[i].ConnectionID == connectionID {
			grant = &check.Grants[i]
			break
		}
	}
	if grant == nil {
		return deny("not_granted")
	}
	status, err := a.store.GetUserStatus(ctx, check.User.Sub)
	if err != nil {
		return deny("internal_error")
	}
	if status != "active" {
		return deny("user_suspended")
	}
	permitted, err := a.store.HasPermission(ctx, check.User.Sub, connectionID, grant.Capability)
	if err != nil {
		return deny("internal_error")
	}
	if !permitted {
		return deny("not_permitted")
	}
	if relayID != "" {
		relayAllowed, err := a.store.RelayAllowsConnection(ctx, relayID, connectionID)
		if err != nil {
			return deny("internal_error")
		}
		if !relayAllowed {
			return deny("relay_not_allowed")
		}
	}
	versionRow, err := a.store.GetVersionForAuth(ctx, connectionID, grant.Version)
	if err != nil {
		log.Printf("[authorize] version load failed: %s", shared.SanitizeErrorMessage(err, activeSecrets...))
		return deny("internal_error")
	}
	if versionRow == nil || versionRow.VersionStatus != "active" || versionRow.ConnectionStatus != "active" {
		return deny("connection_revoked")
	}
	if a.keyring == nil {
		return deny("record_integrity")
	}
	sealed, err := a.keyring.DecryptRecord(versionRow.Envelope, connectionID, versionRow.Version, versionRow.Service, versionRow.Kind, a.cfg.BlockedHosts())
	if err != nil {
		log.Printf("[authorize] sealed record failed validation connection=%s version=%d error=%s", connectionID, versionRow.Version, shared.SanitizeErrorMessage(err, activeSecrets...))
		return deny("record_integrity")
	}
	metadataCaps := connectionCapabilities(versionRow.Kind, versionRow.Capabilities)
	if !shared.CapabilitiesEqual(metadataCaps, sealed.Capabilities) ||
		(versionRow.RequirePasskey != 0) != sealed.RequirePasskey ||
		versionRow.MaxTtlSeconds != sealed.MaxTtlSeconds {
		log.Printf("[authorize] sealed record does not match metadata connection=%s", connectionID)
		return deny("record_integrity")
	}
	capability, hasCapability := sealed.Capabilities[grant.Capability]
	if !hasCapability {
		return deny("capability_not_granted")
	}
	methodAllowed := false
	for _, m := range capability.Methods {
		if m == method {
			methodAllowed = true
			break
		}
	}
	if !methodAllowed {
		return deny("method_not_allowed")
	}
	if mode == "sql" || mode == "tunnel" {
		if sealed.Kind != "postgres" {
			return deny("kind_mismatch")
		}
		activeSecrets = append(activeSecrets, sealed.Password)
		expiresAt := grant.ExpiresAt
		plan := shared.SQLPlan{
			Kind: "postgres", ConnectionID: connectionID,
			Host: sealed.Host, Port: sealed.Port, Database: sealed.Database,
			User: sealed.User, Password: sealed.Password, SSLMode: sealed.SSLMode,
			MaxBodyBytes: sealed.MaxBodyBytes, TimeoutMs: sealed.TimeoutMs, ExpiresAt: &expiresAt,
		}
		rawPlan, _ := json.Marshal(plan)
		return &shared.AuthorizeResult{Allow: true, Plan: rawPlan}
	}
	if sealed.Kind != "http" {
		return deny("kind_mismatch")
	}
	targetURL, err := shared.BuildTargetURL(sealed.Origin, sealed.BasePath, relativePath, rawQuery)
	if err != nil {
		return deny("invalid_path")
	}
	parsedTarget, err := urlParse(targetURL)
	if err != nil || parsedTarget.origin != sealed.Origin || !strings.HasPrefix(parsedTarget.path, sealed.BasePath) {
		return deny("forbidden_target")
	}
	headerValue := sealed.InjectionHeaderValue()
	activeSecrets = append(activeSecrets, sealed.Injection.Secret, headerValue)
	if sealed.Injection == nil || !shared.HeaderNameRe.MatchString(sealed.Injection.Header) || strings.ContainsAny(headerValue, "\r\n") {
		return deny("record_integrity")
	}
	plan := shared.HTTPPlan{
		Kind: "http", ConnectionID: connectionID, URL: targetURL, Method: method,
		Headers:               map[string]string{sealed.Injection.Header: headerValue},
		AllowedRequestHeaders: sealed.AllowedRequestHeaders, MaxBodyBytes: sealed.MaxBodyBytes, TimeoutMs: 15000,
	}
	rawPlan, _ := json.Marshal(plan)
	return &shared.AuthorizeResult{Allow: true, Plan: rawPlan}
}

type parsedTargetURL struct {
	origin string
	path   string
}

func urlParse(raw string) (*parsedTargetURL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &parsedTargetURL{origin: u.Scheme + "://" + u.Host, path: u.EscapedPath()}, nil
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func (a *App) currentPublicKey() (map[string]string, error) {
	if a.keyring == nil {
		return nil, errors.New("vault key not configured")
	}
	kid, publicKey := a.keyring.CurrentPublicKey()
	return map[string]string{"kid": kid, "publicKey": publicKey}, nil
}

func sortedKeys(m shared.CapabilityMap) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var _ = fmt.Sprintf
var _ = time.Now
var _ = crypto.IsEnvelopeError
