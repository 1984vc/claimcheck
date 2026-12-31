package vault

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"claimcheck/internal/auth"
	"claimcheck/internal/crypto"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
	"claimcheck/internal/version"
)

func actorOf(identity *shared.Identity) store.IdentityLike {
	return store.IdentityLike{Sub: identity.Sub, Email: identity.Email, Name: identity.Name}
}

func readJSONBody(r *http.Request, maxBytes int64) (map[string]any, int, string) {
	data, ok := readBounded(r, maxBytes)
	if !ok {
		return nil, 413, "request_too_large"
	}
	if strings.TrimSpace(string(data)) == "" {
		return map[string]any{}, 0, ""
	}
	m, err := decodeJSONMap(data)
	if err != nil {
		return nil, 400, "invalid_json"
	}
	return m, 0, ""
}

func stringList(raw any) []string {
	out := []string{}
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, v...)
	case string:
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (a *App) handleAPIMe(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanAccount(w, r)
	if !ok {
		return
	}
	state, err := a.store.GetAccountState(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if state == nil {
		shared.WriteJSON(w, 403, map[string]string{"error": "not_invited"})
		return
	}
	origin := a.requestOrigin(r)
	csrf := auth.EnsureCSRF(r, w, strings.HasPrefix(origin, "https://"))
	vaultURL, relayURL := a.publicURLs(r)
	reauthURL := a.reauthURL(r, "/admin")
	if next := safeLocalReturnPath(r.URL.Query().Get("next")); next != "" {
		reauthURL = a.reauthURLForPath(r, next)
	}
	shared.WriteJSON(w, 200, map[string]any{
		"identity":               identity,
		"status":                 state.Status,
		"onboarding":             state.Status != "active",
		"passkeyCount":           state.PasskeyCount,
		"passkeyStepUpExpiresAt": a.passkeyStepUpExpiresAt(state, time.Now().UnixMilli()),
		"admin":                  auth.IsAdmin(identity, a.cfg.AuthConfig()) && state.Status == "active",
		"csrf":                   csrf,
		"logoutUrl":              auth.LogoutURL(a.cfg.AuthConfig(), origin, origin+"/"),
		"reauthRequired":         !auth.IsFreshIdentity(identity, 15*time.Minute),
		"reauthUrl":              reauthURL,
		"accessConfigured":       auth.IsAccessConfigured(a.cfg.AuthConfig()),
		"version":                version.Version,
		"vaultUrl":               strings.TrimRight(vaultURL, "/"),
		"relayUrl":               strings.TrimRight(relayURL, "/"),
		"webAuthn":               map[string]any{"rpId": a.webAuthn.RPID, "origin": a.webAuthn.Origin, "ready": a.webReady},
	})
}

func (a *App) handleAdminConnections(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	connections, err := a.store.ListConnections(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	kill, err := a.store.IsKillSwitchOn(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{
		"connections":      connections,
		"killSwitch":       kill,
		"accessConfigured": auth.IsAccessConfigured(a.cfg.AuthConfig()),
	})
}

func (a *App) handleAdminKillSwitch(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 4096)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	on := stringValue(input["state"]) == "on"
	if err := a.store.SetKillSwitch(r.Context(), actorOf(identity), on); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true, "killSwitch": on})
}

func (a *App) handleAdminSealKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	key, err := a.currentPublicKey()
	if err != nil {
		shared.WriteJSON(w, 503, map[string]string{"error": "vault_key_not_configured"})
		return
	}
	shared.WriteJSON(w, 200, key)
}

func (a *App) handleAdminCreateConnection(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 131072)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	conn, err := a.createConnection(r.Context(), actorOf(identity), input)
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			log.Printf("[admin] create connection failed: %s", shared.SanitizeErrorMessage(err))
			shared.WriteJSON(w, 503, map[string]string{"error": "could_not_create_connection"})
		}
		return
	}
	shared.WriteJSON(w, 201, map[string]any{"ok": true, "connectionId": conn.ID})
}

func (a *App) handleAdminRotateConnection(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !shared.ConnectionIDRe.MatchString(id) {
		shared.WriteJSON(w, 400, map[string]string{"error": "invalid_connection_id"})
		return
	}
	input, status, code := readJSONBody(r, 131072)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	_, version, err := a.rotateConnection(r.Context(), actorOf(identity), id, input)
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			log.Printf("[admin] rotate connection failed: %s", shared.SanitizeErrorMessage(err))
			shared.WriteJSON(w, 503, map[string]string{"error": "could_not_rotate_connection"})
		}
		return
	}
	shared.WriteJSON(w, 201, map[string]any{"ok": true, "connectionId": id, "version": version.Version})
}

func extractKid(envelope string) string {
	env, err := crypto.ParseEnvelope(envelope)
	if err != nil {
		return "unknown"
	}
	return env.Kid
}

func (a *App) handleAdminConnectionDetail(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	connection, err := a.store.GetConnection(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if connection == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	versions, err := a.store.ListVersions(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	currentVersion, err := a.store.GetVersion(r.Context(), id, connection.CurrentVersion)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	requirePasskey := false
	if currentVersion != nil && currentVersion.RequirePasskey != 0 {
		requirePasskey = true
	}
	var rotateSettings map[string]any
	if currentVersion != nil && a.keyring != nil {
		if body, err := a.keyring.DecryptRecord(currentVersion.Envelope, id, currentVersion.Version, connection.Service, connection.Kind, a.cfg.BlockedHosts()); err == nil && body != nil {
			rotateSettings = map[string]any{
				"kind": body.Kind, "service": body.Service,
				"maxTtlSeconds": body.MaxTtlSeconds, "defaultTtlSeconds": body.DefaultTtlSeconds,
				"maxBodyBytes": body.MaxBodyBytes, "requirePasskey": body.RequirePasskey,
				"capabilities": body.Capabilities, "allowedRequestHeaders": body.AllowedRequestHeaders,
			}
			if body.Kind == "postgres" {
				rotateSettings["host"] = body.Host
				rotateSettings["port"] = body.Port
				rotateSettings["database"] = body.Database
				rotateSettings["user"] = body.User
				rotateSettings["sslMode"] = body.SSLMode
				rotateSettings["timeoutMs"] = body.TimeoutMs
			} else {
				rotateSettings["origin"] = body.Origin
				rotateSettings["basePath"] = body.BasePath
				if body.Injection != nil {
					rotateSettings["credentialHeader"] = body.Injection.Header
					rotateSettings["credentialScheme"] = body.Injection.Scheme
				}
			}
		}
	}
	permissions, err := a.store.ListPermissions(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	relays, err := a.store.ListRelays(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	assigned, err := a.store.ListConnectionRelayIds(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	versionList := make([]map[string]any, 0, len(versions))
	for _, v := range versions {
		versionList = append(versionList, map[string]any{
			"version": v.Version, "status": v.Status, "createdAt": v.CreatedAt,
			"createdBy": v.CreatedBy, "kid": extractKid(v.Envelope),
		})
	}
	relayList := make([]map[string]any, 0, len(relays))
	for _, relay := range relays {
		relayList = append(relayList, map[string]any{"id": relay.ID, "name": relay.Name, "url": relay.URL, "status": relay.Status})
	}
	shared.WriteJSON(w, 200, map[string]any{
		"connection": map[string]any{
			"id": connection.ID, "name": connection.Name, "description": connection.Description,
			"service": connection.Service, "kind": connection.Kind, "status": connection.Status,
			"currentVersion": connection.CurrentVersion, "requirePasskey": requirePasskey,
		},
		"settings":         rotateSettings,
		"versions":         versionList,
		"permissions":      permissions,
		"relays":           relayList,
		"assignedRelayIds": assigned,
	})
}

func (a *App) handleAdminRevokeConnection(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	if err := a.revokeConnection(r.Context(), actorOf(identity), r.PathValue("id")); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminRevokeVersion(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	version, ok := parseNumberInt(r.PathValue("version"))
	if !ok || version < 1 {
		shared.WriteJSON(w, 400, map[string]string{"error": "Invalid version."})
		return
	}
	if _, err := a.revokeVersion(r.Context(), actorOf(identity), r.PathValue("id"), version); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminConnectionRelays(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 65536)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	relayIDs := stringList(input["relayIds"])
	if _, exists := input["relayIds"]; !exists {
		relayIDs = stringList(input["relay"])
	}
	assigned, err := a.updateConnectionRelays(r.Context(), actorOf(identity), r.PathValue("id"), relayIDs)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true, "assignedRelayIds": assigned})
}

func relayConnectionsData(conns []store.ConnectionRow) []map[string]any {
	out := make([]map[string]any, 0, len(conns))
	for _, c := range conns {
		out = append(out, map[string]any{"id": c.ID, "name": c.Name, "service": c.Service, "kind": c.Kind, "status": c.Status})
	}
	return out
}

func (a *App) relayPageData(r *http.Request) (map[string]any, error) {
	relays, err := a.store.ListRelays(r.Context())
	if err != nil {
		return nil, err
	}
	connections, err := a.store.ListConnections(r.Context())
	if err != nil {
		return nil, err
	}
	assignments, err := a.store.ListRelayConnectionMap(r.Context())
	if err != nil {
		return nil, err
	}
	relayList := make([]map[string]any, 0, len(relays))
	for _, relay := range relays {
		connIDs := assignments[relay.ID]
		if connIDs == nil {
			connIDs = []string{}
		}
		relayList = append(relayList, map[string]any{
			"id": relay.ID, "name": relay.Name, "url": relay.URL, "status": relay.Status,
			"createdAt": relay.CreatedAt, "createdBy": relay.CreatedBy,
			"lastUsedAt": relay.LastUsedAt, "revokedAt": relay.RevokedAt,
			"connectionIds": connIDs,
		})
	}
	return map[string]any{"relays": relayList, "connections": relayConnectionsData(connections)}, nil
}

func (a *App) handleAdminRelays(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	data, err := a.relayPageData(r)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, data)
}

func (a *App) handleAdminCreateRelay(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 65536)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	created, err := a.createRelay(r.Context(), actorOf(identity), input, stringList(input["connectionIds"]))
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			log.Printf("[relays] create failed: %s", shared.SanitizeErrorMessage(err))
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not create the relay."})
		}
		return
	}
	shared.WriteJSON(w, 201, map[string]any{"ok": true, "created": map[string]any{
		"id": created.ID, "name": created.Name, "url": created.URL, "token": created.Token,
		"createdAt": created.CreatedAt, "rotated": false,
	}})
}

func relayRowMap(relay *store.RelayRow) map[string]any {
	return map[string]any{
		"id": relay.ID, "name": relay.Name, "url": relay.URL, "status": relay.Status,
		"createdAt": relay.CreatedAt, "createdBy": relay.CreatedBy,
		"lastUsedAt": relay.LastUsedAt, "revokedAt": relay.RevokedAt,
	}
}

func (a *App) handleAdminRelayDetail(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	id := strings.ToLower(r.PathValue("id"))
	if !shared.UUIDRe.MatchString(id) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	relay, err := a.store.GetRelay(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if relay == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	connections, err := a.store.ListConnections(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	assigned, err := a.store.ListRelayConnectionIds(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{
		"relay": relayRowMap(relay), "connections": relayConnectionsData(connections),
		"assignedConnectionIds": assigned,
	})
}

func (a *App) handleAdminUpdateRelay(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 65536)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	if err := a.updateRelay(r.Context(), actorOf(identity), r.PathValue("id"), input, stringList(input["connectionIds"])); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			log.Printf("[relays] update failed: %s", shared.SanitizeErrorMessage(err))
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not update the relay."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true, "id": strings.ToLower(r.PathValue("id"))})
}

func (a *App) handleAdminRotateRelay(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	rotated, err := a.rotateRelay(r.Context(), actorOf(identity), r.PathValue("id"))
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			log.Printf("[relays] rotate failed: %s", shared.SanitizeErrorMessage(err))
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not rotate the relay secret."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true, "created": map[string]any{
		"id": rotated.ID, "name": rotated.Name, "url": rotated.URL, "token": rotated.Token,
		"createdAt": rotated.CreatedAt, "rotated": true,
	}})
}

func (a *App) handleAdminRevokeRelay(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	if err := a.revokeRelay(r.Context(), actorOf(identity), r.PathValue("id")); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			log.Printf("[relays] revoke failed: %s", shared.SanitizeErrorMessage(err))
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not revoke the relay."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminAccess(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	ctx := r.Context()
	users, err := a.store.ListUsers(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	groups, err := a.store.ListGroups(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	members, err := a.store.ListGroupMembers(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	permissions, err := a.store.ListPermissionsDetailed(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	connections, err := a.store.ListAccessConnections(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	passkeyCounts, err := a.store.PasskeyCountsByUser(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	relays, err := a.store.ListRelays(ctx)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	groupList := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		memberList := []map[string]any{}
		for _, m := range members {
			if m.GroupID == g.ID {
				memberList = append(memberList, map[string]any{"id": m.UserID, "email": m.Email})
			}
		}
		groupList = append(groupList, map[string]any{
			"id": g.ID, "name": g.Name, "description": g.Description, "members": memberList,
		})
	}
	userList := make([]map[string]any, 0, len(users))
	for _, u := range users {
		userGroups := []string{}
		for _, g := range groups {
			for _, m := range members {
				if m.GroupID == g.ID && m.UserID == u.ID {
					userGroups = append(userGroups, g.Name)
					break
				}
			}
		}
		effMap, err := a.store.EffectivePermissions(ctx, u.ID)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		eff := make([]string, 0, len(effMap))
		for k := range effMap {
			eff = append(eff, k)
		}
		sort.Strings(eff)
		userList = append(userList, map[string]any{
			"id": u.ID, "email": u.Email, "name": u.Name, "status": u.Status,
			"lastLoginAt": u.LastLoginAt,
			"groups":      userGroups, "effective": eff, "passkeyCount": passkeyCounts[u.ID],
		})
	}
	permList := make([]map[string]any, 0, len(permissions))
	for _, p := range permissions {
		permList = append(permList, map[string]any{
			"id": p.ID, "subject_type": p.SubjectType, "subject_label": p.SubjectLabel,
			"connection_id": p.ConnectionID, "capability": p.Capability,
		})
	}
	connList := make([]map[string]any, 0, len(connections))
	for _, c := range connections {
		caps := connectionCapabilities(c.Kind, c.Capabilities)
		connList = append(connList, map[string]any{
			"id": c.ID, "name": c.Name, "capabilities": caps,
		})
	}
	relayList := []map[string]any{}
	for _, relay := range relays {
		if relay.Status == "active" {
			relayList = append(relayList, map[string]any{"id": relay.ID, "name": relay.Name, "url": relay.URL})
		}
	}
	shared.WriteJSON(w, 200, map[string]any{
		"users": userList, "groups": groupList, "permissions": permList,
		"connections": connList, "relays": relayList,
	})
}

var (
	groupNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _-]{1,60}$`)
	simpleEmail = regexp.MustCompile(`^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)
)

func (a *App) handleAdminInviteUser(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 4096)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	email := strings.ToLower(strings.TrimSpace(stringValue(input["email"])))
	if len(email) > 254 || !simpleEmail.MatchString(email) {
		shared.WriteJSON(w, 400, map[string]string{"error": "Enter a valid email address."})
		return
	}
	name := cleanField(input["name"], 100)
	if utf8.RuneCountInString(name) > 100 {
		shared.WriteJSON(w, 400, map[string]string{"error": "Name must be at most 100 characters."})
		return
	}
	id, err := a.store.InviteUser(r.Context(), actorOf(identity), email, name)
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not invite the user."})
		}
		return
	}
	shared.WriteJSON(w, 201, map[string]any{"ok": true, "id": id, "email": email, "name": name, "status": "invited"})
}

func (a *App) handleAdminCancelInvite(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	if err := a.store.CancelInvite(r.Context(), actorOf(identity), r.PathValue("id")); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not cancel the invitation."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 16384)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	name := strings.TrimSpace(stringValue(input["name"]))
	description := strings.TrimSpace(stringValue(input["description"]))
	if utf8.RuneCountInString(description) > 200 {
		description = string([]rune(description)[:200])
	}
	if !groupNameRe.MatchString(name) {
		shared.WriteJSON(w, 400, map[string]string{"error": "Group name must be 2-61 letters, digits, spaces, underscores, or hyphens."})
		return
	}
	id, err := a.store.CreateGroup(r.Context(), actorOf(identity), name, description)
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 409, map[string]string{"error": "A group with that name already exists."})
		}
		return
	}
	shared.WriteJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (a *App) handleAdminAddGroupMember(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 16384)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	email := strings.ToLower(strings.TrimSpace(stringValue(input["email"])))
	if err := a.store.AddGroupMember(r.Context(), actorOf(identity), r.PathValue("id"), email); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not add the group member."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	if err := a.store.RemoveGroupMember(r.Context(), actorOf(identity), r.PathValue("id"), r.PathValue("userId")); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not remove the group member."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminGrantAccess(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 32768)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	subject := stringValue(input["subject"])
	resource := stringValue(input["resource"])
	subjectColon := strings.IndexByte(subject, ':')
	resourceColon := strings.IndexByte(resource, ':')
	if subjectColon < 0 || resourceColon < 0 {
		shared.WriteJSON(w, 400, map[string]string{"error": "Subject or resource was malformed."})
		return
	}
	subjectType := subject[:subjectColon]
	subjectID := subject[subjectColon+1:]
	connectionID := resource[:resourceColon]
	capability := resource[resourceColon+1:]
	if subjectType != "user" && subjectType != "group" {
		shared.WriteJSON(w, 400, map[string]string{"error": "Invalid subject type."})
		return
	}
	if !shared.ConnectionIDRe.MatchString(connectionID) || capability == "" {
		shared.WriteJSON(w, 400, map[string]string{"error": "Invalid resource."})
		return
	}
	exists := false
	if subjectType == "group" {
		groups, err := a.store.ListGroups(r.Context())
		if err != nil {
			writeStoreError(w, err)
			return
		}
		for _, g := range groups {
			if g.ID == subjectID {
				exists = true
				break
			}
		}
	} else {
		users, err := a.store.ListUsers(r.Context())
		if err != nil {
			writeStoreError(w, err)
			return
		}
		for _, u := range users {
			if u.ID == subjectID {
				exists = true
				if u.Status != "active" {
					shared.WriteJSON(w, 400, map[string]string{"error": "That user must finish onboarding and add a passkey before being granted access."})
					return
				}
				break
			}
		}
	}
	if !exists {
		shared.WriteJSON(w, 404, map[string]string{"error": "The selected subject does not exist."})
		return
	}
	active, err := a.store.GetActiveVersion(r.Context(), connectionID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if active == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "The selected connection is not active."})
		return
	}
	if _, hasCap := connectionCapabilities(active.Kind, active.Capabilities)[capability]; !hasCap {
		shared.WriteJSON(w, 400, map[string]string{"error": "That capability does not exist on the current connection version."})
		return
	}
	if err := a.store.GrantPermission(r.Context(), actorOf(identity), subjectType, subjectID, connectionID, capability); err != nil {
		writeStoreError(w, err)
		return
	}
	relayIDs := stringList(input["relayIds"])
	if _, exists := input["relayIds"]; !exists {
		relayIDs = stringList(input["relay"])
	}
	if len(relayIDs) > 0 {
		if err := a.grantConnectionRelays(r.Context(), actorOf(identity), connectionID, relayIDs); err != nil {
			var se *store.Error
			if errors.As(err, &se) {
				shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
			} else {
				shared.WriteJSON(w, 503, map[string]string{"error": "Could not grant the permission."})
			}
			return
		}
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminDeletePermission(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	if err := a.store.DeletePermission(r.Context(), actorOf(identity), r.PathValue("permissionId")); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not remove the permission."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminUserStatus(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	input, status, code := readJSONBody(r, 4096)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	requested := stringValue(input["status"])
	if requested != "active" && requested != "suspended" {
		shared.WriteJSON(w, 400, map[string]string{"error": "Invalid user status."})
		return
	}
	userID := r.PathValue("id")
	state, err := a.store.GetAccountState(r.Context(), userID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if state == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "User not found."})
		return
	}
	if userID == identity.Sub && requested == "suspended" {
		shared.WriteJSON(w, 400, map[string]string{"error": "You cannot suspend your own account."})
		return
	}
	newStatus := requested
	if requested == "active" {
		if state.Status == "onboarding" || state.Status == "invited" {
			shared.WriteJSON(w, 400, map[string]string{"error": "The user must finish onboarding and add a passkey before becoming active."})
			return
		}
		if state.PasskeyCount == 0 {
			newStatus = "onboarding"
		}
	}
	if err := a.store.SetUserStatus(r.Context(), actorOf(identity), userID, newStatus); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not change the user's status."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminResetPasskeys(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	if err := a.store.ResetUserPasskeys(r.Context(), actorOf(identity), r.PathValue("id")); err != nil {
		var se *store.Error
		if errors.As(err, &se) {
			shared.WriteJSON(w, se.Status, map[string]string{"error": se.Message})
		} else {
			shared.WriteJSON(w, 503, map[string]string{"error": "Could not reset the user's passkeys."})
		}
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	sessions, err := a.store.ListAllSessions(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"sessions": sessions})
}

func (a *App) handleAdminRevokeSession(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireAdminMutation(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("id")
	if !shared.UUIDRe.MatchString(sessionID) {
		shared.WriteJSON(w, 404, map[string]string{"error": "Session not found."})
		return
	}
	idx, err := a.store.GetSessionIndex(r.Context(), sessionID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if idx == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "Session not found."})
		return
	}
	if _, err := a.sessions.Revoke(r.Context(), sessionID, identity.Email); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := a.store.Audit(r.Context(), store.AuditInput{
		ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "session.revoked_manual",
		TargetType: "session", TargetID: sessionID, RequestID: sessionID, SessionID: sessionID,
		Detail: map[string]any{"by": "admin"},
	}); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	events, err := a.store.QueryAudit(r.Context(), 100)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"events": events})
}

var _ = json.Marshal
var _ = time.Now
