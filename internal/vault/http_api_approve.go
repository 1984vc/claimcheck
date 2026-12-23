package vault

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"claimcheck/internal/session"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
	"claimcheck/internal/webauthn"
)

type approvalView struct {
	state       *shared.PublicSessionState
	allowedKeys map[string]bool
}

func (a *App) buildApprovalView(r *http.Request, state *shared.PublicSessionState, userID string) (*approvalView, error) {
	allowed, err := a.store.EffectivePermissions(r.Context(), userID)
	if err != nil {
		return nil, err
	}
	items := make([]shared.RequestItem, 0, len(state.Items))
	for _, item := range state.Items {
		active, err := a.store.GetActiveVersion(r.Context(), item.ConnectionID)
		if err != nil {
			return nil, err
		}
		if active != nil {
			item.RequiresPasskey = active.RequirePasskey != 0
		}
		items = append(items, item)
	}
	state.Items = items
	allowedKeys := map[string]bool{}
	for _, item := range items {
		if allowed[item.ConnectionID+":"+item.Capability] {
			allowedKeys[item.Key] = true
		}
	}
	return &approvalView{state: state, allowedKeys: allowedKeys}, nil
}

func (a *App) requireRequestRequester(w http.ResponseWriter, state *shared.PublicSessionState, identity *shared.Identity) bool {
	if state.RequestedByUserID == "" || state.RequestedByUserID != identity.Sub {
		shared.WriteJSON(w, 403, map[string]string{
			"error":  "not_requester",
			"detail": "Only the account whose agent created this request can view or approve it.",
		})
		return false
	}
	return true
}

func (a *App) handleApproveGet(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHuman(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !shared.UUIDRe.MatchString(id) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	state, err := a.sessions.PublicState(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if state == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if !a.requireRequestRequester(w, state, identity) {
		return
	}
	view, err := a.buildApprovalView(r, state, identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	allowed := make([]string, 0, len(view.allowedKeys))
	for _, item := range view.state.Items {
		if view.allowedKeys[item.Key] {
			allowed = append(allowed, item.Key)
		}
	}
	shared.WriteJSON(w, 200, map[string]any{"state": view.state, "allowedKeys": allowed})
}

func (a *App) handleApprovePasskeyOptions(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	if !a.webReady {
		shared.WriteJSON(w, 503, map[string]string{"error": "passkeys_unavailable"})
		return
	}
	id := r.PathValue("id")
	if !shared.UUIDRe.MatchString(id) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	state, err := a.sessions.PublicState(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if state == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if !a.requireRequestRequester(w, state, identity) {
		return
	}
	if state.Status != "pending" {
		shared.WriteJSON(w, 409, map[string]string{"error": "not_pending"})
		return
	}
	passkeys, err := a.store.ListPasskeys(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if len(passkeys) == 0 {
		shared.WriteJSON(w, 409, map[string]string{"error": "no_passkeys", "detail": "No passkey is registered to your account. Add one under Account → Passkeys first."})
		return
	}
	if retry, err := a.store.CheckRateLimit(r.Context(), "passkey-approve:"+id+":"+identity.Sub, 30, 600); err == nil && retry != nil {
		shared.WriteJSON(w, 429, map[string]any{"error": "rate_limited", "retryAfter": *retry})
		return
	}
	challenge, err := a.store.CreatePasskeyChallenge(r.Context(), identity.Sub, "approve", id, "")
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{
		"challengeId": challenge.ID,
		"publicKey":   a.assertionOptions(passkeys, challenge.Challenge),
	})
}

func stateErrorDetail(err error) string {
	if code := session.CodeOf(err); code == "not_pending" {
		return "This request is no longer pending."
	}
	return err.Error()
}

func (a *App) handleApprovePost(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !shared.UUIDRe.MatchString(id) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if retry, err := a.store.CheckRateLimit(r.Context(), "approve:"+id+":"+identity.Sub, 20, 600); err == nil && retry != nil {
		shared.WriteJSON(w, 429, map[string]string{"error": "Too many approval attempts for this request. Wait a few minutes and try again."})
		return
	}
	input, status, code := readJSONBody(r, 65536)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	state, err := a.sessions.PublicState(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if state == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if !a.requireRequestRequester(w, state, identity) {
		return
	}
	if state.Status != "pending" {
		shared.WriteJSON(w, 409, map[string]string{"error": "not_pending", "detail": "This request is no longer pending."})
		return
	}
	view, err := a.buildApprovalView(r, state, identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	action := stringValue(input["action"])
	if action == "deny" {
		if err := a.sessions.Deny(r.Context(), id, shared.Actor{Sub: identity.Sub, Email: identity.Email}); err != nil {
			if session.CodeOf(err) != "" {
				shared.WriteJSON(w, 409, map[string]string{"error": stateErrorDetail(err), "detail": "This request is no longer pending."})
				return
			}
			writeStoreError(w, err)
			return
		}
		if err := a.store.Audit(r.Context(), store.AuditInput{
			ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "request.denied",
			TargetType: "request", TargetID: id, RequestID: id, SessionID: id,
			Detail: map[string]any{},
		}); err != nil {
			log.Printf("[approve] deny audit failed request=%s error=%s", id, shared.SanitizeErrorMessage(err))
		}
		shared.WriteJSON(w, 200, map[string]any{"ok": true, "status": "denied", "title": "Request denied", "message": "The agent has been told this request was denied."})
		return
	}
	if action != "approve" {
		shared.WriteJSON(w, 400, map[string]string{"error": "Unknown approval action."})
		return
	}
	selectedKeys := stringList(input["items"])
	if len(selectedKeys) == 0 {
		selectedKeys = stringList(input["item"])
	}
	if len(selectedKeys) == 0 {
		shared.WriteJSON(w, 400, map[string]string{"error": "invalid_selection", "detail": "Select at least one permitted item."})
		return
	}
	itemsByKey := map[string]shared.RequestItem{}
	for _, item := range view.state.Items {
		itemsByKey[item.Key] = item
	}
	selectedItems := []shared.RequestItem{}
	for _, key := range selectedKeys {
		item, exists := itemsByKey[key]
		if !exists {
			shared.WriteJSON(w, 400, map[string]string{"error": "unknown_item", "detail": "An unknown item was selected."})
			return
		}
		duplicate := false
		for _, existing := range selectedItems {
			if existing.Key == item.Key {
				duplicate = true
				break
			}
		}
		if duplicate {
			shared.WriteJSON(w, 400, map[string]string{"error": "duplicate_item", "detail": "An item was selected more than once."})
			return
		}
		if !view.allowedKeys[item.Key] {
			shared.WriteJSON(w, 403, map[string]string{"error": "not_permitted", "detail": "You are not allowed to approve one of the selected items."})
			return
		}
		selectedItems = append(selectedItems, item)
	}
	services := map[string]bool{}
	for _, item := range selectedItems {
		if services[item.Service] {
			shared.WriteJSON(w, 400, map[string]string{"error": "service_conflict", "detail": "A session may contain at most one connection per service."})
			return
		}
		services[item.Service] = true
	}
	activeVersions := map[string]*store.ActiveConnection{}
	for _, item := range selectedItems {
		active, err := a.store.GetActiveVersion(r.Context(), item.ConnectionID)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if active == nil {
			shared.WriteJSON(w, 409, map[string]string{"error": "unavailable", "detail": "A selected connection is no longer active."})
			return
		}
		caps := connectionCapabilities(active.Kind, active.Capabilities)
		if _, hasCap := caps[item.Capability]; !hasCap {
			shared.WriteJSON(w, 409, map[string]string{"error": "unavailable", "detail": "A selected capability is no longer available."})
			return
		}
		activeVersions[item.Key] = active
	}
	passkeyRequired := false
	for _, item := range selectedItems {
		if active := activeVersions[item.Key]; active != nil && active.RequirePasskey != 0 {
			passkeyRequired = true
			break
		}
	}
	if passkeyRequired {
		challengeID, _ := input["passkeyChallengeId"].(string)
		credentialID, _ := input["passkeyId"].(string)
		clientDataJSON, _ := input["passkeyClientDataJSON"].(string)
		authenticatorData, _ := input["passkeyAuthenticatorData"].(string)
		signature, _ := input["passkeySignature"].(string)
		userHandle, _ := input["passkeyUserHandle"].(string)
		challengeID = strings.TrimSpace(challengeID)
		credentialID = strings.TrimSpace(credentialID)
		clientDataJSON = strings.TrimSpace(clientDataJSON)
		authenticatorData = strings.TrimSpace(authenticatorData)
		signature = strings.TrimSpace(signature)
		userHandle = strings.TrimSpace(userHandle)
		if challengeID == "" || credentialID == "" || clientDataJSON == "" || authenticatorData == "" || signature == "" ||
			len(challengeID) > 128 || len(credentialID) > 1024 || len(clientDataJSON) > 4096 ||
			len(authenticatorData) > 16384 || len(signature) > 2048 || len(userHandle) > 1024 {
			shared.WriteJSON(w, 403, map[string]string{
				"error":  "passkey_required",
				"detail": "Passkey verification is required for the selected connection. Register a passkey under Account → Passkeys, then approve again.",
			})
			return
		}
		var userHandleVal any
		if userHandle != "" {
			userHandleVal = userHandle
		}
		credential := map[string]any{
			"id": credentialID, "type": "public-key",
			"response": map[string]any{
				"clientDataJSON": clientDataJSON, "authenticatorData": authenticatorData,
				"signature": signature, "userHandle": userHandleVal,
			},
		}
		if _, err := a.verifyApprovalPasskey(r.Context(), identity, id, challengeID, credentialID, credential); err != nil {
			var wa *webauthn.WebAuthnError
			if errors.As(err, &wa) {
				shared.WriteJSON(w, 400, map[string]string{"error": "passkey_verification_failed", "detail": "Passkey verification failed: " + wa.Message})
				return
			}
			writeStoreError(w, err)
			return
		}
		if err := a.store.Audit(r.Context(), store.AuditInput{
			ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "request.passkey_verified",
			TargetType: "request", TargetID: id, RequestID: id, SessionID: id,
			Detail: map[string]any{},
		}); err != nil {
			writeStoreError(w, err)
			return
		}
	}
	grants := make([]shared.ApproveGrantInput, 0, len(selectedItems))
	auditItems := make([]map[string]any, 0, len(selectedItems))
	for _, item := range selectedItems {
		active := activeVersions[item.Key]
		ttl := item.TtlSeconds
		if active.MaxTtlSeconds < ttl {
			ttl = active.MaxTtlSeconds
		}
		if ttl < 1 {
			ttl = 1
		}
		grants = append(grants, shared.ApproveGrantInput{
			ItemKey: item.Key, ConnectionID: item.ConnectionID, Version: active.Version,
			Capability: item.Capability, TtlSeconds: float64(ttl),
		})
		auditItems = append(auditItems, map[string]any{
			"connection": item.ConnectionID, "capability": item.Capability,
			"version": active.Version, "ttlSeconds": ttl,
		})
	}
	if err := a.sessions.Approve(r.Context(), id, shared.Actor{Sub: identity.Sub, Email: identity.Email}, grants); err != nil {
		if code := session.CodeOf(err); code != "" {
			shared.WriteJSON(w, 409, map[string]string{"error": "approve_failed", "detail": "Could not approve: " + code})
			return
		}
		writeStoreError(w, err)
		return
	}
	if err := a.store.Audit(r.Context(), store.AuditInput{
		ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "request.approved",
		TargetType: "request", TargetID: id, RequestID: id, SessionID: id,
		Detail: map[string]any{"passkey": passkeyRequired, "items": auditItems},
	}); err != nil {
		_, _ = a.sessions.Revoke(r.Context(), id, identity.Email)
		writeStoreError(w, err)
		return
	}
	latest, _ := a.sessions.PublicState(r.Context(), id)
	var expiresAt any
	if latest != nil && latest.ExpiresAt != nil {
		expiresAt = *latest.ExpiresAt
	}
	message := "The selected items are now grants in a new session. The agent can collect its session token once on the next poll. You never see that token in this browser."
	if latest != nil && latest.ExpiresAt != nil {
		message += " Grants expire at " + time.UnixMilli(*latest.ExpiresAt).UTC().Format(time.RFC3339Nano) + "."
	}
	shared.WriteJSON(w, 200, map[string]any{
		"ok": true, "status": "approved", "title": "Request approved",
		"message": message, "expiresAt": expiresAt,
	})
}
