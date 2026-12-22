package vault

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"claimcheck/internal/auth"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
	"claimcheck/internal/webauthn"
)

func (a *App) handleAccountSessions(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHuman(w, r, true)
	if !ok {
		return
	}
	sessions, err := a.store.ListSessionsForUser(r.Context(), identity.Sub, identity.Email)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	tokens, err := a.store.ListAgentTokens(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"sessions": sessions, "agentTokens": tokens})
}

func (a *App) handleAccountRevokeSession(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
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
	owned := idx.UserID != nil && *idx.UserID == identity.Sub
	if !owned && idx.Email != nil && strings.EqualFold(*idx.Email, identity.Email) {
		owned = true
	}
	if !owned {
		shared.WriteJSON(w, 403, map[string]string{"error": "That session belongs to another user."})
		return
	}
	if _, err := a.sessions.Revoke(r.Context(), sessionID, identity.Email); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := a.store.Audit(r.Context(), store.AuditInput{
		ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "session.revoked_manual",
		TargetType: "session", TargetID: sessionID, RequestID: sessionID, SessionID: sessionID,
		Detail: map[string]any{},
	}); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAccountRevokeAgentToken(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	tokenID := r.PathValue("id")
	if !shared.UUIDRe.MatchString(tokenID) {
		shared.WriteJSON(w, 404, map[string]string{"error": "Agent token not found."})
		return
	}
	token, err := a.store.GetAgentToken(r.Context(), tokenID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if token == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "Agent token not found."})
		return
	}
	if token.UserID != identity.Sub {
		shared.WriteJSON(w, 403, map[string]string{"error": "That token belongs to another user."})
		return
	}
	if err := a.store.RevokeAgentToken(r.Context(), actorOf(identity), token); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) handleAccountLoginGet(w http.ResponseWriter, r *http.Request) {
	_, ok := a.requireHuman(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !shared.UUIDRe.MatchString(id) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	row, err := a.store.GetAgentLogin(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if row == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "That login request does not exist or has expired."})
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"login": map[string]any{
		"id": row.ID, "label": row.Label, "requesterIp": row.RequesterIP,
		"ttlDays": row.TtlDays, "status": row.Status, "createdAt": row.CreatedAt,
		"expiresAt": row.ExpiresAt, "approvedAt": row.ApprovedAt,
		"deliveryExpiresAt": row.DeliveryExpiresAt, "deliveredAt": row.DeliveredAt,
	}})
}

func (a *App) handleAccountLoginPost(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !shared.UUIDRe.MatchString(id) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	input, status, code := readJSONBody(r, 4096)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	row, err := a.store.GetAgentLogin(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if row == nil {
		shared.WriteJSON(w, 404, map[string]string{"error": "That login request does not exist."})
		return
	}
	now := time.Now().UnixMilli()
	if row.Status != "pending" || now >= row.ExpiresAt {
		shared.WriteJSON(w, 409, map[string]string{"error": "expired", "detail": "That login request is no longer pending."})
		return
	}
	action := stringValue(input["action"])
	if action == "deny" {
		updated, err := a.store.DenyAgentLogin(r.Context(), id, identity.Sub, identity.Email)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if !updated {
			shared.WriteJSON(w, 409, map[string]string{"error": "already_handled", "detail": "That login request is no longer pending."})
			return
		}
		a.store.AuditBestEffort(r.Context(), store.AuditInput{
			ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "agent_login.denied",
			TargetType: "agent_login", TargetID: id, Detail: map[string]any{"label": row.Label},
		})
		shared.WriteJSON(w, 200, map[string]any{"ok": true, "status": "denied", "title": "Login denied", "message": "The agent login request was denied."})
		return
	}
	if action != "approve" {
		shared.WriteJSON(w, 400, map[string]string{"error": "Unknown action."})
		return
	}
	deliveryExpiresAt := now + 120*1000
	updated, err := a.store.ApproveAgentLogin(r.Context(), id, identity.Sub, identity.Email, now, deliveryExpiresAt)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !updated {
		shared.WriteJSON(w, 409, map[string]string{"error": "already_handled", "detail": "That login request is no longer pending."})
		return
	}
	a.store.AuditBestEffort(r.Context(), store.AuditInput{
		ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "agent_login.approved",
		TargetType: "agent_login", TargetID: id, Detail: map[string]any{"label": row.Label, "ttlDays": row.TtlDays},
	})
	message := row.Label + " can now list your permitted connections for " + intToString(row.TtlDays) + " days. You can revoke it anytime under Account → Your Sessions."
	shared.WriteJSON(w, 200, map[string]any{"ok": true, "status": "approved", "title": "Agent authorized", "message": message})
}

func intToString(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	buf := [20]byte{}
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func (a *App) handleAccountPasskeys(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHuman(w, r, true)
	if !ok {
		return
	}
	passkeys, err := a.store.ListPasskeys(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"passkeys": passkeys})
}

func (a *App) requireFresh(w http.ResponseWriter, r *http.Request, identity *shared.Identity, fallbackPath string) bool {
	if auth.IsFreshIdentity(identity, 15*time.Minute) {
		return true
	}
	shared.WriteJSON(w, 403, map[string]any{
		"error":     "reauthentication_required",
		"detail":    "Re-authenticate through Access before changing passkeys.",
		"reauthUrl": a.reauthURL(r, fallbackPath),
	})
	return false
}

func (a *App) handleAccountPasskeyManageOptions(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	if !a.requireFresh(w, r, identity, "/account/passkeys") {
		return
	}
	if retry, err := a.store.CheckRateLimit(r.Context(), "passkey-manage-options:"+identity.Sub, 60, 600); err == nil && retry != nil {
		shared.WriteJSON(w, 429, map[string]any{"error": "rate_limited", "retryAfter": *retry})
		return
	}
	existing, err := a.store.ListPasskeys(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if len(existing) == 0 {
		shared.WriteJSON(w, 409, map[string]string{"error": "no_passkeys"})
		return
	}
	challenge, err := a.store.CreatePasskeyChallenge(r.Context(), identity.Sub, "manage", "", "")
	if err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{
		"challengeId": challenge.ID,
		"publicKey":   a.assertionOptions(existing, challenge.Challenge),
	})
}

func (a *App) handleAccountPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	if !a.requireFresh(w, r, identity, "/account/passkeys") {
		return
	}
	if !a.webReady {
		shared.WriteJSON(w, 503, map[string]string{"error": "passkeys_unavailable"})
		return
	}
	if retry, err := a.store.CheckRateLimit(r.Context(), "passkey-options:"+identity.Sub, 30, 600); err == nil && retry != nil {
		shared.WriteJSON(w, 429, map[string]any{"error": "rate_limited", "retryAfter": *retry})
		return
	}
	existing, err := a.store.ListPasskeys(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	challenge, err := a.store.CreatePasskeyChallenge(r.Context(), identity.Sub, "register", "", "")
	if err != nil {
		writeStoreError(w, err)
		return
	}
	user := store.UserRow{ID: identity.Sub, Email: identity.Email, Name: identity.Name}
	shared.WriteJSON(w, 200, map[string]any{
		"challengeId": challenge.ID,
		"publicKey":   a.registrationOptions(user, existing, challenge.Challenge),
	})
}

func (a *App) handleAccountPasskeyRegister(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	if !a.requireFresh(w, r, identity, "/account/passkeys") {
		return
	}
	if !a.webReady {
		shared.WriteJSON(w, 503, map[string]string{"error": "passkeys_unavailable"})
		return
	}
	input, status, code := readJSONBody(r, 32768)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	challengeID, _ := input["challengeId"].(string)
	if challengeID == "" || len(challengeID) > 128 {
		shared.WriteJSON(w, 400, map[string]string{"error": "invalid_challenge"})
		return
	}
	if retry, err := a.store.CheckRateLimit(r.Context(), "passkey-register:"+identity.Sub, 20, 600); err == nil && retry != nil {
		shared.WriteJSON(w, 429, map[string]any{"error": "rate_limited", "retryAfter": *retry})
		return
	}
	existing, err := a.store.ListPasskeys(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if len(existing) >= 10 {
		shared.WriteJSON(w, 409, map[string]string{"error": "passkey_limit", "detail": "Remove an existing passkey before adding another."})
		return
	}
	if len(existing) > 0 {
		manage := readManageFields(func(name string) any { return input[name] })
		if manage == nil {
			shared.WriteJSON(w, 403, map[string]string{"error": "passkey_verification_required", "detail": "Verify an existing passkey before adding another."})
			return
		}
		if _, err := a.verifyManagePasskey(r.Context(), identity, manage.ChallengeID, manage.CredentialID, manageCredentialMap(manage)); err != nil {
			if _, ok := err.(*webauthn.WebAuthnError); ok {
				shared.WriteJSON(w, 400, map[string]string{"error": err.Error()})
				return
			}
			writeStoreError(w, err)
			return
		}
	}
	passkey, err := a.registerPasskey(r.Context(), identity, challengeID, input["credential"], input["name"])
	if err != nil {
		var wa *webauthn.WebAuthnError
		if errors.As(err, &wa) {
			shared.WriteJSON(w, 400, map[string]string{"error": wa.Message})
			return
		}
		log.Printf("[passkeys] registration failed: %s", shared.SanitizeErrorMessage(err))
		shared.WriteJSON(w, 503, map[string]string{"error": "passkey_registration_failed"})
		return
	}
	if err := a.store.Audit(r.Context(), store.AuditInput{
		ActorSub: identity.Sub, ActorEmail: identity.Email, Action: "passkey.registered",
		TargetType: "passkey", TargetID: passkey.ID,
		Detail: map[string]any{"name": passkey.Name, "backedUp": passkey.BackedUp != 0},
	}); err != nil {
		_ = a.store.DeletePasskey(r.Context(), actorOf(identity), passkey.ID, identity.Sub)
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 201, map[string]any{"ok": true, "id": passkey.ID, "name": passkey.Name})
}

func (a *App) handleAccountPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.requireHumanMutation(w, r)
	if !ok {
		return
	}
	if !a.requireFresh(w, r, identity, "/account/passkeys") {
		return
	}
	if !a.webReady {
		shared.WriteJSON(w, 503, map[string]string{"error": "passkeys_unavailable"})
		return
	}
	passkeyID := r.PathValue("id")
	if retry, err := a.store.CheckRateLimit(r.Context(), "passkey-manage:"+identity.Sub, 60, 600); err == nil && retry != nil {
		shared.WriteJSON(w, 429, map[string]any{"error": "rate_limited", "retryAfter": *retry})
		return
	}
	existing, err := a.store.ListPasskeys(r.Context(), identity.Sub)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	found := false
	for _, p := range existing {
		if p.ID == passkeyID {
			found = true
			break
		}
	}
	if !found {
		shared.WriteJSON(w, 404, map[string]string{"error": "Passkey not found."})
		return
	}
	input, status, code := readJSONBody(r, 16384)
	if status != 0 {
		shared.WriteJSON(w, status, map[string]string{"error": code})
		return
	}
	manage := readManageFields(func(name string) any { return input[name] })
	if manage == nil {
		shared.WriteJSON(w, 403, map[string]string{"error": "passkey_verification_required", "detail": "Verify an existing passkey before removing a passkey."})
		return
	}
	if _, err := a.verifyManagePasskey(r.Context(), identity, manage.ChallengeID, manage.CredentialID, manageCredentialMap(manage)); err != nil {
		var wa *webauthn.WebAuthnError
		if errors.As(err, &wa) {
			shared.WriteJSON(w, 403, map[string]string{"error": "Passkey verification failed", "detail": wa.Message})
			return
		}
		writeStoreError(w, err)
		return
	}
	if err := a.store.DeletePasskey(r.Context(), actorOf(identity), passkeyID, identity.Sub); err != nil {
		writeStoreError(w, err)
		return
	}
	shared.WriteJSON(w, 200, map[string]any{"ok": true})
}
