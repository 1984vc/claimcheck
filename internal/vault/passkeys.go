package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"claimcheck/internal/shared"
	"claimcheck/internal/store"
	"claimcheck/internal/webauthn"
)

type manageFields struct {
	ChallengeID       string
	CredentialID      string
	ClientDataJSON    string
	AuthenticatorData string
	Signature         string
	UserHandle        string
}

func readManageFields(get func(name string) any) *manageFields {
	text := func(name string) string {
		v, ok := get(name).(string)
		if !ok {
			return ""
		}
		return strings.TrimSpace(v)
	}
	challengeID := text("manageChallengeId")
	credentialID := text("manageCredentialId")
	clientDataJSON := text("manageClientDataJSON")
	authenticatorData := text("manageAuthenticatorData")
	signature := text("manageSignature")
	userHandle := text("manageUserHandle")
	if challengeID == "" || credentialID == "" || clientDataJSON == "" || authenticatorData == "" || signature == "" ||
		len(challengeID) > 128 || len(credentialID) > 1024 || len(clientDataJSON) > 4096 ||
		len(authenticatorData) > 16384 || len(signature) > 2048 || len(userHandle) > 1024 {
		return nil
	}
	return &manageFields{
		ChallengeID: challengeID, CredentialID: credentialID, ClientDataJSON: clientDataJSON,
		AuthenticatorData: authenticatorData, Signature: signature, UserHandle: userHandle,
	}
}

func manageCredentialMap(f *manageFields) map[string]any {
	var userHandle any
	if f.UserHandle != "" {
		userHandle = f.UserHandle
	}
	return map[string]any{
		"id": f.CredentialID, "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": f.ClientDataJSON, "authenticatorData": f.AuthenticatorData,
			"signature": f.Signature, "userHandle": userHandle,
		},
	}
}

func (a *App) registrationOptions(user store.UserRow, existing []store.PasskeyRow, challenge string) map[string]any {
	exclude := make([]map[string]any, 0, len(existing))
	for _, p := range existing {
		exclude = append(exclude, map[string]any{
			"type": "public-key", "id": p.CredentialID, "transports": store.PasskeyTransports(p),
		})
	}
	displayName := user.Name
	if displayName == "" {
		displayName = user.Email
	}
	return map[string]any{
		"rp":               map[string]any{"id": a.webAuthn.RPID, "name": a.webAuthn.RPName},
		"user":             map[string]any{"id": webauthn.WebauthnUserID(user.ID), "name": user.Email, "displayName": displayName},
		"challenge":        challenge,
		"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": -7}},
		"timeout":          60000,
		"attestation":      "none",
		"authenticatorSelection": map[string]any{
			"residentKey": "preferred", "userVerification": "required",
		},
		"excludeCredentials": exclude,
	}
}

func (a *App) assertionOptions(passkeys []store.PasskeyRow, challenge string) map[string]any {
	allow := make([]map[string]any, 0, len(passkeys))
	for _, p := range passkeys {
		allow = append(allow, map[string]any{
			"type": "public-key", "id": p.CredentialID, "transports": store.PasskeyTransports(p),
		})
	}
	return map[string]any{
		"challenge": challenge, "rpId": a.webAuthn.RPID, "timeout": 60000,
		"userVerification": "required", "allowCredentials": allow,
	}
}

func parseRegistrationResponse(raw any) (map[string]any, error) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return nil, &webauthn.WebAuthnError{Message: "registration response is missing"}
	}
	if _, ok := m["response"].(map[string]any); !ok {
		return nil, &webauthn.WebAuthnError{Message: "registration response is missing"}
	}
	return m, nil
}

func parseAssertionResponse(raw any) (map[string]any, error) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return nil, &webauthn.WebAuthnError{Message: "assertion response is missing"}
	}
	if _, ok := m["response"].(map[string]any); !ok {
		return nil, &webauthn.WebAuthnError{Message: "assertion response is missing"}
	}
	return m, nil
}

func cleanPasskeyName(raw any) string {
	var b strings.Builder
	for _, r := range stringValue(raw) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	name := strings.TrimSpace(b.String())
	runes := []rune(name)
	if len(runes) > 60 {
		name = string(runes[:60])
	}
	if name == "" {
		return "Passkey"
	}
	return name
}

func (a *App) registerPasskey(ctx context.Context, identity *shared.Identity, challengeID string, credential any, name any) (*store.PasskeyRow, error) {
	challenge, err := a.store.GetPasskeyChallenge(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	if challenge == nil || challenge.Purpose != "register" || challenge.UserID != identity.Sub || challenge.UsedAt != nil || challenge.ExpiresAt <= now {
		return nil, &webauthn.WebAuthnError{Message: "passkey registration challenge is invalid or expired"}
	}
	response, err := parseRegistrationResponse(credential)
	if err != nil {
		return nil, err
	}
	verified, err := webauthn.VerifyRegistration(response, challenge.Challenge, a.webAuthn.Origin, a.webAuthn.RPID)
	if err != nil {
		return nil, err
	}
	existing, err := a.store.GetPasskeyByCredentialAny(ctx, verified.CredentialID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, &webauthn.WebAuthnError{Message: "that passkey is already registered"}
	}
	consumed, err := a.store.ConsumePasskeyChallenge(ctx, challenge.ID)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, &webauthn.WebAuthnError{Message: "passkey registration challenge was already used"}
	}
	jwkBytes, _ := json.Marshal(verified.PublicKeyJWK)
	transportsBytes, _ := json.Marshal(verified.Transports)
	backedUp := 0
	if verified.BackedUp {
		backedUp = 1
	}
	row := store.PasskeyRow{
		ID: store.NewUUID(), UserID: identity.Sub, CredentialID: verified.CredentialID,
		PublicKeyJWK: string(jwkBytes), Alg: verified.Alg, SignCount: verified.SignCount,
		Transports: string(transportsBytes), Name: cleanPasskeyName(name), AAGUID: verified.AAGUID,
		BackedUp: backedUp, CreatedAt: time.Now().UnixMilli(),
	}
	return a.store.CreatePasskey(ctx, row)
}

func (a *App) verifyManagePasskey(ctx context.Context, identity *shared.Identity, challengeID, credentialID string, credential map[string]any) (string, error) {
	challenge, err := a.store.GetPasskeyChallenge(ctx, challengeID)
	if err != nil {
		return "", err
	}
	now := time.Now().UnixMilli()
	if challenge == nil || challenge.Purpose != "manage" || challenge.UserID != identity.Sub || challenge.UsedAt != nil || challenge.ExpiresAt <= now {
		return "", &webauthn.WebAuthnError{Message: "passkey verification challenge is invalid or expired"}
	}
	passkey, err := a.store.GetPasskeyByCredential(ctx, credentialID, identity.Sub)
	if err != nil {
		return "", err
	}
	if passkey == nil {
		return "", &webauthn.WebAuthnError{Message: "that passkey is not registered to your account"}
	}
	jwk, err := webauthn.ParsePublicKeyJWK(passkey.PublicKeyJWK)
	if err != nil {
		return "", &webauthn.WebAuthnError{Message: "stored passkey public key is invalid"}
	}
	response, err := parseAssertionResponse(credential)
	if err != nil {
		return "", err
	}
	verified, err := webauthn.VerifyAssertion(
		response, challenge.Challenge, a.webAuthn.Origin, a.webAuthn.RPID,
		passkey.CredentialID, jwk, passkey.Alg, passkey.SignCount,
		[]string{webauthn.WebauthnUserID(identity.Sub), webauthn.LegacyWebauthnUserID(identity.Sub)},
	)
	if err != nil {
		return "", err
	}
	consumed, err := a.store.ConsumePasskeyChallenge(ctx, challenge.ID)
	if err != nil {
		return "", err
	}
	if !consumed {
		return "", &webauthn.WebAuthnError{Message: "passkey verification challenge was already used"}
	}
	if err := a.store.UpdatePasskeyAfterAssertion(ctx, passkey.ID, verified.NewSignCount, verified.BackedUp, time.Now().UnixMilli()); err != nil {
		return "", err
	}
	if err := a.store.MarkPasskeyVerified(ctx, identity.Sub, time.Now().UnixMilli()); err != nil {
		return "", err
	}
	return passkey.ID, nil
}

// passkeyCredentialFromInput extracts the flattened WebAuthn assertion fields
// used by approval-style POST handlers. It returns ok=false when any required
// field is missing or oversized.
func passkeyCredentialFromInput(input map[string]any) (challengeID, credentialID string, credential map[string]any, ok bool) {
	challengeID, _ = input["passkeyChallengeId"].(string)
	credentialID, _ = input["passkeyId"].(string)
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
		return "", "", nil, false
	}
	var userHandleVal any
	if userHandle != "" {
		userHandleVal = userHandle
	}
	return challengeID, credentialID, map[string]any{
		"id": credentialID, "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": clientDataJSON, "authenticatorData": authenticatorData,
			"signature": signature, "userHandle": userHandleVal,
		},
	}, true
}

func (a *App) verifyApprovalPasskey(ctx context.Context, identity *shared.Identity, requestID, challengeID, credentialID string, credential map[string]any) (string, error) {
	return a.verifyBoundPasskey(ctx, identity, "approve", requestID, challengeID, credentialID, credential)
}

func (a *App) verifyLoginApprovalPasskey(ctx context.Context, identity *shared.Identity, loginID, challengeID, credentialID string, credential map[string]any) (string, error) {
	return a.verifyBoundPasskey(ctx, identity, "login_approve", loginID, challengeID, credentialID, credential)
}

func (a *App) verifyBoundPasskey(ctx context.Context, identity *shared.Identity, purpose, boundID, challengeID, credentialID string, credential map[string]any) (string, error) {
	challenge, err := a.store.GetPasskeyChallenge(ctx, challengeID)
	if err != nil {
		return "", err
	}
	now := time.Now().UnixMilli()
	if challenge == nil || challenge.Purpose != purpose || challenge.RequestID == nil || *challenge.RequestID != boundID ||
		challenge.UserID != identity.Sub || challenge.UsedAt != nil || challenge.ExpiresAt <= now {
		return "", &webauthn.WebAuthnError{Message: "passkey verification challenge is invalid or expired"}
	}
	passkey, err := a.store.GetPasskeyByCredential(ctx, credentialID, identity.Sub)
	if err != nil {
		return "", err
	}
	if passkey == nil {
		return "", &webauthn.WebAuthnError{Message: "that passkey is not registered to your account"}
	}
	jwk, err := webauthn.ParsePublicKeyJWK(passkey.PublicKeyJWK)
	if err != nil {
		return "", &webauthn.WebAuthnError{Message: "stored passkey public key is invalid"}
	}
	response, err := parseAssertionResponse(credential)
	if err != nil {
		return "", err
	}
	verified, err := webauthn.VerifyAssertion(
		response, challenge.Challenge, a.webAuthn.Origin, a.webAuthn.RPID,
		passkey.CredentialID, jwk, passkey.Alg, passkey.SignCount,
		[]string{webauthn.WebauthnUserID(identity.Sub), webauthn.LegacyWebauthnUserID(identity.Sub)},
	)
	if err != nil {
		return "", err
	}
	consumed, err := a.store.ConsumePasskeyChallenge(ctx, challenge.ID)
	if err != nil {
		return "", err
	}
	if !consumed {
		return "", &webauthn.WebAuthnError{Message: "passkey verification challenge was already used"}
	}
	if err := a.store.UpdatePasskeyAfterAssertion(ctx, passkey.ID, verified.NewSignCount, verified.BackedUp, time.Now().UnixMilli()); err != nil {
		return "", err
	}
	return passkey.ID, nil
}

var _ = fmt.Sprintf
