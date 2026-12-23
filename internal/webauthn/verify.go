package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"claimcheck/internal/shared"
)

type WebAuthnError struct{ Message string }

func (e *WebAuthnError) Error() string { return e.Message }

func waErr(msg string) error { return &WebAuthnError{Message: msg} }

type PublicKeyJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Ext bool   `json:"ext"`
}

type RegistrationResult struct {
	CredentialID string
	PublicKeyJWK PublicKeyJWK
	Alg          int
	SignCount    int64
	AAGUID       string
	BackedUp     bool
	Transports   []string
}

type AssertionResult struct {
	NewSignCount int64
	BackedUp     bool
}

func asString(value any, label string) (string, error) {
	s, ok := value.(string)
	if !ok || s == "" {
		return "", waErr(label + " is missing")
	}
	return s, nil
}

func decodeB64(value any, label string) ([]byte, error) {
	s, err := asString(value, label)
	if err != nil {
		return nil, err
	}
	out, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, waErr(label + " is not valid base64url")
	}
	return out, nil
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func parseClientData(bytes []byte, expectedType, expectedChallenge, expectedOrigin string) error {
	var data map[string]any
	if err := json.Unmarshal(bytes, &data); err != nil {
		return waErr("clientDataJSON is not valid JSON")
	}
	if data == nil {
		return waErr("clientDataJSON is malformed")
	}
	typeVal, _ := data["type"].(string)
	challenge, _ := data["challenge"].(string)
	origin, _ := data["origin"].(string)
	crossOrigin, _ := data["crossOrigin"].(bool)
	if typeVal != expectedType {
		return waErr("unexpected WebAuthn ceremony type")
	}
	if challenge == "" || !shared.ConstantTimeEqualStrings(challenge, expectedChallenge) {
		return waErr("WebAuthn challenge did not match")
	}
	if origin != expectedOrigin {
		return waErr("WebAuthn origin did not match")
	}
	if crossOrigin {
		return waErr("cross-origin WebAuthn is not allowed")
	}
	return nil
}

func assertRpIDHash(authData []byte, rpID string) error {
	sum := sha256.Sum256([]byte(rpID))
	if len(authData) < 32 || !shared.ConstantTimeEqualStrings(shared.Base64URLEncode(sum[:]), shared.Base64URLEncode(authData[:32])) {
		return waErr("WebAuthn relying party did not match")
	}
	return nil
}

func parseCoseKey(value any) (PublicKeyJWK, int, error) {
	m, err := cborMap(value, "credential public key")
	if err != nil {
		return PublicKeyJWK{}, 0, waErr("credential public key is malformed")
	}
	kty, _ := mapInt(m, 1)
	alg, _ := mapInt(m, 3)
	crv, _ := mapInt(m, -1)
	xVal, _ := mapInt(m, -2)
	yVal, _ := mapInt(m, -3)
	if kty != int64(2) || alg != int64(-7) || crv != int64(1) {
		return PublicKeyJWK{}, 0, waErr("only ES256 (P-256) passkeys are supported")
	}
	x, okX := xVal.([]byte)
	y, okY := yVal.([]byte)
	if !okX || !okY || len(x) != 32 || len(y) != 32 {
		return PublicKeyJWK{}, 0, waErr("passkey public key is malformed")
	}
	if !elliptic.P256().IsOnCurve(new(big.Int).SetBytes(x), new(big.Int).SetBytes(y)) {
		return PublicKeyJWK{}, 0, waErr("passkey public key is not on the P-256 curve")
	}
	return PublicKeyJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   shared.Base64URLEncode(x),
		Y:   shared.Base64URLEncode(y),
		Ext: true,
	}, -7, nil
}

func responseMap(raw map[string]any, label string) (map[string]any, error) {
	if raw == nil {
		return nil, waErr(label + " response is missing")
	}
	resp, ok := raw["response"].(map[string]any)
	if !ok || resp == nil {
		return nil, waErr(label + " response is missing")
	}
	return resp, nil
}

func VerifyRegistration(response map[string]any, expectedChallenge, expectedOrigin, expectedRPID string) (*RegistrationResult, error) {
	resp, err := responseMap(response, "registration")
	if err != nil {
		return nil, err
	}
	if typ, ok := response["type"]; ok && typ != nil && typ != "public-key" {
		return nil, waErr("unexpected credential type")
	}
	clientDataBytes, err := decodeB64(resp["clientDataJSON"], "clientDataJSON")
	if err != nil {
		return nil, err
	}
	if err := parseClientData(clientDataBytes, "webauthn.create", expectedChallenge, expectedOrigin); err != nil {
		return nil, err
	}
	attestationBytes, err := decodeB64(resp["attestationObject"], "attestationObject")
	if err != nil {
		return nil, err
	}
	decoded, err := DecodeCborExact(attestationBytes)
	if err != nil {
		return nil, waErr("attestationObject is malformed")
	}
	attestation, err := cborMap(decoded, "attestationObject")
	if err != nil {
		return nil, waErr("attestationObject is malformed")
	}
	if _, err := cborText(mustGet(attestation, "fmt"), "attestation format"); err != nil {
		return nil, waErr("attestationObject is malformed")
	}
	if _, err := cborMap(mustGet(attestation, "attStmt"), "attestation statement"); err != nil {
		return nil, waErr("attestationObject is malformed")
	}
	authData, err := cborBytes(mustGet(attestation, "authData"), "authenticator data")
	if err != nil {
		return nil, waErr("authenticator data is malformed")
	}
	if len(authData) < 55 {
		return nil, waErr("authenticator data is too short")
	}
	if err := assertRpIDHash(authData, expectedRPID); err != nil {
		return nil, err
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return nil, waErr("passkey user presence was not asserted")
	}
	if flags&0x04 == 0 {
		return nil, waErr("passkey user verification (biometric/PIN) is required")
	}
	if flags&0x40 == 0 {
		return nil, waErr("attested credential data is missing")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	backedUp := flags&0x10 != 0
	aaguid := shared.BytesToHex(authData[37:53])
	credentialIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credentialIDLen < 16 || credentialIDLen > 1023 {
		return nil, waErr("credential id length is invalid")
	}
	credentialIDEnd := 55 + credentialIDLen
	if credentialIDEnd >= len(authData) {
		return nil, waErr("credential id is truncated")
	}
	credentialIDBytes := authData[55:credentialIDEnd]
	credentialID := shared.Base64URLEncode(credentialIDBytes)
	coseKey, _, err := DecodeCbor(authData, credentialIDEnd, 0)
	if err != nil {
		return nil, waErr("credential public key is malformed")
	}
	publicKeyJWK, alg, err := parseCoseKey(coseKey)
	if err != nil {
		return nil, err
	}
	responseID, err := asString(response["id"], "credential id")
	if err != nil {
		return nil, err
	}
	if !shared.ConstantTimeEqualStrings(responseID, credentialID) {
		return nil, waErr("credential id does not match authenticated data")
	}
	if rawIDVal, ok := response["rawId"]; ok && rawIDVal != nil {
		rawID, err := asString(rawIDVal, "rawId")
		if err != nil {
			return nil, err
		}
		if !shared.ConstantTimeEqualStrings(rawID, credentialID) {
			return nil, waErr("rawId does not match credential id")
		}
	}
	allowedTransports := map[string]bool{"usb": true, "nfc": true, "ble": true, "internal": true, "hybrid": true}
	transports := []string{}
	if list, ok := resp["transports"].([]any); ok {
		for _, item := range list {
			s, ok := item.(string)
			if !ok || !allowedTransports[s] {
				continue
			}
			dupe := false
			for _, existing := range transports {
				if existing == s {
					dupe = true
					break
				}
			}
			if !dupe {
				transports = append(transports, s)
			}
		}
	}
	return &RegistrationResult{
		CredentialID: credentialID,
		PublicKeyJWK: publicKeyJWK,
		Alg:          alg,
		SignCount:    int64(signCount),
		AAGUID:       aaguid,
		BackedUp:     backedUp,
		Transports:   transports,
	}, nil
}

func mustGet(m map[any]any, key string) any {
	v, _ := mapText(m, key)
	return v
}

func VerifyAssertion(response map[string]any, expectedChallenge, expectedOrigin, expectedRPID, credentialID string, publicKeyJWK PublicKeyJWK, alg int, storedSignCount int64, expectedUserHandles []string) (*AssertionResult, error) {
	resp, err := responseMap(response, "assertion")
	if err != nil {
		return nil, err
	}
	if typ, ok := response["type"]; ok && typ != nil && typ != "public-key" {
		return nil, waErr("unexpected credential type")
	}
	if alg != -7 || publicKeyJWK.Kty != "EC" || publicKeyJWK.Crv != "P-256" {
		return nil, waErr("unsupported passkey algorithm")
	}
	responseID, err := asString(response["id"], "credential id")
	if err != nil {
		return nil, err
	}
	if !shared.ConstantTimeEqualStrings(responseID, credentialID) {
		return nil, waErr("unknown passkey credential")
	}
	if rawIDVal, ok := response["rawId"]; ok && rawIDVal != nil {
		rawID, err := asString(rawIDVal, "rawId")
		if err != nil {
			return nil, err
		}
		if !shared.ConstantTimeEqualStrings(rawID, credentialID) {
			return nil, waErr("rawId does not match credential")
		}
	}
	clientDataBytes, err := decodeB64(resp["clientDataJSON"], "clientDataJSON")
	if err != nil {
		return nil, err
	}
	if err := parseClientData(clientDataBytes, "webauthn.get", expectedChallenge, expectedOrigin); err != nil {
		return nil, err
	}
	authData, err := decodeB64(resp["authenticatorData"], "authenticatorData")
	if err != nil {
		return nil, err
	}
	if len(authData) < 37 {
		return nil, waErr("authenticator data is too short")
	}
	if err := assertRpIDHash(authData, expectedRPID); err != nil {
		return nil, err
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return nil, waErr("passkey user presence was not asserted")
	}
	if flags&0x04 == 0 {
		return nil, waErr("passkey user verification (biometric/PIN) is required")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	backedUp := flags&0x10 != 0

	if userHandleVal, ok := resp["userHandle"]; ok && userHandleVal != nil && len(expectedUserHandles) > 0 {
		if userHandle, ok := userHandleVal.(string); ok && userHandle != "" {
			decoded, err := decodeB64(userHandle, "userHandle")
			if err != nil {
				return nil, waErr("userHandle is malformed")
			}
			actual := shared.Base64URLEncode(decoded)
			matched := false
			for _, expected := range expectedUserHandles {
				if shared.ConstantTimeEqualStrings(actual, expected) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, waErr("passkey user handle did not match")
			}
		}
	}

	signature, err := decodeB64(resp["signature"], "signature")
	if err != nil {
		return nil, err
	}
	xBytes, err := shared.Base64URLDecode(publicKeyJWK.X)
	if err != nil {
		return nil, waErr("stored passkey public key is invalid")
	}
	yBytes, err := shared.Base64URLDecode(publicKeyJWK.Y)
	if err != nil {
		return nil, waErr("stored passkey public key is invalid")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, waErr("stored passkey public key is invalid")
	}
	pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	clientDataHash := sha256.Sum256(clientDataBytes)
	signed := make([]byte, 0, len(authData)+len(clientDataHash))
	signed = append(signed, authData...)
	signed = append(signed, clientDataHash[:]...)
	digest := sha256.Sum256(signed)
	valid := false
	if len(signature) == 64 {
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		valid = ecdsa.Verify(pub, digest[:], r, s)
	} else {
		valid = ecdsa.VerifyASN1(pub, digest[:], signature)
	}
	if !valid {
		return nil, waErr("passkey signature verification failed")
	}
	if (storedSignCount > 0 || signCount > 0) && int64(signCount) <= storedSignCount {
		return nil, waErr("passkey signature counter did not increase")
	}
	newSignCount := storedSignCount
	if int64(signCount) > newSignCount {
		newSignCount = int64(signCount)
	}
	return &AssertionResult{NewSignCount: newSignCount, BackedUp: backedUp}, nil
}

func ParsePublicKeyJWK(raw string) (PublicKeyJWK, error) {
	var jwk PublicKeyJWK
	if err := json.Unmarshal([]byte(raw), &jwk); err != nil {
		return PublicKeyJWK{}, errors.New("stored passkey public key is invalid")
	}
	return jwk, nil
}

func b64Encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

var _ = strings.TrimSpace
