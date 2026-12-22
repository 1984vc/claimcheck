package crypto

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"

	"claimcheck/internal/shared"
)

type KeyringError struct{ Message string }

func (e *KeyringError) Error() string { return e.Message }

type VaultKey struct {
	ID         string `json:"id"`
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
}

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

func ParseKeyConfig(raw string) (*VaultKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, &KeyringError{Message: "vault key is not configured"}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return nil, &KeyringError{Message: "vault key binding is not valid JSON"}
	}
	if obj == nil {
		return nil, &KeyringError{Message: "vault key binding must be a JSON object"}
	}
	id, ok := obj["id"].(string)
	if !ok || !keyIDRe.MatchString(id) {
		return nil, &KeyringError{Message: "vault key id is invalid"}
	}
	pub, okPub := obj["publicKey"].(string)
	priv, okPriv := obj["privateKey"].(string)
	if !okPub || !okPriv {
		return nil, &KeyringError{Message: "vault key needs publicKey and privateKey"}
	}
	pubBytes, err := shared.Base64URLDecode(pub)
	if err != nil {
		return nil, &KeyringError{Message: "vault key is not valid base64url"}
	}
	privBytes, err := shared.Base64URLDecode(priv)
	if err != nil {
		return nil, &KeyringError{Message: "vault key is not valid base64url"}
	}
	if len(pubBytes) != 32 || len(privBytes) != 32 {
		return nil, &KeyringError{Message: "X25519 keys must be 32 bytes"}
	}
	return &VaultKey{ID: id, PublicKey: pub, PrivateKey: priv}, nil
}

type Keyring struct {
	keys    map[string]*VaultKey
	current *VaultKey
}

func LoadKeyringFromEnv() (*Keyring, error) {
	return LoadKeyring(os.Getenv("VAULT_KEY_CURRENT"), os.Getenv("VAULT_KEY_PREVIOUS"))
}

func LoadKeyring(currentRaw, previousRaw string) (*Keyring, error) {
	currentRaw = strings.TrimSpace(currentRaw)
	if currentRaw == "" {
		return nil, &KeyringError{Message: "VAULT_KEY_CURRENT is not configured"}
	}
	current, err := ParseKeyConfig(currentRaw)
	if err != nil {
		return nil, err
	}
	keys := map[string]*VaultKey{current.ID: current}
	if strings.TrimSpace(previousRaw) != "" {
		previous, err := ParseKeyConfig(previousRaw)
		if err != nil {
			return nil, err
		}
		if _, exists := keys[previous.ID]; !exists {
			keys[previous.ID] = previous
		}
	}
	return &Keyring{keys: keys, current: current}, nil
}

func (k *Keyring) CurrentPublicKey() (kid, publicKey string) {
	return k.current.ID, k.current.PublicKey
}

func (k *Keyring) openRecord(envelope *SealedEnvelope, input shared.RecordAadInput) ([]byte, error) {
	key, ok := k.keys[envelope.Kid]
	if !ok {
		return nil, envErr("unknown vault key id")
	}
	pt, err := OpenWithPrivateKey(envelope, key.PrivateKey, shared.RecordAad(input))
	if err == nil {
		return pt, nil
	}
	if !IsEnvelopeError(err) {
		return nil, err
	}
	return OpenWithPrivateKey(envelope, key.PrivateKey, shared.LegacyRecordAad(input))
}

func (k *Keyring) DecryptRecord(rawEnvelope any, connectionID string, version int, service, kind string, blockedHosts map[string]bool) (*shared.SealedBody, error) {
	envelope, err := ParseEnvelope(rawEnvelope)
	if err != nil {
		return nil, err
	}
	aadInput := shared.RecordAadInput{
		ConnectionID: connectionID,
		Version:      version,
		Service:      service,
		Kind:         kind,
		Kid:          envelope.Kid,
	}
	pt, err := k.openRecord(envelope, aadInput)
	if err != nil {
		return nil, err
	}
	var parsed any
	if err := json.Unmarshal(pt, &parsed); err != nil {
		return nil, envErr("sealed record is not valid JSON")
	}
	var body *shared.SealedBody
	switch kind {
	case "postgres":
		body, err = shared.NormalizePostgresBody(parsed, blockedHosts)
	case "http":
		body, err = shared.NormalizeHttpBody(parsed, blockedHosts)
	default:
		return nil, envErr("sealed record has unsupported kind")
	}
	if err != nil {
		return nil, err
	}
	if body.Service != service || body.Kind != kind {
		return nil, envErr("sealed record does not match declared metadata")
	}
	return body, nil
}

func (k *Keyring) OpenRecord(envelope *SealedEnvelope, connectionID string, version int, service, kind string, blockedHosts map[string]bool) (*shared.SealedBody, error) {
	return k.DecryptRecord(envelopeJSON(envelope), connectionID, version, service, kind, blockedHosts)
}

func envelopeJSON(e *SealedEnvelope) map[string]any {
	return map[string]any{"v": float64(e.V), "kid": e.Kid, "enc": e.Enc, "ct": e.Ct}
}

func IsKeyringError(err error) bool {
	_, ok := err.(*KeyringError)
	return ok
}
