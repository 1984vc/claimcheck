package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"claimcheck/internal/shared"
)

const MaxEnvelopeChars = 65_536

var envelopeKidRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

type EnvelopeError struct{ Message string }

func (e *EnvelopeError) Error() string { return e.Message }

func envErr(message string) error { return &EnvelopeError{Message: message} }

type SealedEnvelope struct {
	V   int    `json:"v"`
	Kid string `json:"kid"`
	Enc string `json:"enc"`
	Ct  string `json:"ct"`
}

func ParseEnvelope(raw any) (*SealedEnvelope, error) {
	var value map[string]any
	switch v := raw.(type) {
	case string:
		if len(v) > MaxEnvelopeChars {
			return nil, envErr("sealed envelope is too large")
		}
		if err := json.Unmarshal([]byte(v), &value); err != nil {
			return nil, envErr("sealed envelope is not valid JSON")
		}
	case []byte:
		if len(v) > MaxEnvelopeChars {
			return nil, envErr("sealed envelope is too large")
		}
		if err := json.Unmarshal(v, &value); err != nil {
			return nil, envErr("sealed envelope is not valid JSON")
		}
	case map[string]any:
		value = v
	default:
		return nil, envErr("sealed envelope must be an object")
	}
	if value == nil {
		return nil, envErr("sealed envelope must be an object")
	}
	vNum, ok := numberToInt(value["v"])
	if !ok || vNum != 1 {
		return nil, envErr("unsupported envelope version")
	}
	kid, ok := value["kid"].(string)
	if !ok || !envelopeKidRe.MatchString(kid) {
		return nil, envErr("invalid envelope key id")
	}
	enc, okEnc := value["enc"].(string)
	ct, okCt := value["ct"].(string)
	if !okEnc || !okCt {
		return nil, envErr("invalid envelope fields")
	}
	encBytes, err := shared.Base64URLDecode(enc)
	if err != nil {
		return nil, envErr("invalid envelope encoding")
	}
	ctBytes, err := shared.Base64URLDecode(ct)
	if err != nil {
		return nil, envErr("invalid envelope encoding")
	}
	if len(encBytes) != 32 {
		return nil, envErr("invalid encapsulated key length")
	}
	if len(ctBytes) < 17 || len(ctBytes) > MaxEnvelopeChars {
		return nil, envErr("invalid ciphertext length")
	}
	return &SealedEnvelope{V: 1, Kid: kid, Enc: enc, Ct: ct}, nil
}

func numberToInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case float64:
		if v != float64(int(v)) {
			return 0, false
		}
		return int(v), true
	case json.Number:
		i, err := v.Int64()
		return int(i), err == nil
	case int:
		return v, true
	default:
		return 0, false
	}
}

func SerializeEnvelope(envelope *SealedEnvelope) string {
	b, _ := json.Marshal(envelope)
	return string(b)
}

// hpke base mode, suite DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM
var (
	suiteID     = append([]byte("HPKE"), 0x00, 0x20, 0x00, 0x01, 0x00, 0x02)
	kemSuiteID  = append([]byte("KEM"), 0x00, 0x20)
	hpkeVersion = []byte("HPKE-v1")
)

func labeledExtract(suiteID, salt []byte, label string, ikm []byte) []byte {
	info := make([]byte, 0, len(hpkeVersion)+len(suiteID)+len(label)+len(ikm))
	info = append(info, hpkeVersion...)
	info = append(info, suiteID...)
	info = append(info, []byte(label)...)
	info = append(info, ikm...)
	out, err := hkdf.Extract(sha256.New, info, salt)
	if err != nil {
		panic(err)
	}
	return out
}

func labeledExpand(suiteID, prk []byte, label string, info []byte, length int) []byte {
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(length))
	buf := make([]byte, 0, 2+len(hpkeVersion)+len(suiteID)+len(label)+len(info))
	buf = append(buf, l...)
	buf = append(buf, hpkeVersion...)
	buf = append(buf, suiteID...)
	buf = append(buf, []byte(label)...)
	buf = append(buf, info...)
	out, err := hkdf.Expand(sha256.New, prk, string(buf), length)
	if err != nil {
		panic(err)
	}
	return out
}

func kemEncap(recipientPub []byte) (sharedSecret, enc []byte, err error) {
	curve := ecdh.X25519()
	pubKey, err := curve.NewPublicKey(recipientPub)
	if err != nil {
		return nil, nil, envErr("failed to decrypt sealed record")
	}
	ephemeral, err := curve.GenerateKey(nil)
	if err != nil {
		return nil, nil, envErr("failed to decrypt sealed record")
	}
	dh, err := ephemeral.ECDH(pubKey)
	if err != nil {
		return nil, nil, envErr("failed to decrypt sealed record")
	}
	enc = ephemeral.PublicKey().Bytes()
	kemContext := append(append([]byte{}, enc...), recipientPub...)
	eaePrk := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	sharedSecret = labeledExpand(kemSuiteID, eaePrk, "shared_secret", kemContext, 32)
	return sharedSecret, enc, nil
}

func kemDecap(recipientPriv []byte, enc []byte) (sharedSecret []byte, err error) {
	curve := ecdh.X25519()
	privKey, err := curve.NewPrivateKey(recipientPriv)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	encPub, err := curve.NewPublicKey(enc)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	dh, err := privKey.ECDH(encPub)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	recipientPub := privKey.PublicKey().Bytes()
	kemContext := append(append([]byte{}, enc...), recipientPub...)
	eaePrk := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	sharedSecret = labeledExpand(kemSuiteID, eaePrk, "shared_secret", kemContext, 32)
	return sharedSecret, nil
}

func keySchedule(sharedSecret []byte) (key, baseNonce []byte, err error) {
	pskIDHash := labeledExtract(suiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(suiteID, nil, "info_hash", nil)
	ksContext := make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
	ksContext = append(ksContext, 0) // base mode
	ksContext = append(ksContext, pskIDHash...)
	ksContext = append(ksContext, infoHash...)
	secret := labeledExtract(suiteID, sharedSecret, "secret", nil)
	key = labeledExpand(suiteID, secret, "key", ksContext, 32)
	baseNonce = labeledExpand(suiteID, secret, "base_nonce", ksContext, 12)
	// exporter secret is not needed for single-shot seal/open
	return key, baseNonce, nil
}

// SealToPublicKey seals plaintext to a raw 32-byte X25519 public key.
func SealToPublicKey(plaintext []byte, recipientPublicKeyB64, kid string, aad []byte) (*SealedEnvelope, error) {
	pub, err := shared.Base64URLDecode(recipientPublicKeyB64)
	if err != nil || len(pub) != 32 {
		return nil, envErr("invalid recipient public key")
	}
	sharedSecret, enc, err := kemEncap(pub)
	if err != nil {
		return nil, err
	}
	key, nonce, err := keySchedule(sharedSecret)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, envErr("failed to encrypt")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, envErr("failed to encrypt")
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return &SealedEnvelope{
		V:   1,
		Kid: kid,
		Enc: shared.Base64URLEncode(enc),
		Ct:  shared.Base64URLEncode(ct),
	}, nil
}

// OpenWithPrivateKey opens an envelope with a raw 32-byte X25519 private key.
func OpenWithPrivateKey(envelope *SealedEnvelope, recipientPrivateKeyB64 string, aad []byte) ([]byte, error) {
	priv, err := shared.Base64URLDecode(recipientPrivateKeyB64)
	if err != nil || len(priv) != 32 {
		return nil, envErr("failed to decrypt sealed record")
	}
	enc, err := shared.Base64URLDecode(envelope.Enc)
	if err != nil || len(enc) != 32 {
		return nil, envErr("failed to decrypt sealed record")
	}
	ct, err := shared.Base64URLDecode(envelope.Ct)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	sharedSecret, err := kemDecap(priv, enc)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	key, nonce, err := keySchedule(sharedSecret)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, envErr("failed to decrypt sealed record")
	}
	return pt, nil
}

// GenerateKeyConfig creates a fresh X25519 key pair in @hpke raw 32-byte format.
func GenerateKeyConfig(id string) (*VaultKey, error) {
	if !envelopeKidRe.MatchString(id) {
		return nil, &KeyringError{Message: fmt.Sprintf("vault key id is invalid: %s", id)}
	}
	priv, err := ecdh.X25519().GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	return &VaultKey{
		ID:         id,
		PublicKey:  shared.Base64URLEncode(priv.PublicKey().Bytes()),
		PrivateKey: shared.Base64URLEncode(priv.Bytes()),
	}, nil
}

func IsEnvelopeError(err error) bool {
	var e *EnvelopeError
	return errors.As(err, &e)
}
