package shared

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
)

var b64urlRe = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

func Base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func Base64URLDecode(value string) ([]byte, error) {
	if !b64urlRe.MatchString(value) {
		return nil, errors.New("invalid base64url")
	}
	out, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("invalid base64url")
	}
	return out, nil
}

func BytesToHex(data []byte) string {
	return hex.EncodeToString(data)
}

func SHA256Base64URL(value string) string {
	sum := sha256.Sum256([]byte(value))
	return Base64URLEncode(sum[:])
}

func SHA256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func RandomToken(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return Base64URLEncode(buf)
}

func RandomBytes(n int) []byte {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return buf
}

func ConstantTimeEqualStrings(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func ConstantTimeEqualBytes(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
