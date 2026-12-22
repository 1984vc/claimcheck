package webauthn

import (
	"crypto/sha256"
	"net/url"
	"strings"

	"claimcheck/internal/shared"
)

type Config struct {
	RPID   string
	Origin string
	RPName string
}

type ConfigInput struct {
	PublicURL string
	RPID      string
	Origin    string
}

func LoadConfig(input ConfigInput) (Config, error) {
	publicURL := strings.TrimSpace(input.PublicURL)
	origin := strings.TrimRight(strings.TrimSpace(input.Origin), "/")
	derivedHost := ""
	if publicURL != "" {
		parsed, err := url.Parse(publicURL)
		if err == nil {
			if origin == "" {
				origin = parsed.Scheme + "://" + parsed.Host
			}
			derivedHost = strings.ToLower(parsed.Hostname())
		}
	}
	if origin == "" {
		return Config{}, &WebAuthnError{Message: "WebAuthn origin is not configured"}
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Host == "" {
		return Config{}, &WebAuthnError{Message: "WebAuthn origin is invalid"}
	}
	if parsedOrigin.Scheme != "https" && parsedOrigin.Hostname() != "localhost" && parsedOrigin.Hostname() != "127.0.0.1" {
		return Config{}, &WebAuthnError{Message: "WebAuthn origin must use https"}
	}
	rpID := strings.ToLower(strings.TrimSpace(input.RPID))
	if rpID == "" {
		rpID = derivedHost
	}
	if rpID == "" {
		rpID = strings.ToLower(parsedOrigin.Hostname())
	}
	return Config{
		RPID:   rpID,
		Origin: parsedOrigin.Scheme + "://" + parsedOrigin.Host,
		RPName: "Claimcheck",
	}, nil
}

func userIdDigest(input string) string {
	sum := sha256.Sum256([]byte(input))
	return shared.Base64URLEncode(sum[:])
}

func WebauthnUserID(userID string) string {
	return userIdDigest("claimcheck:user:" + userID)
}

func LegacyWebauthnUserID(userID string) string {
	return userIdDigest("secret-vault:user:" + userID)
}
