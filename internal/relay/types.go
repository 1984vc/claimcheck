package relay

import (
	"encoding/json"
	"fmt"
	"net/netip"
)

const (
	connectionIDPattern = `^[a-z0-9][a-z0-9-]{1,62}$`
	sessionTokenHeader  = "X-Vault-Session"
	sqlMaxStatements    = 20
	sqlDefaultMaxRows   = 1000
	sqlMaxMaxRows       = 5000
	sqlMaxResponseChars = 2_000_000
)

var securityResponseHeaders = [][2]string{
	{"Cache-Control", "no-store"},
	{"X-Content-Type-Options", "nosniff"},
	{"Content-Security-Policy", "default-src 'none'; sandbox"},
	{"Referrer-Policy", "no-referrer"},
}

var hopByHopResponseHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"set-cookie":          true,
	"set-cookie2":         true,
}

const (
	pgSSLRequest    = 80877103
	pgCancelRequest = 80877102
	pgProtocolV3    = 196608
)

type Config struct {
	VaultURL       string
	RelayToken     string
	Port           int
	Host           string
	RecheckMS      int
	IdleMS         int
	PingMS         int
	PongMS         int
	HandshakeMS    int
	AuthTimeoutMS  int
	MaxTunnels     int
	TrustedProxies []netip.Prefix
}

type AuthorizeInput struct {
	SessionToken string `json:"sessionToken"`
	Connection   string `json:"connection"`
	Method       string `json:"method"`
	RawPath      string `json:"rawPath"`
	RawQuery     string `json:"rawQuery"`
	Mode         string `json:"mode,omitempty"`
}

type HTTPPlan struct {
	Kind                  string            `json:"kind"`
	ConnectionID          string            `json:"connectionId"`
	URL                   string            `json:"url"`
	Method                string            `json:"method"`
	Headers               map[string]string `json:"headers"`
	AllowedRequestHeaders []string          `json:"allowedRequestHeaders"`
	MaxBodyBytes          int64             `json:"maxBodyBytes"`
	TimeoutMs             int               `json:"timeoutMs"`
}

type SQLPlan struct {
	Kind         string `json:"kind"`
	ConnectionID string `json:"connectionId"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Database     string `json:"database"`
	User         string `json:"user"`
	Password     string `json:"password"`
	SSLMode      string `json:"sslMode"`
	MaxBodyBytes int64  `json:"maxBodyBytes"`
	TimeoutMs    int    `json:"timeoutMs"`
	ExpiresAt    *int64 `json:"expiresAt,omitempty"`
}

type AuthorizeResult struct {
	Allow  bool
	Reason string
	Plan   json.RawMessage
}

type deniedError struct {
	Reason string
}

func (e *deniedError) Error() string {
	return e.Reason
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{}`)
	}
	return b
}

func planKind(raw json.RawMessage) (string, error) {
	var env struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("invalid plan: %w", err)
	}
	return env.Kind, nil
}
