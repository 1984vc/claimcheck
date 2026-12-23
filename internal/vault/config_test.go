package vault

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"claimcheck/internal/shared"
)

func TestRequestOriginTrustsForwardedProtoOnlyFromTrustedProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://vault.example/approve/x", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.RemoteAddr = "198.51.100.20:1234"
	cfg := Config{VaultPublicHost: "vault.example"}
	if got := requestOrigin(req, cfg); got != "http://vault.example" {
		t.Fatalf("untrusted X-Forwarded-Proto honored: %q", got)
	}
	cfg.TrustedProxies = shared.ParseTrustedProxies("10.0.0.0/8")
	req.RemoteAddr = "10.0.0.5:1234"
	if got := requestOrigin(req, cfg); got != "https://vault.example" {
		t.Fatalf("trusted X-Forwarded-Proto not honored: %q", got)
	}
}
