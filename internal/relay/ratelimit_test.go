package relay

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"claimcheck/internal/shared"
)

func TestRelayClientIPTrust(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/pg/conn-x", nil)
	req.RemoteAddr = "198.51.100.9:4321"
	req.Header.Set("Fly-Client-IP", "198.51.100.1")
	req.Header.Set("Cf-Connecting-IP", "198.51.100.2")
	req.Header.Set("X-Forwarded-For", "198.51.100.3")
	if got := relayClientIP(req, nil); got != "198.51.100.9" {
		t.Fatalf("untrusted peer got %q, want peer address", got)
	}
	trusted := shared.ParseTrustedProxies("10.0.0.0/8")
	req.RemoteAddr = "10.0.0.5:4321"
	req.Header.Del("Fly-Client-IP")
	req.Header.Del("Cf-Connecting-IP")
	req.Header.Set("X-Forwarded-For", "198.51.100.3, 10.0.0.2")
	if got := relayClientIP(req, trusted); got != "198.51.100.3" {
		t.Fatalf("trusted proxy X-Forwarded-For got %q", got)
	}
}

func TestRateLimiterBoundsBuckets(t *testing.T) {
	l := newRateLimiter()
	for i := 0; i < maxRateLimitBuckets+500; i++ {
		l.Allow(fmt.Sprintf("key-%d", i), 600, time.Minute)
	}
	if len(l.buckets) > maxRateLimitBuckets {
		t.Fatalf("buckets grew to %d, want <= %d", len(l.buckets), maxRateLimitBuckets)
	}
}
