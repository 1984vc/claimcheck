package relay

import (
	"net"
	"testing"
	"time"
)

func TestIsForbiddenRelayIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"192.0.0.1", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"fdaa:11f:4723::1", "fc00::1", "fe80::1", "ff02::1",
		"64:ff9b::7f00:1", "::ffff:127.0.0.1",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("invalid test ip %q", raw)
		}
		if !isForbiddenRelayIP(ip) {
			t.Errorf("expected %s to be blocked", raw)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "203.0.113.10", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("invalid test ip %q", raw)
		}
		if isForbiddenRelayIP(ip) {
			t.Errorf("expected %s to be allowed", raw)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter()
	for i := 0; i < 5; i++ {
		if !l.Allow("k", 5, time.Minute) {
			t.Fatalf("request %d unexpectedly limited", i+1)
		}
	}
	if l.Allow("k", 5, time.Minute) {
		t.Fatal("expected sixth request to be limited")
	}
	if !l.Allow("other", 5, time.Minute) {
		t.Fatal("expected unrelated key to be allowed")
	}
}
