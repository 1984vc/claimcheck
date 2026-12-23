package shared

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestParseTrustedProxies(t *testing.T) {
	prefixes := ParseTrustedProxies(" 127.0.0.1/32, 10.0.0.0/8,not-an-ip,,2001:db8::1 ")
	if len(prefixes) != 3 {
		t.Fatalf("unexpected prefixes: %#v", prefixes)
	}
	if !prefixes[0].Contains(mustAddr(t, "127.0.0.1")) {
		t.Fatal("single IP /32 missing")
	}
	if !prefixes[1].Contains(mustAddr(t, "10.4.5.6")) {
		t.Fatal("CIDR missing")
	}
	if !prefixes[2].Contains(mustAddr(t, "2001:db8::1")) {
		t.Fatal("IPv6 /128 missing")
	}
}

func TestClientIPIgnoresSpoofedHeadersFromUntrustedPeer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.9:4321"
	req.Header.Set("Fly-Client-IP", "198.51.100.1")
	req.Header.Set("Cf-Connecting-IP", "198.51.100.2")
	req.Header.Set("X-Forwarded-For", "198.51.100.3, 10.0.0.1")
	if got := ClientIP(req, nil); got != "198.51.100.9" {
		t.Fatalf("untrusted peer got %q, want peer address", got)
	}
	trusted := ParseTrustedProxies("10.0.0.0/8")
	if got := ClientIP(req, trusted); got != "198.51.100.9" {
		t.Fatalf("peer outside trusted range got %q, want peer address", got)
	}
}

func TestClientIPTrustedProxyHeaders(t *testing.T) {
	trusted := ParseTrustedProxies("10.0.0.0/8")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:4321"
	req.Header.Set("Fly-Client-IP", "198.51.100.1")
	req.Header.Set("Cf-Connecting-IP", "198.51.100.2")
	if got := ClientIP(req, trusted); got != "198.51.100.1" {
		t.Fatalf("Fly-Client-IP precedence got %q", got)
	}
	req.Header.Del("Fly-Client-IP")
	if got := ClientIP(req, trusted); got != "198.51.100.2" {
		t.Fatalf("Cf-Connecting-IP got %q", got)
	}
	req.Header.Del("Cf-Connecting-IP")
	req.Header.Set("X-Forwarded-For", "203.0.113.50, 198.51.100.9, 10.0.0.2")
	if got := ClientIP(req, trusted); got != "198.51.100.9" {
		t.Fatalf("X-Forwarded-For right-to-left walk got %q", got)
	}
}

func TestClientIPIgnoresMalformedForwardedHeaders(t *testing.T) {
	trusted := ParseTrustedProxies("10.0.0.0/8")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:4321"
	req.Header.Set("Fly-Client-IP", "not-an-ip")
	req.Header.Set("Cf-Connecting-IP", "198.51.100.2:443")
	req.Header.Set("X-Forwarded-For", "also-bad, 10.0.0.9")
	if got := ClientIP(req, trusted); got != "198.51.100.2" {
		t.Fatalf("malformed headers got %q, want parsed Cf-Connecting-IP", got)
	}
	req.Header.Del("Cf-Connecting-IP")
	if got := ClientIP(req, trusted); got != "10.0.0.5" {
		t.Fatalf("all-trusted X-Forwarded-For got %q, want peer address", got)
	}
}

func TestClientIPIPv6Unmaps(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[::ffff:198.51.100.7]:9999"
	if got := ClientIP(req, nil); got != "198.51.100.7" {
		t.Fatalf("IPv4-mapped IPv6 got %q", got)
	}
}

func mustAddr(t *testing.T, raw string) netip.Addr {
	t.Helper()
	parsed, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
