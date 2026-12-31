package relay

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// errBlockedUpstreamAddress is returned before a TCP connect when DNS resolved
// an upstream hostname to a loopback, private, link-local, multicast, or
// otherwise non-public address.
var errBlockedUpstreamAddress = errors.New("upstream address is not allowed")

// allowLoopbackUpstreams is injected only by the test relay build
// (scripts/build-relay.mjs) so integration tests can use local mock upstreams.
// Release builds leave it empty and always block loopback targets.
var allowLoopbackUpstreams = ""

func isForbiddenRelayIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 0.0.0.0/8 "this network", 100.64.0.0/10 CGNAT, 192.0.0.0/24 IETF
		// protocol assignments, 198.18.0.0/15 benchmarking, 240.0.0.0/4 reserved.
		if v4[0] == 0 {
			return true
		}
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
			return true
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
		if v4[0] >= 240 {
			return true
		}
		return false
	}
	// Block IPv4-embedded and NAT64 forms of private/loopback IPv4 targets.
	if len(ip) == net.IPv6len {
		if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
			return true
		}
	}
	return false
}

func safeDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedUpstreamAddress
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errBlockedUpstreamAddress
	}
	if isForbiddenRelayIP(ip) {
		if allowLoopbackUpstreams == "1" && ip.IsLoopback() {
			return nil
		}
		return errBlockedUpstreamAddress
	}
	return nil
}

func newSafeDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   safeDialControl,
	}
}

func safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return newSafeDialer(5*time.Second).DialContext(ctx, network, address)
}
