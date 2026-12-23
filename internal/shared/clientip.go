package shared

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ParseTrustedProxies parses a comma-separated list of trusted proxy IPs and
// CIDRs (for example "127.0.0.1/32,10.0.0.0/8"). Forwarding headers are only
// honored when the transport peer matches one of these entries.
func ParseTrustedProxies(raw string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, part := range strings.Split(raw, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				continue
			}
			out = append(out, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(strings.Trim(token, "[]"))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out
}

func requestPeerAddr(r *http.Request) netip.Addr {
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return netip.Addr{}
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	} else {
		host = strings.Trim(host, "[]")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func isTrustedAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IsTrustedProxy reports whether the request's transport peer is one of the
// configured trusted proxies. It is used to decide whether forwarding headers
// (for example X-Forwarded-Proto) may be trusted.
func IsTrustedProxy(r *http.Request, trusted []netip.Prefix) bool {
	return isTrustedAddr(requestPeerAddr(r), trusted)
}

func parseForwardedAddr(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func rawRemoteHost(r *http.Request) string {
	raw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	if raw != "" {
		return raw
	}
	return "unknown"
}

// ClientIP returns the client address used for rate-limit keys and audit
// records. Forwarding headers are only trusted when the transport peer is in
// the configured trusted proxy list; otherwise the peer address is returned.
//
// For a trusted proxy peer, Fly-Client-IP and Cf-Connecting-IP are accepted
// when they parse as an IP address, and X-Forwarded-For is walked from right
// to left, skipping trusted hops, so a client cannot select its own bucket by
// prepending a value.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	peer := requestPeerAddr(r)
	if !isTrustedAddr(peer, trusted) {
		if peer.IsValid() {
			return peer.String()
		}
		return rawRemoteHost(r)
	}
	for _, header := range []string{"Fly-Client-IP", "Cf-Connecting-IP"} {
		if addr, ok := parseForwardedAddr(r.Header.Get(header)); ok {
			return addr.String()
		}
	}
	if raw := r.Header.Get("X-Forwarded-For"); raw != "" {
		parts := strings.Split(raw, ",")
		// Walk right to left, skipping configured proxy hops. If every valid
		// hop is a trusted proxy, fall back to the transport peer address.
		for i := len(parts) - 1; i >= 0; i-- {
			addr, ok := parseForwardedAddr(parts[i])
			if !ok || isTrustedAddr(addr, trusted) {
				continue
			}
			return addr.String()
		}
	}
	if peer.IsValid() {
		return peer.String()
	}
	return rawRemoteHost(r)
}
