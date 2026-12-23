package vault

import (
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"claimcheck/internal/auth"
	"claimcheck/internal/shared"
)

type Config struct {
	Environment          string
	Role                 string
	VaultPublicURL       string
	ProxyPublicURL       string
	VaultPublicHost      string
	ProxyPublicHost      string
	BlockedUpstreamHosts string
	AccessTeamDomain     string
	AccessAud            string
	AdminEmails          string
	AdminSubs            string
	WebAuthnRPID         string
	WebAuthnOrigin       string
	PendingTTLSeconds    int
	DeliveryTTLSeconds   int
	DefaultTTLSeconds    int
	DevAuthEmail         string
	TrustedProxies       []netip.Prefix
	AllowInsecureDevAuth bool
}

func envString(name string) string { return strings.TrimSpace(os.Getenv(name)) }

func envBool(name string) bool {
	switch strings.ToLower(envString(name)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envInt(name string, fallback int) int {
	raw := envString(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

func LoadConfig() Config {
	return Config{
		Environment:          envString("ENVIRONMENT"),
		Role:                 envString("VAULT_ROLE"),
		VaultPublicURL:       envString("VAULT_PUBLIC_URL"),
		ProxyPublicURL:       envString("PROXY_PUBLIC_URL"),
		VaultPublicHost:      envString("VAULT_PUBLIC_HOST"),
		ProxyPublicHost:      envString("PROXY_PUBLIC_HOST"),
		BlockedUpstreamHosts: envString("BLOCKED_UPSTREAM_HOSTS"),
		AccessTeamDomain:     envString("ACCESS_TEAM_DOMAIN"),
		AccessAud:            envString("ACCESS_AUD"),
		AdminEmails:          envString("ADMIN_EMAILS"),
		AdminSubs:            envString("ADMIN_SUBS"),
		WebAuthnRPID:         envString("WEBAUTHN_RP_ID"),
		WebAuthnOrigin:       envString("WEBAUTHN_ORIGIN"),
		PendingTTLSeconds:    clamp(envInt("PENDING_TTL_SECONDS", 600), 60, 3600),
		DeliveryTTLSeconds:   clamp(envInt("DELIVERY_TTL_SECONDS", 120), 30, 900),
		DefaultTTLSeconds:    clamp(envInt("DEFAULT_TTL_SECONDS", 300), 10, 3600),
		DevAuthEmail:         envString("DEV_AUTH_EMAIL"),
		TrustedProxies:       shared.ParseTrustedProxies(envString("TRUSTED_PROXIES")),
		AllowInsecureDevAuth: envBool("ALLOW_INSECURE_DEV_AUTH"),
	}
}

func clamp(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func (c Config) AuthConfig() auth.Config {
	return auth.Config{
		AccessTeamDomain:     c.AccessTeamDomain,
		AccessAud:            c.AccessAud,
		Environment:          c.Environment,
		DevAuthEmail:         c.DevAuthEmail,
		AdminEmails:          c.AdminEmails,
		AdminSubs:            c.AdminSubs,
		AllowInsecureDevAuth: c.AllowInsecureDevAuth,
	}
}

func (c Config) BlockedHosts() map[string]bool {
	hosts := map[string]bool{}
	for _, raw := range strings.Split(c.BlockedUpstreamHosts, ",") {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host != "" {
			hosts[host] = true
		}
	}
	addURLHost := func(raw string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		host := strings.ToLower(u.Hostname())
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			hosts[host] = true
		}
	}
	addURLHost(c.VaultPublicURL)
	addURLHost(c.ProxyPublicURL)
	for _, host := range []string{c.VaultPublicHost, c.ProxyPublicHost} {
		if strings.TrimSpace(host) != "" {
			hosts[strings.ToLower(strings.TrimSpace(host))] = true
		}
	}
	team := strings.TrimSpace(c.AccessTeamDomain)
	if team != "" {
		if strings.HasPrefix(team, "http://") || strings.HasPrefix(team, "https://") {
			addURLHost(team)
		} else {
			addURLHost("https://" + team + ".cloudflareaccess.com")
		}
	}
	return hosts
}

func firstCSV(value string) string {
	if idx := strings.IndexByte(value, ','); idx >= 0 {
		return value[:idx]
	}
	return value
}

func requestOrigin(r *http.Request, cfg Config) string {
	if raw := strings.TrimSpace(cfg.VaultPublicURL); raw != "" {
		if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	proto := ""
	if shared.IsTrustedProxy(r, cfg.TrustedProxies) {
		candidate := strings.ToLower(strings.TrimSpace(firstCSV(r.Header.Get("X-Forwarded-Proto"))))
		if candidate == "https" || candidate == "http" {
			proto = candidate
		}
	}
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else if strings.HasPrefix(cfg.VaultPublicURL, "https://") && strings.HasSuffix(strings.ToLower(r.Host), strings.ToLower(mustHost(cfg.VaultPublicURL))) {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host := strings.TrimSpace(cfg.VaultPublicHost)
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		host = mustHost(cfg.VaultPublicURL)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return proto + "://" + host
}

func mustHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func (c Config) PublicURLs(r *http.Request) (vaultURL, relayURL string) {
	vaultURL = strings.TrimRight(strings.TrimSpace(c.VaultPublicURL), "/")
	if vaultURL == "" {
		vaultURL = requestOrigin(r, c)
	}
	relayURL = strings.TrimRight(strings.TrimSpace(c.ProxyPublicURL), "/")
	if relayURL == "" {
		relayURL = vaultURL
	}
	return vaultURL, relayURL
}

func (a *App) clientIP(r *http.Request) string {
	return shared.ClientIP(r, a.cfg.TrustedProxies)
}

func writeDenied(w http.ResponseWriter, reason string, status int) {
	shared.WriteJSON(w, status, map[string]string{"error": "denied", "reason": reason})
}
