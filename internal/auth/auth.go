package auth

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"claimcheck/internal/shared"
)

type Config struct {
	AccessTeamDomain     string
	AccessAud            string
	Environment          string
	DevAuthEmail         string
	AdminEmails          string
	AdminSubs            string
	AllowInsecureDevAuth bool
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtPayload struct {
	Sub   string          `json:"sub"`
	Email string          `json:"email"`
	Name  string          `json:"name"`
	Aud   json.RawMessage `json:"aud"`
	Iss   string          `json:"iss"`
	Iat   *float64        `json:"iat"`
	Nbf   *float64        `json:"nbf"`
	Exp   *float64        `json:"exp"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwksResponse struct {
	Keys []jwk `json:"keys"`
}

type jwksEntry struct {
	fetchedAt    time.Time
	lastForcedAt time.Time
	keys         []jwk
}

var (
	jwksMu     sync.Mutex
	jwksCache  = map[string]*jwksEntry{}
	httpClient = &http.Client{Timeout: 8 * time.Second}
	b64urlRe   = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

const (
	jwksTTL           = 5 * time.Minute
	jwksForceCooldown = 15 * time.Second
)

func AccessIssuer(teamDomain string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(teamDomain), "/")
	if trimmed == "" {
		return "", errors.New("ACCESS_TEAM_DOMAIN is empty")
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return "", errors.New("ACCESS_TEAM_DOMAIN must use https")
		}
		return u.Scheme + "://" + u.Host, nil
	}
	return "https://" + trimmed + ".cloudflareaccess.com", nil
}

func decodeB64URL(value string) ([]byte, error) {
	if !b64urlRe.MatchString(value) {
		return nil, errors.New("invalid base64url")
	}
	return base64.RawURLEncoding.DecodeString(value)
}

func fetchJwks(issuer string, force bool, now time.Time) ([]jwk, error) {
	jwksMu.Lock()
	entry := jwksCache[issuer]
	if entry != nil {
		if !force && now.Sub(entry.fetchedAt) < jwksTTL {
			keys := entry.keys
			jwksMu.Unlock()
			return keys, nil
		}
		if force && now.Sub(entry.lastForcedAt) < jwksForceCooldown {
			keys := entry.keys
			jwksMu.Unlock()
			return keys, nil
		}
		if force {
			entry.lastForcedAt = now
		}
	}
	jwksMu.Unlock()

	req, err := http.NewRequest(http.MethodGet, issuer+"/cdn-cgi/access/certs", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errors.New("could not fetch Access signing keys")
	}
	var data jwksResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, errors.New("Access signing keys response is malformed")
	}
	keys := make([]jwk, 0, len(data.Keys))
	for _, k := range data.Keys {
		if k.Kty == "RSA" && k.Kid != "" && k.N != "" && k.E != "" {
			keys = append(keys, k)
		}
	}
	jwksMu.Lock()
	fresh := &jwksEntry{fetchedAt: now, keys: keys}
	if entry != nil {
		fresh.lastForcedAt = entry.lastForcedAt
	}
	jwksCache[issuer] = fresh
	jwksMu.Unlock()
	return keys, nil
}

func VerifyAccessJWT(token, teamDomain, audience string, now time.Time) (*shared.Identity, error) {
	if token == "" || strings.TrimSpace(teamDomain) == "" || strings.TrimSpace(audience) == "" {
		return nil, errors.New("missing access configuration or token")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	headerBytes, err := decodeB64URL(parts[0])
	if err != nil {
		return nil, err
	}
	payloadBytes, err := decodeB64URL(parts[1])
	if err != nil {
		return nil, err
	}
	signature, err := decodeB64URL(parts[2])
	if err != nil {
		return nil, err
	}
	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "RS256" || header.Kid == "" {
		return nil, errors.New("unsupported jwt header")
	}
	var payload jwtPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, err
	}
	issuer, err := AccessIssuer(teamDomain)
	if err != nil {
		return nil, err
	}
	keys, err := fetchJwks(issuer, false, now)
	if err != nil {
		return nil, err
	}
	var found *jwk
	for i := range keys {
		if keys[i].Kid == header.Kid {
			found = &keys[i]
			break
		}
	}
	if found == nil {
		keys, err = fetchJwks(issuer, true, now)
		if err != nil {
			return nil, err
		}
		for i := range keys {
			if keys[i].Kid == header.Kid {
				found = &keys[i]
				break
			}
		}
	}
	if found == nil {
		return nil, errors.New("unknown signing key")
	}
	nBytes, err := decodeB64URL(found.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := decodeB64URL(found.E)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() || eBig.Int64() <= 1 || eBig.Int64() > 1<<31 {
		return nil, errors.New("invalid rsa exponent")
	}
	pub := &rsa.PublicKey{N: n, E: int(eBig.Int64())}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], signature); err != nil {
		return nil, errors.New("invalid signature")
	}

	var audList []string
	var audStr string
	if err := json.Unmarshal(payload.Aud, &audStr); err == nil {
		audList = []string{audStr}
	} else {
		_ = json.Unmarshal(payload.Aud, &audList)
	}
	nowSec := now.Unix()
	if payload.Iss != issuer {
		return nil, errors.New("issuer mismatch")
	}
	audOK := false
	for _, a := range audList {
		if a == audience {
			audOK = true
			break
		}
	}
	if !audOK {
		return nil, errors.New("audience mismatch")
	}
	if payload.Exp == nil || *payload.Exp <= float64(nowSec-5) {
		return nil, errors.New("token expired")
	}
	if payload.Nbf != nil && *payload.Nbf > float64(nowSec+5) {
		return nil, errors.New("token not yet valid")
	}
	if payload.Iat == nil || *payload.Iat > float64(nowSec+60) {
		return nil, errors.New("token missing or future iat")
	}
	email := strings.ToLower(strings.TrimSpace(payload.Email))
	if payload.Sub == "" || !strings.Contains(email, "@") {
		return nil, errors.New("token missing identity")
	}
	return &shared.Identity{
		Sub:    payload.Sub,
		Email:  email,
		Name:   payload.Name,
		Iat:    int64(*payload.Iat) * 1000,
		Source: "access",
	}, nil
}

func IsAccessConfigured(cfg Config) bool {
	return strings.TrimSpace(cfg.AccessTeamDomain) != "" && strings.TrimSpace(cfg.AccessAud) != ""
}

func Authenticate(r *http.Request, cfg Config) (*shared.Identity, error) {
	if IsAccessConfigured(cfg) {
		assertion := r.Header.Get("Cf-Access-Jwt-Assertion")
		if assertion == "" {
			return nil, nil
		}
		id, err := VerifyAccessJWT(assertion, cfg.AccessTeamDomain, cfg.AccessAud, time.Now())
		if err != nil {
			return nil, nil
		}
		return id, nil
	}
	if cfg.Environment != "development" && cfg.Environment != "test" {
		return nil, nil
	}
	if !cfg.AllowInsecureDevAuth {
		return nil, nil
	}
	email := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Dev-Email")))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(cfg.DevAuthEmail))
	}
	if !strings.Contains(email, "@") {
		return nil, nil
	}
	return &shared.Identity{
		Sub:    "dev:" + email,
		Email:  email,
		Name:   "Local development user",
		Iat:    time.Now().UnixMilli(),
		Source: "dev",
	}, nil
}

func IsAdmin(identity *shared.Identity, cfg Config) bool {
	if identity == nil {
		return false
	}
	for _, raw := range strings.Split(cfg.AdminEmails, ",") {
		if strings.EqualFold(strings.TrimSpace(raw), identity.Email) && strings.TrimSpace(raw) != "" {
			return true
		}
	}
	for _, raw := range strings.Split(cfg.AdminSubs, ",") {
		if strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) == identity.Sub {
			return true
		}
	}
	return false
}

func IsFreshIdentity(identity *shared.Identity, maxAge time.Duration) bool {
	if identity == nil {
		return false
	}
	if identity.Source == "dev" {
		return true
	}
	now := time.Now().UnixMilli()
	return now-identity.Iat <= maxAge.Milliseconds() && identity.Iat <= now+60_000
}

// LogoutURL builds a logout URL that clears both Access cookies: the
// application-domain token on appOrigin and the global session token on the
// team domain. Visiting only the team-domain logout leaves the application
// cookie in place, so the next request still appears signed in.
func LogoutURL(cfg Config, appOrigin, returnTo string) string {
	issuer, err := AccessIssuer(cfg.AccessTeamDomain)
	if err != nil {
		if strings.TrimSpace(returnTo) != "" {
			return returnTo
		}
		return "/"
	}
	appOrigin = strings.TrimRight(strings.TrimSpace(appOrigin), "/")
	if strings.TrimSpace(returnTo) == "" {
		returnTo = appOrigin + "/"
	}
	teamLogout := issuer + "/cdn-cgi/access/logout?returnTo=" + url.QueryEscape(returnTo)
	if u, err := url.Parse(appOrigin); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		appLogout := u.Scheme + "://" + u.Host + "/cdn-cgi/access/logout"
		return appLogout + "?returnTo=" + url.QueryEscape(teamLogout)
	}
	return teamLogout
}
