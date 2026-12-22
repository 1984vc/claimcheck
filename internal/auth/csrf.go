package auth

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"claimcheck/internal/shared"
)

var csrfTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type CsrfError struct{ Message string }

func (e *CsrfError) Error() string { return e.Message }

func ParseCookies(r *http.Request) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(r.Header.Get("Cookie"), ";") {
		idx := strings.IndexByte(part, '=')
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(part[:idx])
		value := strings.TrimSpace(part[idx+1:])
		if name != "" && value != "" {
			out[name] = value
		}
	}
	return out
}

func flushCookieHeader(w http.ResponseWriter, cookie *http.Cookie) {
	if cookie == nil {
		return
	}
	http.SetCookie(w, cookie)
}

func csrfCookieName(secure bool) string {
	if secure {
		return "__Host-vault_csrf"
	}
	return "vault_csrf"
}

func EnsureCSRF(r *http.Request, w http.ResponseWriter, secure bool) string {
	name := csrfCookieName(secure)
	existing := ParseCookies(r)[name]
	if existing != "" && csrfTokenRe.MatchString(existing) {
		return existing
	}
	token := shared.RandomToken(32)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   43200,
	})
	return token
}

func VerifyCSRF(r *http.Request, expectedOrigin string, headerToken string) error {
	origin := r.Header.Get("Origin")
	if origin != expectedOrigin {
		return &CsrfError{Message: "origin mismatch"}
	}
	if fetchSite := r.Header.Get("Sec-Fetch-Site"); fetchSite != "" && fetchSite != "same-origin" {
		return &CsrfError{Message: "fetch-site mismatch"}
	}
	secure := strings.HasPrefix(expectedOrigin, "https://")
	cookieName := csrfCookieName(secure)
	cookieToken := ParseCookies(r)[cookieName]
	token := headerToken
	if token == "" {
		token = r.Header.Get("X-CSRF-Token")
	}
	if cookieToken == "" || token == "" {
		return &CsrfError{Message: "missing csrf token"}
	}
	if !shared.ConstantTimeEqualStrings(cookieToken, token) {
		return &CsrfError{Message: "csrf token mismatch"}
	}
	return nil
}

// ParseOrigin validates an origin string (scheme://host[:port]).
func ParseOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid origin")
	}
	return u.Scheme + "://" + u.Host, nil
}
