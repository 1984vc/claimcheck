package shared

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

var SecurityResponseHeaders = [][2]string{
	{"Cache-Control", "no-store"},
	{"X-Content-Type-Options", "nosniff"},
	{"Content-Security-Policy", "default-src 'none'; sandbox"},
	{"Referrer-Policy", "no-referrer"},
}

var HopByHopResponseHeaders = map[string]bool{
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

var HTMLResponseHeaders = [][2]string{
	{"Content-Type", "text/html; charset=utf-8"},
	{"Cache-Control", "no-store"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "same-origin"},
	{"X-Frame-Options", "DENY"},
	{"Strict-Transport-Security", "max-age=31536000; includeSubDomains"},
	{"Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"},
	{"Permissions-Policy", "camera=(), microphone=(), geolocation=()"},
}

var JSONResponseHeaders = [][2]string{
	{"Content-Type", "application/json; charset=utf-8"},
	{"Cache-Control", "no-store"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"Strict-Transport-Security", "max-age=31536000; includeSubDomains"},
}

func ApplyHeaders(w http.ResponseWriter, headers [][2]string) {
	for _, kv := range headers {
		w.Header().Set(kv[0], kv[1])
	}
}

func WriteJSON(w http.ResponseWriter, status int, value any) {
	ApplyHeaders(w, JSONResponseHeaders)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func WriteJSONHeaders(w http.ResponseWriter, status int, value any, extra map[string]string) {
	ApplyHeaders(w, JSONResponseHeaders)
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func WriteHTML(w http.ResponseWriter, status int, body string) {
	ApplyHeaders(w, HTMLResponseHeaders)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func WriteText(w http.ResponseWriter, status int, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func MustJSON(value any) []byte {
	b, err := json.Marshal(value)
	if err != nil {
		return []byte(`{}`)
	}
	return b
}

var redactTokenPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)vs_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}`), "vs_<redacted>"},
	{regexp.MustCompile(`(?i)va_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}`), "va_<redacted>"},
	{regexp.MustCompile(`(?i)vr_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}`), "vr_<redacted>"},
	{regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/=-]{8,}`), "Bearer <redacted>"},
	{regexp.MustCompile(`(?i)Basic\s+[A-Za-z0-9+/=]{8,}`), "Basic <redacted>"},
	{regexp.MustCompile(`agv_[A-Za-z0-9._~+/=-]{8,}`), "agv_<redacted>"},
}

func RedactSecrets(value string, activeSecrets ...string) string {
	out := value
	for _, p := range redactTokenPatterns {
		out = p.re.ReplaceAllString(out, p.repl)
	}
	for _, secret := range activeSecrets {
		if len(secret) >= 6 {
			out = strings.ReplaceAll(out, secret, "<redacted>")
		}
	}
	return out
}

func SanitizeErrorMessage(err error, activeSecrets ...string) string {
	if err == nil {
		return ""
	}
	out := RedactSecrets(err.Error(), activeSecrets...)
	runes := []rune(out)
	if len(runes) > 500 {
		out = string(runes[:500])
	}
	return out
}

func IsValidUTF8(data []byte) bool { return utf8.Valid(data) }
