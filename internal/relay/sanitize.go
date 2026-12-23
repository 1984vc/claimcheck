package relay

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	redactTokenPatterns = []struct {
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
)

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
	raw := err.Error()
	var pgErr *PgWireError
	if errors.As(err, &pgErr) {
		raw = pgErr.Message
	}
	out := RedactSecrets(raw, activeSecrets...)
	runes := []rune(out)
	if len(runes) > 500 {
		out = string(runes[:500])
	}
	return out
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprint(err)
}
