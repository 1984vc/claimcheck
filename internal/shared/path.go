package shared

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

type PathValidationError struct{ Message string }

func (e *PathValidationError) Error() string { return e.Message }

func pathErr(message string) error { return &PathValidationError{Message: message} }

var (
	forbiddenPathPattern = regexp.MustCompile(`(?i)\.\.|\\|%(?:2e|2f|5c|00)`)
	controlPattern       = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// ValidateRelativePath validates an untrusted path relative to the connection
// route (no leading connection prefix). Rejects traversal, encoded separators,
// backslashes, NUL/control characters, and fragments.
func ValidateRelativePath(rawPath string) (string, error) {
	if len(rawPath) > 4096 {
		return "", pathErr("path is too long")
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", pathErr("path must start with /")
	}
	if strings.Contains(rawPath, "#") || strings.Contains(rawPath, "?") || controlPattern.MatchString(rawPath) {
		return "", pathErr("path contains disallowed characters")
	}
	if forbiddenPathPattern.MatchString(rawPath) {
		return "", pathErr("path contains a forbidden sequence")
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", pathErr("path is not valid percent-encoding")
	}
	if forbiddenPathPattern.MatchString(decoded) || controlPattern.MatchString(decoded) {
		return "", pathErr("path contains a forbidden sequence after decoding")
	}
	return rawPath, nil
}

// ValidateRawQuery validates the raw query including the leading '?' (or empty).
func ValidateRawQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	if !strings.HasPrefix(rawQuery, "?") {
		return "", pathErr("query must start with ?")
	}
	if len(rawQuery) > 4096 {
		return "", pathErr("query is too long")
	}
	if strings.Contains(rawQuery, "#") || controlPattern.MatchString(rawQuery) {
		return "", pathErr("query contains disallowed characters")
	}
	return rawQuery, nil
}

func BuildTargetURL(origin, basePath, relativePath, rawQuery string) (string, error) {
	validatedQuery, err := ValidateRawQuery(rawQuery)
	if err != nil {
		return "", err
	}
	suffix := strings.TrimLeft(relativePath, "/")
	if basePath != "/" {
		withoutSlash := strings.TrimSuffix(basePath, "/")
		if relativePath == withoutSlash || relativePath == withoutSlash+"/" {
			suffix = ""
		} else if strings.HasPrefix(relativePath, basePath) {
			suffix = strings.TrimLeft(strings.TrimPrefix(relativePath, basePath), "/")
		}
	}
	joined := basePath + suffix
	targetText := origin + joined + validatedQuery
	u, err := url.Parse(targetText)
	if err != nil {
		return "", pathErr("invalid target url")
	}
	targetOrigin := u.Scheme + "://" + u.Host
	if targetOrigin != origin {
		return "", pathErr("target origin changed")
	}
	if !strings.HasPrefix(u.EscapedPath(), basePath) {
		return "", pathErr("target escaped base path")
	}
	return targetText, nil
}

func SplitRawRequestURL(rawURL string) (rawPath, rawQuery string, err error) {
	schemeIdx := strings.Index(rawURL, "://")
	if schemeIdx < 0 {
		return "", "", pathErr("missing scheme")
	}
	authorityStart := schemeIdx + 3
	authorityEnd := strings.IndexByte(rawURL[authorityStart:], '/')
	if authorityEnd < 0 {
		return "/", "", nil
	}
	rest := rawURL[authorityStart+authorityEnd:]
	if strings.Contains(rest, "#") {
		return "", "", pathErr("fragments are not allowed")
	}
	if q := strings.IndexByte(rest, '?'); q >= 0 {
		return rest[:q], rest[q:], nil
	}
	return rest, "", nil
}

func IsPathValidationError(err error) bool {
	var pe *PathValidationError
	return errors.As(err, &pe)
}
