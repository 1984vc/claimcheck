package shared

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	ConnectionIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	ServiceRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	CapabilityRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	HeaderNameRe      = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	UUIDRe            = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	SessionTokenRe    = regexp.MustCompile(`^vs_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$`)
	AgentTokenRe      = regexp.MustCompile(`(?i)^va_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$`)
	RelayTokenRe      = regexp.MustCompile(`^vr_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$`)
	KeyIDRe           = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
	InjectionSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,30}$`)
	ControlCharsRe    = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	OriginIPRe        = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
)

var SafeRequestHeaders = []string{"Accept", "Content-Type", "If-Match", "If-None-Match", "User-Agent", "Prefer"}

var ReadMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

var AllowedMethods = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

var forbiddenInjectionHeaders = map[string]bool{
	"host": true, "cookie": true, "origin": true, "referer": true, "connection": true,
	"content-length": true, "transfer-encoding": true, "upgrade": true, "te": true,
	"trailer": true, "forwarded": true, "x-forwarded-for": true, "x-forwarded-host": true,
	"x-forwarded-proto": true, "x-real-ip": true, "true-client-ip": true,
	"x-http-method-override": true, "x-method-override": true, "x-vault-session": true,
}

func CanonicalService(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func IsForbiddenInjectionHeader(name string) bool {
	lower := strings.ToLower(name)
	if forbiddenInjectionHeaders[lower] {
		return true
	}
	return strings.HasPrefix(lower, "proxy-") || strings.HasPrefix(lower, "x-vault-") || strings.HasPrefix(lower, "cf-")
}

func RiskForCapability(name string, methods []string) string {
	if strings.Contains(name, "admin") {
		return "admin"
	}
	for _, m := range methods {
		if !ReadMethods[m] {
			return "write"
		}
	}
	return "read"
}

func IsHighRisk(risk string) bool {
	return risk == "write" || risk == "admin" || risk == "sql"
}

type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func validationErr(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

type CapabilityInfo struct {
	Methods []string `json:"methods"`
	Risk    string   `json:"risk"`
}

type CapabilityMap map[string]CapabilityInfo

type Injection struct {
	Header string `json:"header"`
	Scheme string `json:"scheme"`
	Secret string `json:"secret"`
}

type SealedBody struct {
	V                     int           `json:"v"`
	Kind                  string        `json:"kind"`
	Service               string        `json:"service"`
	Origin                string        `json:"origin,omitempty"`
	BasePath              string        `json:"basePath,omitempty"`
	Injection             *Injection    `json:"injection,omitempty"`
	Capabilities          CapabilityMap `json:"capabilities"`
	MaxTtlSeconds         int           `json:"maxTtlSeconds"`
	DefaultTtlSeconds     int           `json:"defaultTtlSeconds"`
	AllowedRequestHeaders []string      `json:"allowedRequestHeaders,omitempty"`
	MaxBodyBytes          int64         `json:"maxBodyBytes"`
	RequirePasskey        bool          `json:"requirePasskey"`
	Host                  string        `json:"host,omitempty"`
	Port                  int           `json:"port,omitempty"`
	Database              string        `json:"database,omitempty"`
	User                  string        `json:"user,omitempty"`
	Password              string        `json:"password,omitempty"`
	SSLMode               string        `json:"sslMode,omitempty"`
	TimeoutMs             int           `json:"timeoutMs,omitempty"`
}

func (b *SealedBody) InjectionHeaderValue() string {
	if b.Injection == nil {
		return ""
	}
	if b.Injection.Scheme != "" {
		return b.Injection.Scheme + " " + b.Injection.Secret
	}
	return b.Injection.Secret
}

func ValidateOrigin(rawOrigin string, blockedHosts map[string]bool) (string, error) {
	u, err := url.Parse(rawOrigin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", validationErr("origin must be a valid URL")
	}
	if u.Scheme != "https" {
		return "", validationErr("upstream origin must use https")
	}
	if u.User != nil {
		return "", validationErr("upstream origin must not contain credentials")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", validationErr("upstream origin must be just scheme://host[:port]")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasSuffix(host, ".") {
		return "", validationErr("upstream host is not allowed")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "", validationErr("upstream host is not allowed")
	}
	if strings.HasPrefix(host, "[") || strings.Contains(host, ":") || OriginIPRe.MatchString(host) {
		return "", validationErr("upstream host must be a DNS name, not an IP literal")
	}
	if u.Port() != "" && u.Port() != "443" {
		return "", validationErr("upstream origin must use port 443")
	}
	if blockedHosts[host] {
		return "", validationErr("upstream host is blocked")
	}
	return u.Scheme + "://" + u.Host, nil
}

func NormalizeBasePath(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !strings.HasPrefix(value, "/") {
		return "", validationErr("basePath must start with /")
	}
	if strings.ContainsAny(value, "?#\\%") {
		return "", validationErr("basePath contains disallowed characters")
	}
	if ControlCharsRe.MatchString(value) || strings.Contains(value, "..") {
		return "", validationErr("basePath contains disallowed characters")
	}
	if !strings.HasSuffix(value, "/") {
		value += "/"
	}
	if strings.Contains(value, "//") {
		return "", validationErr("basePath must not contain empty segments")
	}
	return value, nil
}

func normalizeMethods(raw any) ([]string, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, validationErr("capability methods must be an array")
	}
	out := []string{}
	allowed := map[string]bool{}
	for _, m := range AllowedMethods {
		allowed[m] = true
	}
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, validationErr("method must be a string")
		}
		method := strings.ToUpper(strings.TrimSpace(s))
		if !allowed[method] {
			if method == "" {
				method = "(empty)"
			}
			return nil, validationErr("method %s is not allowed", method)
		}
		if !containsString(out, method) {
			out = append(out, method)
		}
	}
	if len(out) == 0 {
		return nil, validationErr("capability must allow at least one method")
	}
	return out, nil
}

func NormalizeCapabilities(raw any) (CapabilityMap, error) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return nil, validationErr("capabilities must be an object")
	}
	if len(m) == 0 || len(m) > 12 {
		return nil, validationErr("a connection needs between 1 and 12 capabilities")
	}
	out := CapabilityMap{}
	for rawName, rawCap := range m {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if !CapabilityRe.MatchString(name) {
			return nil, validationErr("invalid capability name: %s", rawName)
		}
		capMap, ok := rawCap.(map[string]any)
		if !ok {
			return nil, validationErr("capability %s must be an object with methods", name)
		}
		methods, err := normalizeMethods(capMap["methods"])
		if err != nil {
			return nil, err
		}
		if name == "read" {
			for _, method := range methods {
				if !ReadMethods[method] {
					return nil, validationErr("the read capability may only permit GET, HEAD, and OPTIONS")
				}
			}
		}
		out[name] = CapabilityInfo{Methods: methods, Risk: RiskForCapability(name, methods)}
	}
	return out, nil
}

func PostgresCapabilities() CapabilityMap {
	return CapabilityMap{"write": {Methods: []string{"POST"}, Risk: "sql"}}
}

func asObject(raw any) (map[string]any, bool) {
	m, ok := raw.(map[string]any)
	return m, ok && m != nil
}

func asStringValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return fmt.Sprint(x)
	default:
		return fmt.Sprint(x)
	}
}

func asIntValue(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		if math.Trunc(v) != v {
			return 0, false
		}
		return int(v), true
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	case string:
		var i int
		if _, err := fmt.Sscanf(v, "%d", &i); err == nil {
			return i, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func asFloatValue(raw any) (float64, bool) {
	switch v := raw.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return 0, false
		}
		return f, true
	case string:
		var f float64
		if _, err := fmt.Sscanf(v, "%g", &f); err == nil {
			return f, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func asBool(raw any) (bool, bool) {
	b, ok := raw.(bool)
	return b, ok
}

func NormalizePostgresBody(raw any, blockedHosts map[string]bool) (*SealedBody, error) {
	input, ok := asObject(raw)
	if !ok {
		return nil, validationErr("sealed body must be an object")
	}
	if v, ok := asIntValue(input["v"]); !ok || v != 1 {
		return nil, validationErr("unsupported sealed record version")
	}
	if s, _ := input["kind"].(string); s != "postgres" {
		return nil, validationErr("expected a postgres sealed record")
	}
	service := CanonicalService(asStringValue(input["service"]))
	if !ServiceRe.MatchString(service) {
		return nil, validationErr("invalid service key")
	}
	rawHost := strings.ToLower(strings.TrimSpace(asStringValue(input["host"])))
	if rawHost == "" || strings.HasSuffix(rawHost, ".") || len(rawHost) > 253 {
		return nil, validationErr("database host is not allowed")
	}
	if rawHost == "localhost" || strings.HasSuffix(rawHost, ".localhost") || strings.HasSuffix(rawHost, ".local") || strings.HasSuffix(rawHost, ".internal") {
		return nil, validationErr("database host is not allowed")
	}
	if strings.HasPrefix(rawHost, "[") || strings.Contains(rawHost, ":") || OriginIPRe.MatchString(rawHost) {
		return nil, validationErr("database host must be a DNS name, not an IP literal")
	}
	if blockedHosts[rawHost] {
		return nil, validationErr("database host is blocked")
	}
	port := 5432
	if rawPort, exists := input["port"]; exists && rawPort != nil {
		p, ok := asIntValue(rawPort)
		if !ok || p < 1 || p > 65535 {
			return nil, validationErr("database port must be between 1 and 65535")
		}
		port = p
	}
	database := strings.TrimSpace(asStringValue(input["database"]))
	user := strings.TrimSpace(asStringValue(input["user"]))
	password := asStringValue(input["password"])
	if database == "" || len(database) > 128 || strings.ContainsAny(database, "\r\n") || ControlCharsRe.MatchString(database) {
		return nil, validationErr("database name is missing or invalid")
	}
	if user == "" || len(user) > 128 || strings.ContainsAny(user, "\r\n") || ControlCharsRe.MatchString(user) {
		return nil, validationErr("database user is missing or invalid")
	}
	if password == "" || len(password) > 8192 || strings.ContainsAny(password, "\r\n") || ControlCharsRe.MatchString(password) {
		return nil, validationErr("database password is missing or invalid")
	}
	sslModeRaw := strings.ToLower(strings.TrimSpace(asStringValue(input["sslMode"])))
	if sslModeRaw == "" {
		sslModeRaw = "verify-full"
	}
	if sslModeRaw != "require" && sslModeRaw != "verify-full" && sslModeRaw != "disable" {
		return nil, validationErr("sslMode must be require, verify-full, or disable")
	}
	maxTtl, ok := asIntValue(input["maxTtlSeconds"])
	if !ok || maxTtl < 60 || maxTtl > 3600 {
		return nil, validationErr("maxTtlSeconds must be between 60 and 3600")
	}
	defaultTtlRaw := 300
	if rawDefault, exists := input["defaultTtlSeconds"]; exists && rawDefault != nil {
		v, ok := asIntValue(rawDefault)
		if !ok || v < 60 {
			return nil, validationErr("defaultTtlSeconds must be at least 60")
		}
		defaultTtlRaw = v
	}
	defaultTtl := minInt(defaultTtlRaw, maxTtl)
	maxBodyBytes := int64(65536)
	if rawMax, exists := input["maxBodyBytes"]; exists && rawMax != nil {
		v, ok := asIntValue(rawMax)
		if !ok || v < 1024 || v > 5_242_880 {
			return nil, validationErr("maxBodyBytes must be between 1024 and 5 MiB")
		}
		maxBodyBytes = int64(v)
	}
	timeoutMs := 15000
	if rawTimeout, exists := input["timeoutMs"]; exists && rawTimeout != nil {
		v, ok := asIntValue(rawTimeout)
		if !ok || v < 1000 || v > 60000 {
			return nil, validationErr("timeoutMs must be between 1000 and 60000")
		}
		timeoutMs = v
	}
	requirePasskey := false
	if rawReq, exists := input["requirePasskey"]; exists && rawReq != nil {
		b, ok := asBool(rawReq)
		if !ok {
			return nil, validationErr("requirePasskey must be a boolean")
		}
		requirePasskey = b
	}
	return &SealedBody{
		V: 1, Kind: "postgres", Service: service, Host: rawHost, Port: port,
		Database: database, User: user, Password: password, SSLMode: sslModeRaw,
		Capabilities: PostgresCapabilities(), MaxTtlSeconds: maxTtl, DefaultTtlSeconds: defaultTtl,
		MaxBodyBytes: maxBodyBytes, TimeoutMs: timeoutMs, RequirePasskey: requirePasskey,
	}, nil
}

func NormalizeHttpBody(raw any, blockedHosts map[string]bool) (*SealedBody, error) {
	input, ok := asObject(raw)
	if !ok {
		return nil, validationErr("sealed body must be an object")
	}
	if v, ok := asIntValue(input["v"]); !ok || v != 1 {
		return nil, validationErr("unsupported sealed record version")
	}
	if s, _ := input["kind"].(string); s != "http" {
		return nil, validationErr("only http connections are supported in v1")
	}
	service := CanonicalService(asStringValue(input["service"]))
	if !ServiceRe.MatchString(service) {
		return nil, validationErr("invalid service key")
	}
	origin, err := ValidateOrigin(asStringValue(input["origin"]), blockedHosts)
	if err != nil {
		return nil, err
	}
	basePath, err := NormalizeBasePath(asStringValue(input["basePath"]))
	if err != nil {
		return nil, err
	}
	injectionRaw, ok := asObject(input["injection"])
	if !ok {
		return nil, validationErr("injection rule is required")
	}
	header := strings.TrimSpace(asStringValue(injectionRaw["header"]))
	if !HeaderNameRe.MatchString(header) || len(header) > 64 || IsForbiddenInjectionHeader(header) {
		return nil, validationErr("injection header is not allowed")
	}
	scheme := strings.TrimSpace(asStringValue(injectionRaw["scheme"]))
	if scheme != "" && !InjectionSchemeRe.MatchString(scheme) {
		return nil, validationErr("injection scheme is invalid")
	}
	secret := asStringValue(injectionRaw["secret"])
	if secret == "" || len(secret) > 8192 {
		return nil, validationErr("credential secret is missing or too large")
	}
	if ControlCharsRe.MatchString(secret) || ControlCharsRe.MatchString(scheme) {
		return nil, validationErr("credential contains control characters")
	}
	capabilities, err := NormalizeCapabilities(input["capabilities"])
	if err != nil {
		return nil, err
	}
	maxTtl, ok := asIntValue(input["maxTtlSeconds"])
	if !ok || maxTtl < 60 || maxTtl > 3600 {
		return nil, validationErr("maxTtlSeconds must be between 60 and 3600")
	}
	defaultTtlRaw := 300
	if rawDefault, exists := input["defaultTtlSeconds"]; exists && rawDefault != nil {
		v, ok := asIntValue(rawDefault)
		if !ok || v < 60 {
			return nil, validationErr("defaultTtlSeconds must be at least 60")
		}
		defaultTtlRaw = v
	}
	defaultTtl := minInt(defaultTtlRaw, maxTtl)
	allowedRequestHeaders := []string{}
	if rawHeaders, exists := input["allowedRequestHeaders"]; exists && rawHeaders != nil {
		list, ok := rawHeaders.([]any)
		if !ok {
			return nil, validationErr("allowedRequestHeaders must be an array")
		}
		for _, rawHeader := range list {
			s, ok := rawHeader.(string)
			if !ok {
				return nil, validationErr("allowed header must be a string")
			}
			found := ""
			for _, safe := range SafeRequestHeaders {
				if strings.EqualFold(safe, strings.TrimSpace(s)) {
					found = safe
					break
				}
			}
			if found == "" {
				return nil, validationErr("request header is not allowed: %s", s)
			}
			if !containsString(allowedRequestHeaders, found) {
				allowedRequestHeaders = append(allowedRequestHeaders, found)
			}
		}
	}
	if len(allowedRequestHeaders) == 0 {
		allowedRequestHeaders = []string{"Accept", "Content-Type", "User-Agent"}
	}
	maxBodyBytes := int64(5_242_880)
	if rawMax, exists := input["maxBodyBytes"]; exists && rawMax != nil {
		v, ok := asIntValue(rawMax)
		if !ok || v < 0 || v > 10_485_760 {
			return nil, validationErr("maxBodyBytes must be between 0 and 10 MiB")
		}
		maxBodyBytes = int64(v)
	}
	requirePasskey := false
	if rawReq, exists := input["requirePasskey"]; exists && rawReq != nil {
		b, ok := asBool(rawReq)
		if !ok {
			return nil, validationErr("requirePasskey must be a boolean")
		}
		requirePasskey = b
	}
	return &SealedBody{
		V: 1, Kind: "http", Service: service, Origin: origin, BasePath: basePath,
		Injection:    &Injection{Header: header, Scheme: scheme, Secret: secret},
		Capabilities: capabilities, MaxTtlSeconds: maxTtl, DefaultTtlSeconds: defaultTtl,
		AllowedRequestHeaders: allowedRequestHeaders, MaxBodyBytes: maxBodyBytes,
		RequirePasskey: requirePasskey,
	}, nil
}

func CapabilitiesEqual(a, b CapabilityMap) bool {
	if len(a) != len(b) {
		return false
	}
	keysA := make([]string, 0, len(a))
	keysB := make([]string, 0, len(b))
	for k := range a {
		keysA = append(keysA, k)
	}
	for k := range b {
		keysB = append(keysB, k)
	}
	sort.Strings(keysA)
	sort.Strings(keysB)
	for i := range keysA {
		if keysA[i] != keysB[i] {
			return false
		}
		left, right := a[keysA[i]], b[keysB[i]]
		if left.Risk != right.Risk || len(left.Methods) != len(right.Methods) {
			return false
		}
		for j := range left.Methods {
			if left.Methods[j] != right.Methods[j] {
				return false
			}
		}
	}
	return true
}

func IsSafeRequestHeaderForForwarding(name string) bool {
	lower := strings.ToLower(name)
	if lower == "host" || lower == "authorization" || lower == "cookie" || lower == "origin" ||
		lower == "referer" || lower == "forwarded" || lower == "true-client-ip" || lower == "x-real-ip" ||
		lower == "x-http-method-override" || lower == "x-method-override" ||
		strings.HasPrefix(lower, "proxy-") || strings.HasPrefix(lower, "x-vault-") ||
		strings.HasPrefix(lower, "cf-") || strings.HasPrefix(lower, "x-forwarded-") ||
		lower == "connection" || lower == "keep-alive" || lower == "transfer-encoding" ||
		lower == "upgrade" || lower == "te" || lower == "trailer" {
		return false
	}
	for _, safe := range SafeRequestHeaders {
		if strings.EqualFold(safe, lower) {
			return true
		}
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
