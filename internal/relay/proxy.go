package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	bearerSessionRe        = regexp.MustCompile(`(?i)^Bearer\s+(vs_[^\s]+)$`)
	uploadJWTRe            = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$`)
	cloudflareUploadPathRe = regexp.MustCompile(`^/client/v4/accounts/[^/]+/workers/assets/upload$`)
)

var safeRequestHeaders = map[string]bool{
	"accept":        true,
	"content-type":  true,
	"if-match":      true,
	"if-none-match": true,
	"user-agent":    true,
	"prefer":        true,
}

func isSafeRequestHeaderForForwarding(name string) bool {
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
	return safeRequestHeaders[lower]
}

func writeSecurityHeaders(w http.ResponseWriter) {
	for _, kv := range securityResponseHeaders {
		w.Header().Set(kv[0], kv[1])
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	writeSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(mustJSON(value))
}

func writeProxyDenied(w http.ResponseWriter, reason string, status int) {
	writeJSON(w, status, map[string]string{"error": "denied", "reason": reason})
}

func requestRawPath(r *http.Request) (string, string) {
	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	rawQuery := ""
	if r.URL.RawQuery != "" {
		rawQuery = "?" + r.URL.RawQuery
	}
	return rawPath, rawQuery
}

func extractSessionToken(r *http.Request) string {
	if direct := strings.TrimSpace(r.Header.Get(sessionTokenHeader)); direct != "" {
		return direct
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if m := bearerSessionRe.FindStringSubmatch(auth); len(m) > 1 {
		return m[1]
	}
	return ""
}

func parseProxyTarget(rawPath string) (connection, relativePath string, ok bool) {
	const prefix = "/v1/http/"
	if !strings.HasPrefix(rawPath, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(rawPath, prefix)
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		connection = rest
		relativePath = "/"
	} else {
		connection = rest[:slash]
		relativePath = rest[slash:]
	}
	if !connectionIDRe.MatchString(connection) {
		return "", "", false
	}
	return connection, relativePath, true
}

func parseSQLTarget(rawPath, rawQuery string) (string, bool) {
	if rawQuery != "" {
		return "", false
	}
	const prefix = "/v1/sql/"
	if !strings.HasPrefix(rawPath, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(rawPath, prefix)
	slash := strings.IndexByte(rest, '/')
	connection := rest
	if slash >= 0 {
		connection = rest[:slash]
		suffix := rest[slash:]
		if suffix != "/query" && suffix != "/query/" {
			return "", false
		}
	}
	if !connectionIDRe.MatchString(connection) {
		return "", false
	}
	return connection, true
}

func readBoundedBody(body io.Reader, maxBytes int64) ([]byte, bool) {
	if body == nil {
		return []byte{}, true
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	limited := io.LimitReader(body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, false
	}
	if int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

func cloudflareAssetUploadJWT(r *http.Request, plan *HTTPPlan) string {
	target, err := url.Parse(plan.URL)
	if err != nil || target.Hostname() != "api.cloudflare.com" {
		return ""
	}
	if !cloudflareUploadPathRe.MatchString(target.Path) {
		return ""
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if m := uploadJWTRe.FindStringSubmatch(auth); len(m) > 1 {
		return "Bearer " + m[1]
	}
	return ""
}

func filterResponseHeaders(upstream *http.Response, w http.ResponseWriter) {
	for name, values := range upstream.Header {
		lower := strings.ToLower(name)
		if hopByHopResponseHeaders[lower] {
			continue
		}
		if strings.HasPrefix(lower, "access-control-") {
			continue
		}
		if lower == "content-encoding" || lower == "content-length" || lower == "strict-transport-security" {
			continue
		}
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	writeSecurityHeaders(w)
}

type RelayServer struct {
	cfg    Config
	vault  *VaultClient
	hub    *TunnelHub
	client *http.Client
}

func NewRelayServer(cfg Config) *RelayServer {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	vault := NewVaultClient(cfg.VaultURL, cfg.RelayToken)
	return &RelayServer{
		cfg:    cfg,
		vault:  vault,
		hub:    NewTunnelHub(vault, cfg),
		client: client,
	}
}

func (s *RelayServer) CloseAll() {
	if s.hub != nil {
		s.hub.CloseAll()
	}
}

func (s *RelayServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath, rawQuery := requestRawPath(r)
	method := strings.ToUpper(r.Method)
	urlOrigin := requestURLOrigin(r)

	if rawPath == "/health" && method == http.MethodGet {
		guideURL := strings.TrimRight(s.cfg.VaultURL, "/")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"service":    "claimcheck",
			"role":       "proxy",
			"agentGuide": guideURL + "/",
			"llmsTxt":    guideURL + "/llms.txt",
		})
		return
	}
	if (rawPath == "/" || rawPath == "/llms.txt") && method == http.MethodGet {
		guideURL := strings.TrimRight(s.cfg.VaultURL, "/")
		body := "CLAIMCHECK RELAY — DATA PLANE FOR CLAIMCHECK\n\n" +
			"This relay injects a credential into upstream requests. It does NOT issue credentials.\n" +
			"First read the full agent guide at:\n  " + guideURL + "/\n  " + guideURL + "/llms.txt\n\n" +
			"Then get a short-lived session token from the approval flow and call:\n" +
			"  curl -sS -H \"X-Vault-Session: <SESSION_TOKEN>\" " + urlOrigin + "/v1/http/<CONNECTION_ID>/<path>\n\n" +
			"Never print or log the session token.\n"
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
		return
	}
	if strings.HasPrefix(rawPath, "/v1/sql/") {
		s.handleSQL(w, r, rawPath, rawQuery, method)
		return
	}
	if strings.HasPrefix(rawPath, "/v1/pg/") {
		s.hub.HandleHTTP(w, r)
		return
	}
	s.handleProxy(w, r, rawPath, rawQuery, method)
}

func requestURLOrigin(r *http.Request) string {
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	if proto != "https" {
		proto = "http"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	return proto + "://" + host
}

func (s *RelayServer) handleProxy(w http.ResponseWriter, r *http.Request, rawPath, rawQuery, method string) {
	sessionToken := extractSessionToken(r)
	if sessionToken == "" {
		log.Printf("[proxy] denied method=%s path=%s reason=missing_session", method, rawPath)
		writeProxyDenied(w, "missing_session", http.StatusUnauthorized)
		return
	}
	if len(sessionToken) > 256 {
		log.Printf("[proxy] denied method=%s path=%s reason=invalid_session", method, rawPath)
		writeProxyDenied(w, "invalid_session", http.StatusUnauthorized)
		return
	}
	connection, relativePath, ok := parseProxyTarget(rawPath)
	if !ok {
		log.Printf("[proxy] denied method=%s path=%s reason=invalid_target", method, rawPath)
		writeProxyDenied(w, "invalid_target", http.StatusBadRequest)
		return
	}
	if method == http.MethodConnect || method == http.MethodTrace {
		log.Printf("[proxy] denied method=%s connection=%s path=%s reason=method_not_allowed", method, connection, relativePath)
		writeProxyDenied(w, "method_not_allowed", http.StatusMethodNotAllowed)
		return
	}
	result, err := s.vault.Authorize(r.Context(), AuthorizeInput{
		SessionToken: sessionToken,
		Connection:   connection,
		Method:       method,
		RawPath:      relativePath,
		RawQuery:     rawQuery,
		Mode:         "http",
	})
	if err != nil {
		log.Printf("[proxy] authorize failed connection=%s error=%s", connection, SanitizeErrorMessage(err))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		return
	}
	if !result.Allow {
		log.Printf("[proxy] denied method=%s connection=%s path=%s reason=%s", method, connection, relativePath, result.Reason)
		writeProxyDenied(w, result.Reason, http.StatusForbidden)
		return
	}
	kind, err := planKind(result.Plan)
	if err != nil || kind != "http" {
		log.Printf("[proxy] denied method=%s connection=%s path=%s reason=kind_mismatch", method, connection, relativePath)
		writeProxyDenied(w, "kind_mismatch", http.StatusForbidden)
		return
	}
	var plan HTTPPlan
	if err := json.Unmarshal(result.Plan, &plan); err != nil || plan.URL == "" {
		log.Printf("[proxy] denied method=%s connection=%s path=%s reason=record_integrity", method, connection, relativePath)
		writeProxyDenied(w, "record_integrity", http.StatusForbidden)
		return
	}
	log.Printf("[proxy] allowed method=%s connection=%s path=%s", method, connection, relativePath)
	s.executePlan(w, r, &plan)
}

func (s *RelayServer) executePlan(w http.ResponseWriter, r *http.Request, plan *HTTPPlan) {
	headers := make(map[string]string)
	injectedNames := map[string]bool{}
	uploadJWT := cloudflareAssetUploadJWT(r, plan)
	for name, value := range plan.Headers {
		lower := strings.ToLower(name)
		if uploadJWT != "" && lower == "authorization" {
			headers["Authorization"] = uploadJWT
			injectedNames["authorization"] = true
			continue
		}
		headers[name] = value
		injectedNames[lower] = true
	}
	allowed := map[string]bool{}
	for _, name := range plan.AllowedRequestHeaders {
		allowed[strings.ToLower(name)] = true
	}
	forwarded := http.Header{}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "cookie" || strings.HasPrefix(lower, "x-vault-") {
			continue
		}
		if injectedNames[lower] {
			continue
		}
		if !isSafeRequestHeaderForForwarding(name) {
			continue
		}
		if !allowed[lower] {
			continue
		}
		for _, value := range values {
			forwarded.Add(name, value)
		}
	}

	method := strings.ToUpper(plan.Method)
	if method == "" {
		method = strings.ToUpper(r.Method)
	}
	var bodyBytes []byte
	if method != http.MethodGet && method != http.MethodHead {
		if declared := r.Header.Get("Content-Length"); declared != "" {
			if parsed, err := strconv.ParseInt(declared, 10, 64); err == nil && parsed > plan.MaxBodyBytes {
				writeProxyDenied(w, "request_body_too_large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		data, ok := readBoundedBody(r.Body, plan.MaxBodyBytes)
		if !ok {
			writeProxyDenied(w, "request_body_too_large", http.StatusRequestEntityTooLarge)
			return
		}
		if len(data) > 0 {
			bodyBytes = data
		}
	}

	timeout := time.Duration(plan.TimeoutMs) * time.Millisecond
	if plan.TimeoutMs <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	upstreamReq, err := http.NewRequestWithContext(ctx, method, plan.URL, bodyReader)
	if err != nil {
		log.Printf("[proxy] invalid upstream plan error=%s", SanitizeErrorMessage(err))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		return
	}
	for name, value := range headers {
		upstreamReq.Header.Set(name, value)
	}
	for name, values := range forwarded {
		for _, value := range values {
			upstreamReq.Header.Add(name, value)
		}
	}

	upstreamResp, err := s.client.Do(upstreamReq)
	if err != nil {
		log.Printf("[proxy] request failed error=%s", SanitizeErrorMessage(err))
		if !errors.Is(err, context.DeadlineExceeded) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		} else {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		}
		return
	}
	defer upstreamResp.Body.Close()
	filterResponseHeaders(upstreamResp, w)
	w.WriteHeader(upstreamResp.StatusCode)
	_, _ = io.Copy(w, upstreamResp.Body)
}

func (s *RelayServer) handleSQL(w http.ResponseWriter, r *http.Request, rawPath, rawQuery, method string) {
	if method != http.MethodPost {
		log.Printf("[sql] denied method=%s path=%s reason=method_not_allowed", method, rawPath)
		writeProxyDenied(w, "method_not_allowed", http.StatusMethodNotAllowed)
		return
	}
	sessionToken := extractSessionToken(r)
	if sessionToken == "" {
		log.Printf("[sql] denied path=%s reason=missing_session", rawPath)
		writeProxyDenied(w, "missing_session", http.StatusUnauthorized)
		return
	}
	if len(sessionToken) > 256 {
		log.Printf("[sql] denied path=%s reason=invalid_session", rawPath)
		writeProxyDenied(w, "invalid_session", http.StatusUnauthorized)
		return
	}
	connection, ok := parseSQLTarget(rawPath, rawQuery)
	if !ok {
		log.Printf("[sql] denied method=%s path=%s reason=invalid_target", method, rawPath)
		writeProxyDenied(w, "invalid_target", http.StatusBadRequest)
		return
	}
	result, err := s.vault.Authorize(r.Context(), AuthorizeInput{
		SessionToken: sessionToken,
		Connection:   connection,
		Method:       http.MethodPost,
		RawPath:      "/query",
		RawQuery:     "",
		Mode:         "sql",
	})
	if err != nil {
		log.Printf("[sql] authorize failed connection=%s error=%s", connection, SanitizeErrorMessage(err))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		return
	}
	if !result.Allow {
		log.Printf("[sql] denied connection=%s reason=%s", connection, result.Reason)
		writeProxyDenied(w, result.Reason, http.StatusForbidden)
		return
	}
	kind, err := planKind(result.Plan)
	if err != nil || kind != "postgres" {
		log.Printf("[sql] denied connection=%s reason=kind_mismatch", connection)
		writeProxyDenied(w, "kind_mismatch", http.StatusForbidden)
		return
	}
	var plan SQLPlan
	if err := json.Unmarshal(result.Plan, &plan); err != nil || plan.Host == "" {
		log.Printf("[sql] denied connection=%s reason=record_integrity", connection)
		writeProxyDenied(w, "record_integrity", http.StatusForbidden)
		return
	}
	body, ok := readBoundedBody(r.Body, plan.MaxBodyBytes)
	if !ok {
		log.Printf("[sql] denied connection=%s reason=request_body_too_large", connection)
		writeProxyDenied(w, "request_body_too_large", http.StatusRequestEntityTooLarge)
		return
	}
	if !isValidUTF8(body) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	started := time.Now()
	response, sqlErr := executeSQLQueries(&plan, string(body))
	if sqlErr != nil {
		handleSQLError(w, connection, &plan, sqlErr, started)
		return
	}
	log.Printf("[sql] executed connection=%s statements=%d durationMs=%d", connection, len(response.Results), time.Since(started).Milliseconds())
	writeJSON(w, http.StatusOK, response)
}

func handleSQLError(w http.ResponseWriter, connection string, plan *SQLPlan, err error, started time.Time) {
	var reqErr *SQLRequestError
	if errors.As(err, &reqErr) {
		log.Printf("[sql] rejected connection=%s reason=%s durationMs=%d", connection, reqErr.Code, time.Since(started).Milliseconds())
		writeJSON(w, reqErr.Status, map[string]string{"error": reqErr.Code, "message": reqErr.Message})
		return
	}
	var execErr *SQLExecutionError
	if errors.As(err, &execErr) {
		code := execErr.PgCode
		if code == "" {
			code = "unknown"
		}
		log.Printf("[sql] sql_error connection=%s code=%s durationMs=%d", connection, code, time.Since(started).Milliseconds())
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "sql_error",
			"message": execErr.Message,
			"code":    nullableString(execErr.PgCode),
		})
		return
	}
	var upErr *SQLUpstreamError
	if errors.As(err, &upErr) {
		log.Printf("[sql] upstream_unavailable connection=%s durationMs=%d host=%s port=%d sslMode=%s error=%s",
			connection, time.Since(started).Milliseconds(), plan.Host, plan.Port, plan.SSLMode, upErr.Message)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		return
	}
	log.Printf("[sql] unexpected error connection=%s error=%s", connection, SanitizeErrorMessage(err, plan.Password))
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func isValidUTF8(data []byte) bool {
	return utf8.Valid(data)
}
