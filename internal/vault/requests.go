package vault

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

const (
	MAX_REQUEST_ITEMS      = 10
	MAX_REASON_LENGTH      = 500
	MAX_REQUEST_BODY_BYTES = 16_384
)

var (
	pollBearerRe  = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]{43})$`)
	agentBearerRe = regexp.MustCompile(`(?i)^Bearer\s+(va_[^\s]+)$`)
)

func sixDigitCode() string {
	b := shared.RandomBytes(4)
	v := binary.BigEndian.Uint32(b) % 1_000_000
	return fmt.Sprintf("%06d", v)
}

func intEnvValue(value int, fallback, min, max int) int {
	if value <= 0 {
		value = fallback
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

func readBounded(r *http.Request, maxBytes int64) ([]byte, bool) {
	if r.Body == nil {
		return []byte{}, true
	}
	if declared := r.Header.Get("Content-Length"); declared != "" {
		if n, err := strconv.ParseInt(declared, 10, 64); err == nil && n > maxBytes {
			return nil, false
		}
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, false
	}
	if int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

func decodeJSONMap(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	m, ok := out.(map[string]any)
	if !ok || m == nil {
		return nil, errors.New("not object")
	}
	return m, nil
}

func parseNumberInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.Trunc(f) != f {
			return 0, false
		}
		return int(f), true
	case float64:
		if math.Trunc(v) != v {
			return 0, false
		}
		return int(v), true
	case int:
		return v, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.Trunc(f) != f {
			return 0, false
		}
		return int(f), true
	default:
		return 0, false
	}
}

func parseNumberFloat(raw any) (float64, bool) {
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	case int:
		return float64(v), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func (a *App) createAccessRequest(ctx context.Context, r *http.Request, publicBaseURL string) (int, any, map[string]string) {
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "request:ip:"+ip, 30, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	} else if err != nil {
		log.Printf("[requests] rate limit failed: %s", shared.SanitizeErrorMessage(err))
	}
	if retry, err := a.store.CheckRateLimit(ctx, "request:global", 300, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	}
	base := strings.TrimRight(publicBaseURL, "/")
	agent, err := a.verifyAgentToken(ctx, r)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	if agent == nil {
		return 401, map[string]any{
			"authenticated": false,
			"error":         "authentication_required",
			"message":       "Sign in first with a va_... agent token before requesting credentials.",
			"howToLogin": map[string]string{
				"1_start":   fmt.Sprintf(`POST %s/v1/login with {"label":"my-agent"} (optional ttlDays 1-90, default 30)`, base),
				"2_approve": "Show the returned loginUrl to the human. They sign in via Cloudflare Access and click Authorize.",
				"3_poll":    fmt.Sprintf(`GET %s/v1/login/<loginId> with Authorization: Bearer <pollToken> until HTTP 200 returns your va_... token.`, base),
				"4_request": fmt.Sprintf(`POST %s/v1/requests with Authorization: Bearer <va_...>`, base),
			},
			"guide": base + "/",
		}, map[string]string{"WWW-Authenticate": `Bearer realm="claimcheck-catalog"`}
	}
	data, ok := readBounded(r, MAX_REQUEST_BODY_BYTES)
	if !ok {
		return 413, map[string]any{"error": "request_too_large"}, nil
	}
	input, err := decodeJSONMap(data)
	if err != nil {
		return 400, map[string]any{"error": "invalid_json"}, nil
	}
	reason := cleanText(input["reason"], MAX_REASON_LENGTH+1)
	if reason == "" || len([]rune(reason)) > MAX_REASON_LENGTH {
		return 400, map[string]any{"error": "invalid_reason", "detail": fmt.Sprintf("reason must be 1-%d characters", MAX_REASON_LENGTH)}, nil
	}
	agentLabel := cleanText(input["label"], 101)
	if agentLabel == "" {
		agentLabel = "agent"
	}
	if len([]rune(agentLabel)) > 100 {
		return 400, map[string]any{"error": "invalid_label"}, nil
	}
	rawItems, ok := input["items"].([]any)
	if !ok || len(rawItems) == 0 || len(rawItems) > MAX_REQUEST_ITEMS {
		return 400, map[string]any{"error": "invalid_items", "detail": fmt.Sprintf("items must contain 1-%d entries", MAX_REQUEST_ITEMS)}, nil
	}
	allowed, err := a.store.EffectivePermissions(ctx, agent.UserID)
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	items := []shared.RequestItem{}
	seenConnections := map[string]bool{}
	seenServices := map[string]bool{}
	pendingTTL := intEnvValue(a.cfg.PendingTTLSeconds, 600, 60, 3600)
	deliveryTTL := intEnvValue(a.cfg.DeliveryTTLSeconds, 120, 30, 900)
	for _, rawItem := range rawItems {
		item, ok := rawItem.(map[string]any)
		if !ok || item == nil {
			return 400, map[string]any{"error": "invalid_items"}, nil
		}
		connectionID := cleanText(item["connection"], 100)
		capability := strings.ToLower(cleanText(item["capability"], 60))
		if connectionID == "" || capability == "" {
			return 400, map[string]any{"error": "invalid_items"}, nil
		}
		if seenConnections[connectionID] {
			return 400, map[string]any{"error": "duplicate_connection", "connection": connectionID}, nil
		}
		seenConnections[connectionID] = true
		if !allowed[connectionID+":"+capability] {
			return 400, map[string]any{"error": "unavailable_item", "detail": "One or more requested connections or capabilities are not available for your account."}, nil
		}
		row, err := a.store.GetActiveVersion(ctx, connectionID)
		if err != nil {
			return 503, map[string]any{"error": "service_unavailable"}, nil
		}
		if row == nil {
			return 400, map[string]any{"error": "unavailable_item", "detail": "One or more requested connections or capabilities are not available for your account."}, nil
		}
		if seenServices[row.Service] {
			return 409, map[string]any{"error": "service_conflict", "service": row.Service, "detail": "A session may contain at most one connection per service"}, nil
		}
		seenServices[row.Service] = true
		caps := connectionCapabilities(row.Kind, row.Capabilities)
		capInfo, hasCap := caps[capability]
		if !hasCap {
			return 400, map[string]any{"error": "unavailable_item", "detail": "One or more requested connections or capabilities are not available for your account."}, nil
		}
		var requestedTTL *int
		if rawTTL, exists := item["ttlSeconds"]; exists && rawTTL != nil {
			v, ok := parseNumberInt(rawTTL)
			if !ok || v < 10 || v > 3600 {
				return 400, map[string]any{"error": "invalid_ttl", "detail": "ttlSeconds must be an integer between 10 and 3600"}, nil
			}
			requestedTTL = &v
		}
		ttl := row.DefaultTtlSeconds
		if requestedTTL != nil {
			ttl = *requestedTTL
		}
		if ttl > row.MaxTtlSeconds {
			ttl = row.MaxTtlSeconds
		}
		if ttl < 1 {
			ttl = 1
		}
		items = append(items, shared.RequestItem{
			Key: connectionID + ":" + capability, ConnectionID: connectionID,
			ConnectionName: row.Name, Service: row.Service, Kind: row.Kind,
			Capability: capability, Risk: capInfo.Risk, TtlSeconds: ttl,
			MaxTtlSeconds: row.MaxTtlSeconds, RequiresPasskey: row.RequirePasskey != 0,
		})
	}
	requestID := store.NewUUID()
	pollToken := shared.RandomToken(32)
	code := sixDigitCode()
	if err := a.sessions.Init(ctx, sessionInitInput(requestID, code, shared.SHA256Base64URL(pollToken), reason, agentLabel, ip, agent.UserID, pendingTTL, deliveryTTL, items)); err != nil {
		log.Printf("[requests] session init failed: %s", shared.SanitizeErrorMessage(err))
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	a.store.AuditBestEffort(ctx, store.AuditInput{
		ActorSub: agent.UserID, ActorEmail: agent.Email, Action: "request.created",
		TargetType: "request", TargetID: requestID, RequestID: requestID,
		Detail: map[string]any{
			"items":        requestAuditItems(items),
			"agentLabel":   agentLabel,
			"agentTokenId": agent.TokenID,
			"requesterIp":  ip,
		},
	})
	expiresAt := time.Now().UnixMilli() + int64(pendingTTL)*1000
	wsBase := regexp.MustCompile(`(?i)^https:`).ReplaceAllString(base, "wss:")
	wsBase = regexp.MustCompile(`(?i)^http:`).ReplaceAllString(wsBase, "ws:")
	return 201, map[string]any{
		"requestId":  requestID,
		"approveUrl": base + "/approve/" + requestID,
		"pollUrl":    base + "/v1/requests/" + requestID,
		"waitUrl":    base + "/v1/requests/" + requestID + "?wait=55",
		"wsUrl":      wsBase + "/v1/requests/" + requestID + "/ws",
		"pollToken":  pollToken,
		"code":       code,
		"expiresAt":  expiresAt,
	}, nil
}

func sessionInitInput(requestID, code, pollHash, reason, agentLabel, ip, requestedByUserID string, pendingTTL, deliveryTTL int, items []shared.RequestItem) sessionInit {
	return sessionInit{
		RequestID: requestID, Code: code, PollTokenHash: pollHash, Reason: reason,
		AgentLabel: agentLabel, RequesterIP: ip, RequestedByUserID: requestedByUserID,
		PendingTtlSeconds: pendingTTL, DeliveryTtlSeconds: deliveryTTL, Items: items,
	}
}

func requestAuditItems(items []shared.RequestItem) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		out = append(out, map[string]any{"connection": item.ConnectionID, "capability": item.Capability, "ttlSeconds": item.TtlSeconds})
	}
	return out
}

func parseWaitSeconds(r *http.Request) int {
	rawValues, ok := r.URL.Query()["wait"]
	if !ok || len(rawValues) == 0 {
		return 0
	}
	trimmed := strings.ToLower(strings.TrimSpace(rawValues[0]))
	if trimmed == "" || trimmed == "true" {
		return 25
	}
	if trimmed == "0" || trimmed == "false" {
		return 0
	}
	parsed, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || parsed <= 0 {
		return 0
	}
	if parsed == 1 {
		return 25
	}
	v := int(math.Floor(parsed))
	if v < 1 {
		v = 1
	}
	if v > 55 {
		v = 55
	}
	return v
}

func (a *App) pollAccessRequest(ctx context.Context, r *http.Request, requestID string) (int, any, map[string]string) {
	if !shared.UUIDRe.MatchString(requestID) {
		return 404, map[string]any{"error": "not_found"}, nil
	}
	match := pollBearerRe.FindStringSubmatch(strings.TrimSpace(r.Header.Get("Authorization")))
	if match == nil {
		return 401, map[string]any{"error": "invalid_poll_token"}, nil
	}
	pollToken := match[1]
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "poll:"+requestID+":"+ip, 90, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}, map[string]string{"Retry-After": strconv.Itoa(*retry)}
	}
	result, err := a.sessions.Poll(ctx, requestID, pollToken, parseWaitSeconds(r))
	if err != nil {
		log.Printf("[requests] poll failed request=%s error=%s", requestID, shared.SanitizeErrorMessage(err))
		return 503, map[string]any{"error": "service_unavailable"}, nil
	}
	return result.Status, result.Body, nil
}

func (a *App) revokeSessionWithToken(ctx context.Context, r *http.Request) (int, any) {
	ip := a.clientIP(r)
	if retry, err := a.store.CheckRateLimit(ctx, "revoke:ip:"+ip, 120, 60); err == nil && retry != nil {
		return 429, map[string]any{"error": "rate_limited", "retryAfter": *retry}
	}
	data, ok := readBounded(r, 1024)
	if !ok {
		return 413, map[string]any{"error": "request_too_large"}
	}
	input, err := decodeJSONMap(data)
	if err != nil {
		return 400, map[string]any{"error": "invalid_json"}
	}
	token := stringValue(input["token"])
	sessionID, secret, ok := parseSessionToken(token)
	if !ok {
		return 400, map[string]any{"error": "invalid_token"}
	}
	check, err := a.sessions.CheckSession(ctx, sessionID, shared.SHA256Base64URL(secret))
	if err != nil {
		return 503, map[string]any{"error": "service_unavailable"}
	}
	if !check.Valid {
		if check.Reason == "session_revoked" {
			return 200, map[string]any{"status": "revoked"}
		}
		return 404, map[string]any{"error": "invalid_token"}
	}
	if _, err := a.sessions.Revoke(ctx, sessionID, "session_token"); err != nil {
		return 503, map[string]any{"error": "service_unavailable"}
	}
	a.store.AuditBestEffort(ctx, store.AuditInput{
		ActorSub: "agent", ActorEmail: "agent", Action: "session.revoked",
		TargetType: "session", TargetID: sessionID, RequestID: sessionID, SessionID: sessionID,
		Detail: map[string]any{"by": "session_token"},
	})
	return 200, map[string]any{"status": "revoked"}
}
