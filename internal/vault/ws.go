package vault

import (
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"claimcheck/internal/shared"
)

var wsPollTokenRe = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]{43})$`)

func (a *App) handleRequestWS(w http.ResponseWriter, r *http.Request) {
	requestID := r.PathValue("id")
	if !shared.UUIDRe.MatchString(requestID) {
		shared.WriteJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if strings.ToLower(r.Header.Get("Upgrade")) != "websocket" {
		shared.WriteJSON(w, 426, map[string]string{"error": "upgrade_required"})
		return
	}
	match := wsPollTokenRe.FindStringSubmatch(strings.TrimSpace(r.Header.Get("Authorization")))
	if match == nil {
		shared.WriteJSON(w, 401, map[string]string{"error": "invalid_poll_token"})
		return
	}
	pollToken := match[1]
	valid, err := a.sessions.VerifyPollToken(r.Context(), requestID, pollToken)
	if err != nil {
		shared.WriteJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	if !valid {
		shared.WriteJSON(w, 410, map[string]string{"status": "expired"})
		return
	}
	upgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     func(r *http.Request) bool { return true },
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	var writeMu sync.Mutex
	writeJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteJSON(v)
	}
	writeText := func(s string) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(websocket.TextMessage, []byte(s))
	}
	// Read loop for pings/client close.
	ctxDone := make(chan struct{})
	go func() {
		defer close(ctxDone)
		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if msgType == websocket.TextMessage && strings.EqualFold(strings.TrimSpace(string(data)), "ping") {
				_ = writeText("pong")
			}
		}
	}()

	initial, err := a.sessions.BuildPollResult(r.Context(), requestID)
	if err != nil {
		_ = writeJSON(map[string]string{"status": "expired"})
		return
	}
	if initial.Status != 202 {
		_ = writeJSON(initial.Body)
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, statusString(initial.Body)), time.Now().Add(time.Second))
		return
	}
	_ = writeJSON(initial.Body)
	ch, cancel := a.sessions.Subscribe(requestID)
	defer cancel()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctxDone:
			return
		case <-r.Context().Done():
			return
		case <-ch:
			res, err := a.sessions.BuildPollResult(r.Context(), requestID)
			if err != nil {
				log.Printf("[ws] build result failed request=%s error=%s", requestID, shared.SanitizeErrorMessage(err))
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1011, "error"), time.Now().Add(time.Second))
				return
			}
			if res.Status == 202 {
				continue
			}
			_ = writeJSON(res.Body)
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, statusString(res.Body)), time.Now().Add(time.Second))
			return
		case <-ticker.C:
			res, err := a.sessions.BuildPollResult(r.Context(), requestID)
			if err != nil {
				continue
			}
			if res.Status != 202 {
				_ = writeJSON(res.Body)
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, statusString(res.Body)), time.Now().Add(time.Second))
				return
			}
		}
	}
}

func statusString(body map[string]any) string {
	if s, ok := body["status"].(string); ok {
		return s
	}
	return "done"
}
