package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"claimcheck/internal/shared"
)

const wsMaxMessageSize = 16 * 1024 * 1024

var connectionIDRe = regexp.MustCompile(connectionIDPattern)

type TunnelHub struct {
	vault    *VaultClient
	cfg      Config
	limiter  *rateLimiter
	upgrader websocket.Upgrader
	mu       sync.Mutex
	active   map[*tunnelSession]struct{}
}

func NewTunnelHub(vault *VaultClient, cfg Config, limiter *rateLimiter) *TunnelHub {
	if limiter == nil {
		limiter = newRateLimiter()
	}
	return &TunnelHub{
		vault:   vault,
		cfg:     cfg,
		limiter: limiter,
		active:  map[*tunnelSession]struct{}{},
		upgrader: websocket.Upgrader{
			ReadBufferSize:  32 * 1024,
			WriteBufferSize: 32 * 1024,
			CheckOrigin:     func(*http.Request) bool { return true },
		},
	}
}

func parsePgTunnelPath(r *http.Request) (string, bool) {
	if r.URL.RawQuery != "" {
		return "", false
	}
	path := r.URL.EscapedPath()
	const prefix = "/v1/pg/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" || strings.Contains(rest, "/") || strings.Contains(rest, "%") {
		return "", false
	}
	if !connectionIDRe.MatchString(rest) {
		return "", false
	}
	return rest, true
}

func (h *TunnelHub) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.limiter.Allow("ws:ip:"+relayClientIP(r, h.cfg.TrustedProxies), 30, time.Minute) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
		return
	}
	if !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error":   "tunnel_unsupported_on_worker",
			"message": "Postgres wire tunnels require the standalone relay",
		})
		return
	}
	connection, ok := parsePgTunnelPath(r)
	if !ok || strings.ToUpper(r.Method) != http.MethodGet {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	headerToken := strings.TrimSpace(r.Header.Get(sessionTokenHeader))
	if headerToken != "" && (len(headerToken) > 256 || !shared.SessionTokenRe.MatchString(headerToken)) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_session"})
		return
	}
	maxTunnels := h.cfg.MaxTunnels
	if maxTunnels <= 0 {
		maxTunnels = 500
	}
	h.mu.Lock()
	full := len(h.active) >= maxTunnels
	h.mu.Unlock()
	if full {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too_many_tunnels"})
		return
	}
	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(wsMaxMessageSize)
	session := newTunnelSession(h, ws, connection, headerToken)
	h.mu.Lock()
	if len(h.active) >= maxTunnels {
		h.mu.Unlock()
		session.writeClose(1013, "too_many_tunnels")
		return
	}
	h.active[session] = struct{}{}
	h.mu.Unlock()
	go session.run()
}

func (h *TunnelHub) CloseAll() {
	h.mu.Lock()
	sessions := make([]*tunnelSession, 0, len(h.active))
	for s := range h.active {
		sessions = append(sessions, s)
	}
	h.mu.Unlock()
	for _, s := range sessions {
		s.finish("relay_shutting_down", finishOptions{wsCode: 1001, sendTerminate: true})
	}
}

func (h *TunnelHub) Size() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.active)
}

const (
	msgText = iota
	msgBinary
	msgClose
	msgTimeout
)

type wsMessage struct {
	kind int
	data []byte
}

type fatalSpec struct {
	code    string
	message string
}

type finishOptions struct {
	wsCode        int
	fatal         *fatalSpec
	textError     string
	sendTerminate bool
}

type tunnelSession struct {
	hub                *TunnelHub
	ws                 *websocket.Conn
	connection         string
	pendingHeaderToken string
	inbox              chan wsMessage
	done               chan struct{}
	writeMu            sync.Mutex

	finishOnce sync.Once
	opened     atomic.Bool
	openedAt   time.Time
	bytesIn    atomic.Int64
	bytesOut   atomic.Int64

	plan      *SQLPlan
	authInput AuthorizeInput

	upstreamMu sync.Mutex
	upstream   net.Conn

	timerMu     sync.Mutex
	idleTimer   *time.Timer
	expiryTimer *time.Timer
	pongMu      sync.Mutex
	pongPending bool
	pongTimer   *time.Timer
	recheckNow  atomic.Bool
}

func newTunnelSession(hub *TunnelHub, ws *websocket.Conn, connection, headerToken string) *tunnelSession {
	return &tunnelSession{
		hub:                hub,
		ws:                 ws,
		connection:         connection,
		pendingHeaderToken: headerToken,
		inbox:              make(chan wsMessage, 64),
		done:               make(chan struct{}),
	}
}

func (s *tunnelSession) writeMessageLocked(messageType int, data []byte, timeout time.Duration) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if timeout > 0 {
		_ = s.ws.SetWriteDeadline(time.Now().Add(timeout))
	} else {
		_ = s.ws.SetWriteDeadline(time.Time{})
	}
	return s.ws.WriteMessage(messageType, data)
}

func (s *tunnelSession) writeBinary(data []byte) error {
	return s.writeMessageLocked(websocket.BinaryMessage, data, 30*time.Second)
}

func (s *tunnelSession) writeText(text string) error {
	return s.writeMessageLocked(websocket.TextMessage, []byte(text), 10*time.Second)
}

func (s *tunnelSession) writePing() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.ws.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(5*time.Second))
}

func (s *tunnelSession) writeClose(code int, reason string) {
	reasonRunes := []rune(reason)
	if len(reasonRunes) > 120 {
		reason = string(reasonRunes[:120])
	}
	s.writeMu.Lock()
	_ = s.ws.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(code, reason),
		time.Now().Add(1500*time.Millisecond),
	)
	s.writeMu.Unlock()
	_ = s.ws.Close()
}

func (s *tunnelSession) resetIdle() {
	idleMS := s.hub.cfg.IdleMS
	if idleMS <= 0 {
		return
	}
	s.timerMu.Lock()
	defer s.timerMu.Unlock()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	select {
	case <-s.done:
		return
	default:
	}
	s.idleTimer = time.AfterFunc(time.Duration(idleMS)*time.Millisecond, func() {
		s.finish("idle_timeout", finishOptions{
			wsCode:        4408,
			sendTerminate: true,
			fatal:         &fatalSpec{code: "08006", message: "Claimcheck tunnel idle timeout"},
		})
	})
}

func (s *tunnelSession) stopTimers() {
	s.timerMu.Lock()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	s.timerMu.Unlock()
	s.pongMu.Lock()
	if s.pongTimer != nil {
		s.pongTimer.Stop()
		s.pongTimer = nil
	}
	s.pongMu.Unlock()
}

func (s *tunnelSession) finish(reason string, opts finishOptions) {
	s.finishOnce.Do(func() {
		close(s.done)
		s.stopTimers()
		s.hub.mu.Lock()
		delete(s.hub.active, s)
		s.hub.mu.Unlock()

		s.upstreamMu.Lock()
		conn := s.upstream
		s.upstream = nil
		s.upstreamMu.Unlock()
		if conn != nil {
			if opts.sendTerminate {
				_ = writeAll(conn, buildTerminateMessage())
			}
			_ = conn.Close()
		}

		if s.opened.Load() {
			log.Printf("[pg-tunnel] closed connection=%s durationMs=%d bytesIn=%d bytesOut=%d reason=%s",
				s.connection, time.Since(s.openedAt).Milliseconds(), s.bytesIn.Load(), s.bytesOut.Load(), reason)
		} else {
			log.Printf("[pg-tunnel] rejected connection=%s reason=%s", s.connection, reason)
		}

		if opts.fatal != nil {
			_ = s.writeBinary(buildPgErrorResponse("FATAL", opts.fatal.code, opts.fatal.message))
		} else if opts.textError != "" {
			_ = s.writeText(string(mustJSON(map[string]string{"type": "error", "reason": opts.textError})))
		}
		wsCode := opts.wsCode
		if wsCode == 0 {
			wsCode = 1000
		}
		s.writeClose(wsCode, reason)
	})
}

func (s *tunnelSession) readLoop() {
	for {
		mt, data, err := s.ws.ReadMessage()
		if err != nil {
			s.pushMessage(wsMessage{kind: msgClose})
			return
		}
		switch mt {
		case websocket.TextMessage:
			if !s.pushMessage(wsMessage{kind: msgText, data: data}) {
				return
			}
		case websocket.BinaryMessage:
			if !s.pushMessage(wsMessage{kind: msgBinary, data: data}) {
				return
			}
		}
	}
}

func (s *tunnelSession) pushMessage(msg wsMessage) bool {
	select {
	case s.inbox <- msg:
		return true
	case <-s.done:
		return false
	}
}

func (s *tunnelSession) nextMessage(timeout time.Duration) (wsMessage, bool) {
	if timeout <= 0 {
		select {
		case msg := <-s.inbox:
			return msg, true
		case <-s.done:
			return wsMessage{}, false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case msg := <-s.inbox:
		return msg, true
	case <-s.done:
		return wsMessage{}, false
	case <-timer.C:
		return wsMessage{kind: msgTimeout}, true
	}
}

func (s *tunnelSession) run() {
	s.ws.SetPongHandler(func(string) error {
		s.pongMu.Lock()
		if s.pongTimer != nil {
			s.pongTimer.Stop()
			s.pongTimer = nil
		}
		s.pongPending = false
		s.pongMu.Unlock()
		return nil
	})
	go s.readLoop()

	// Token is either on the upgrade header or in the first text frame.
	token := strings.TrimSpace(s.pendingHeaderToken)
	if s.pendingHeaderToken == "" {
		msg, ok := s.nextMessage(time.Duration(orDefault(s.hub.cfg.AuthTimeoutMS, 5000)) * time.Millisecond)
		if !ok {
			return
		}
		switch msg.kind {
		case msgTimeout:
			s.finish("auth_timeout", finishOptions{wsCode: 4401, textError: "auth_timeout"})
			return
		case msgClose:
			s.finish("client_closed", finishOptions{})
			return
		case msgBinary:
			s.finish("auth_required", finishOptions{wsCode: 4401, textError: "auth_required"})
			return
		case msgText:
			var authFrame struct {
				Type         string `json:"type"`
				SessionToken string `json:"sessionToken"`
			}
			if err := json.Unmarshal(msg.data, &authFrame); err != nil || authFrame.Type != "auth" || authFrame.SessionToken == "" {
				s.finish("invalid_auth_frame", finishOptions{wsCode: 4400, textError: "invalid_auth_frame"})
				return
			}
			token = strings.TrimSpace(authFrame.SessionToken)
		}
	}
	if token == "" || len(token) > 256 || !shared.SessionTokenRe.MatchString(token) {
		s.finish("invalid_session", finishOptions{wsCode: 4401, textError: "invalid_session"})
		return
	}

	authInput := AuthorizeInput{
		SessionToken: token,
		Connection:   s.connection,
		Method:       "POST",
		RawPath:      "/tunnel",
		RawQuery:     "",
		Mode:         "tunnel",
	}
	s.authInput = authInput
	result, err := s.hub.vault.Authorize(context.Background(), authInput)
	if err != nil {
		s.finish("vault_unavailable", finishOptions{wsCode: 1011, textError: "vault_unavailable"})
		return
	}
	if !result.Allow {
		s.finish(result.Reason, finishOptions{wsCode: 4403, textError: result.Reason})
		return
	}
	kind, err := planKind(result.Plan)
	if err != nil || kind != "postgres" {
		s.finish("kind_mismatch", finishOptions{wsCode: 4403, textError: "kind_mismatch"})
		return
	}
	var plan SQLPlan
	if err := json.Unmarshal(result.Plan, &plan); err != nil {
		s.finish("record_integrity", finishOptions{wsCode: 1011, textError: "record_integrity"})
		return
	}
	s.plan = &plan

	ready := map[string]any{
		"type":       "ready",
		"connection": s.connection,
		"expiresAt":  plan.ExpiresAt,
	}
	if err := s.writeText(string(mustJSON(ready))); err != nil {
		s.finish("client_closed", finishOptions{})
		return
	}

	handshakeTimeout := time.Duration(orDefault(s.hub.cfg.HandshakeMS, 12000)) * time.Millisecond
	startupDeadline := time.Now().Add(handshakeTimeout)
	var startupBuffer []byte
	var startupParams map[string]string
	for startupParams == nil {
		remaining := time.Until(startupDeadline)
		if remaining <= 0 {
			s.finish("handshake_timeout", finishOptions{
				wsCode: 4408,
				fatal:  &fatalSpec{code: "08006", message: "Claimcheck tunnel handshake timed out"},
			})
			return
		}
		msg, ok := s.nextMessage(remaining)
		if !ok {
			return
		}
		switch msg.kind {
		case msgTimeout:
			s.finish("handshake_timeout", finishOptions{
				wsCode: 4408,
				fatal:  &fatalSpec{code: "08006", message: "Claimcheck tunnel handshake timed out"},
			})
			return
		case msgClose:
			s.finish("client_closed", finishOptions{})
			return
		case msgText:
			s.finish("unexpected_text_frame", finishOptions{
				wsCode: 4400,
				fatal:  &fatalSpec{code: "08P01", message: "expected PostgreSQL startup bytes"},
			})
			return
		case msgBinary:
			s.bytesIn.Add(int64(len(msg.data)))
			startupBuffer = append(startupBuffer, msg.data...)
			if len(startupBuffer) > maxStartupBytes {
				s.finish("startup_too_large", finishOptions{
					wsCode: 4400,
					fatal:  &fatalSpec{code: "08P01", message: "PostgreSQL startup packet is too large"},
				})
				return
			}
			parsed, parseErr := parseClientStartup(startupBuffer)
			if parseErr != nil {
				wireErr := asPgWireError(parseErr, plan.Password)
				s.finish(wireErr.Code, finishOptions{
					wsCode: 4400,
					fatal:  &fatalSpec{code: "08P01", message: wireErr.Message},
				})
				return
			}
			if parsed == nil {
				continue
			}
			rest := startupBuffer[parsed.consumed:]
			startupBuffer = append([]byte(nil), rest...)
			switch parsed.kind {
			case "ssl":
				if err := s.writeBinary([]byte("N")); err != nil {
					s.finish("client_closed", finishOptions{})
					return
				}
			case "cancel":
				_ = sendCancelRequest(&plan, parsed.raw, 5*time.Second)
				s.finish("cancel_requested", finishOptions{wsCode: 1000})
				return
			case "startup":
				startupParams = parsed.params
			}
		}
	}

	upstreamConn, serverBytes, upstreamErr := connectUpstreamAndAuthenticate(&plan, startupParams, handshakeTimeout)
	if upstreamErr != nil {
		wireErr := asPgWireError(upstreamErr, plan.Password)
		log.Printf("[pg-tunnel] upstream handshake failed connection=%s code=%s error=%s",
			s.connection, wireErr.Code, SanitizeErrorMessage(errors.New(wireErr.Message), plan.Password))
		pgCode := "08006"
		if wireErr.Code == "upstream_auth_failed" {
			pgCode = "28000"
		}
		s.finish(wireErr.Code, finishOptions{
			wsCode: 1011,
			fatal:  &fatalSpec{code: pgCode, message: wireErr.Message},
		})
		return
	}

	s.upstreamMu.Lock()
	s.upstream = upstreamConn
	s.upstreamMu.Unlock()
	select {
	case <-s.done:
		_ = upstreamConn.Close()
		return
	default:
	}

	s.opened.Store(true)
	s.openedAt = time.Now()
	expiresAtLog := int64(0)
	if plan.ExpiresAt != nil {
		expiresAtLog = *plan.ExpiresAt
	}
	log.Printf("[pg-tunnel] opened connection=%s expiresAt=%d", s.connection, expiresAtLog)

	s.bytesOut.Add(int64(len(serverBytes)))
	if err := s.writeBinary(serverBytes); err != nil {
		s.finish("client_closed", finishOptions{sendTerminate: true})
		return
	}

	// Drain any client bytes that arrived while the upstream handshake ran.
	var pending [][]byte
	if len(startupBuffer) > 0 {
		pending = append(pending, startupBuffer)
	}
drain:
	for {
		select {
		case msg := <-s.inbox:
			switch msg.kind {
			case msgBinary:
				s.bytesIn.Add(int64(len(msg.data)))
				if len(msg.data) > 0 {
					pending = append(pending, msg.data)
				}
			case msgClose:
				s.finish("client_closed", finishOptions{sendTerminate: true})
				return
			case msgText:
				s.finish("unexpected_text_frame", finishOptions{
					wsCode:        4400,
					sendTerminate: true,
					fatal:         &fatalSpec{code: "08P01", message: "expected PostgreSQL protocol bytes"},
				})
				return
			}
		default:
			break drain
		}
	}
	for _, chunk := range pending {
		if len(chunk) == 0 {
			continue
		}
		if err := writeAll(upstreamConn, chunk); err != nil {
			s.finish("upstream_error", finishOptions{wsCode: 1011})
			return
		}
	}

	s.startExpiryTimer()
	s.resetIdle()
	s.startRecheckLoop()
	s.startPingLoop()

	go s.pipeClientToUpstream(upstreamConn)
	go s.pipeUpstreamToClient(upstreamConn)

	<-s.done
}

func (s *tunnelSession) pipeClientToUpstream(conn net.Conn) {
	for {
		select {
		case msg := <-s.inbox:
			switch msg.kind {
			case msgBinary:
				s.bytesIn.Add(int64(len(msg.data)))
				s.resetIdle()
				if err := writeAll(conn, msg.data); err != nil {
					s.finish("upstream_error", finishOptions{wsCode: 1011})
					return
				}
			case msgText:
				s.finish("protocol_error", finishOptions{
					wsCode:        4400,
					sendTerminate: true,
					fatal:         &fatalSpec{code: "08P01", message: "expected PostgreSQL protocol bytes"},
				})
				return
			case msgClose:
				s.finish("client_closed", finishOptions{sendTerminate: true})
				return
			}
		case <-s.done:
			return
		}
	}
}

func (s *tunnelSession) pipeUpstreamToClient(conn net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			select {
			case <-s.done:
				return
			default:
			}
			s.bytesOut.Add(int64(n))
			s.resetIdle()
			if writeErr := s.writeBinary(buf[:n]); writeErr != nil {
				s.finish("client_send_failed", finishOptions{sendTerminate: true})
				return
			}
		}
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Printf("[pg-tunnel] upstream error connection=%s error=%s",
					s.connection, SanitizeErrorMessage(err, s.plan.Password))
				s.finish("upstream_error", finishOptions{wsCode: 1011})
			} else {
				s.finish("upstream_closed", finishOptions{wsCode: 1011})
			}
			return
		}
	}
}

func (s *tunnelSession) startExpiryTimer() {
	if s.plan == nil || s.plan.ExpiresAt == nil {
		return
	}
	delay := time.Until(time.UnixMilli(*s.plan.ExpiresAt))
	if delay < 0 {
		delay = 0
	}
	s.timerMu.Lock()
	s.expiryTimer = time.AfterFunc(delay, func() {
		s.finish("grant_expired", finishOptions{
			wsCode:        4408,
			sendTerminate: true,
			fatal:         &fatalSpec{code: "28000", message: "Claimcheck grant expired"},
		})
	})
	s.timerMu.Unlock()
}

func (s *tunnelSession) startRecheckLoop() {
	intervalMS := s.hub.cfg.RecheckMS
	if intervalMS <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(time.Duration(intervalMS) * time.Millisecond)
		defer ticker.Stop()
		var checking atomic.Bool
		var consecutiveFailures int
		for {
			select {
			case <-s.done:
				return
			case <-ticker.C:
				if !checking.CompareAndSwap(false, true) {
					continue
				}
				go func() {
					defer checking.Store(false)
					result, err := s.hub.vault.Authorize(context.Background(), s.authInput)
					select {
					case <-s.done:
						return
					default:
					}
					if err != nil {
						consecutiveFailures++
						if consecutiveFailures >= 2 {
							s.finish("vault_unavailable", finishOptions{
								wsCode:        1011,
								sendTerminate: true,
								fatal:         &fatalSpec{code: "08006", message: "Claimcheck vault unavailable"},
							})
						}
						return
					}
					if !result.Allow {
						s.finish("session_revoked", finishOptions{
							wsCode:        4403,
							sendTerminate: true,
							fatal:         &fatalSpec{code: "28000", message: "Claimcheck session is no longer valid"},
						})
						return
					}
					kind, kindErr := planKind(result.Plan)
					if kindErr != nil || kind != "postgres" {
						s.finish("session_revoked", finishOptions{
							wsCode:        4403,
							sendTerminate: true,
							fatal:         &fatalSpec{code: "28000", message: "Claimcheck session is no longer valid"},
						})
						return
					}
					consecutiveFailures = 0
				}()
			}
		}
	}()
}

func (s *tunnelSession) startPingLoop() {
	intervalMS := s.hub.cfg.PingMS
	if intervalMS <= 0 {
		return
	}
	pongTimeout := time.Duration(orDefault(s.hub.cfg.PongMS, 15000)) * time.Millisecond
	go func() {
		ticker := time.NewTicker(time.Duration(intervalMS) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-ticker.C:
				s.pongMu.Lock()
				if s.pongPending {
					s.pongMu.Unlock()
					s.finish("keepalive_timeout", finishOptions{wsCode: 4408, sendTerminate: true})
					return
				}
				s.pongPending = true
				if s.pongTimer != nil {
					s.pongTimer.Stop()
				}
				s.pongTimer = time.AfterFunc(pongTimeout, func() {
					s.finish("keepalive_timeout", finishOptions{wsCode: 4408, sendTerminate: true})
				})
				s.pongMu.Unlock()
				if err := s.writePing(); err != nil {
					s.finish("keepalive_failed", finishOptions{wsCode: 1011, sendTerminate: true})
					return
				}
			}
		}
	}()
}

func asPgWireError(err error, password string) *PgWireError {
	var wireErr *PgWireError
	if errors.As(err, &wireErr) {
		return wireErr
	}
	return newPgWireError("upstream_error", SanitizeErrorMessage(err, password))
}

func orDefault(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}
