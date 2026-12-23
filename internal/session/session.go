package session

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

func codeErr(code string) error { return &Error{Code: code} }

func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

const (
	CLEANUP_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
	MAX_WAIT_SECONDS     = 55
)

type InitInput struct {
	RequestID          string
	Code               string
	PollTokenHash      string
	Reason             string
	AgentLabel         string
	RequesterIP        string
	RequestedByUserID  string
	PendingTtlSeconds  int
	DeliveryTtlSeconds int
	Items              []shared.RequestItem
}

type PollResult struct {
	Status int
	Body   map[string]any
}

type CheckResult struct {
	Valid  bool
	Reason string
	User   *shared.Actor
	Grants []shared.Grant
}

type Manager struct {
	pool   *pgxpool.Pool
	store  *store.Store
	mu     sync.Mutex
	hub    map[string]map[chan struct{}]struct{}
	closed chan struct{}
}

func NewManager(st *store.Store) *Manager {
	m := &Manager{
		pool:   st.Pool(),
		store:  st,
		hub:    map[string]map[chan struct{}]struct{}{},
		closed: make(chan struct{}),
	}
	return m
}

func (m *Manager) Start(ctx context.Context) {
	go m.listenLoop(ctx)
	go m.sweepLoop(ctx)
}

func (m *Manager) Subscribe(requestID string) (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	if m.hub[requestID] == nil {
		m.hub[requestID] = map[chan struct{}]struct{}{}
	}
	m.hub[requestID][ch] = struct{}{}
	m.mu.Unlock()
	cancel := func() {
		m.mu.Lock()
		if set := m.hub[requestID]; set != nil {
			delete(set, ch)
			if len(set) == 0 {
				delete(m.hub, requestID)
			}
		}
		m.mu.Unlock()
	}
	return ch, cancel
}

func (m *Manager) notifyLocal(requestID string) {
	m.mu.Lock()
	set := m.hub[requestID]
	for ch := range set {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	m.mu.Unlock()
}

func (m *Manager) listenLoop(ctx context.Context) {
	cfg := m.pool.Config().ConnConfig.Copy()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.closed:
			return
		default:
		}
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			log.Printf("[session] notify connect failed: %s", shared.SanitizeErrorMessage(err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if _, err := conn.Exec(ctx, `LISTEN claimcheck_session_events`); err != nil {
			_ = conn.Close(context.Background())
			continue
		}
		for {
			notification, err := conn.WaitForNotification(ctx)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("[session] notify wait failed: %s", shared.SanitizeErrorMessage(err))
				}
				_ = conn.Close(context.Background())
				break
			}
			if notification != nil && notification.Payload != "" {
				m.notifyLocal(notification.Payload)
			}
		}
	}
}

func (m *Manager) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.SweepExpired(ctx); err != nil {
				log.Printf("[session] sweep failed: %s", shared.SanitizeErrorMessage(err))
			}
		}
	}
}

func (m *Manager) SweepExpired(ctx context.Context) error {
	now := time.Now().UnixMilli()
	rows, err := m.pool.Query(ctx, `UPDATE sessions SET status='expired', terminal_at=$1, updated_at=$1
		WHERE status='pending' AND pending_expires_at <= $1 RETURNING request_id`, now)
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows2, err := m.pool.Query(ctx, `UPDATE sessions SET status='expired', delivery_expired=TRUE, terminal_at=$1, updated_at=$1, grants='[]'
		WHERE status='approved' AND delivered_at IS NULL AND delivery_expires_at <= $1 RETURNING request_id`, now)
	if err != nil {
		return err
	}
	for rows2.Next() {
		var id string
		if err := rows2.Scan(&id); err != nil {
			rows2.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows2.Close()
	if err := rows2.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		_, _ = m.pool.Exec(ctx, `SELECT pg_notify('claimcheck_session_events', $1)`, id)
		m.notifyLocal(id)
		// refresh the displayed session status in the index
		if st, err := m.loadState(ctx, m.pool, id); err == nil && st != nil {
			_ = m.updateIndexPool(ctx, st)
		}
	}
	m.store.DeleteOldSessionIndex(ctx, now-CLEANUP_RETENTION_MS)
	_, _ = m.pool.Exec(ctx, `DELETE FROM rate_limits WHERE window_start < $1`, now/1000-86_400)
	_, _ = m.pool.Exec(ctx, `DELETE FROM sessions
		WHERE (status IN ('revoked', 'denied', 'expired') AND COALESCE(terminal_at, updated_at) < $1)
		   OR (status = 'approved' AND delivered_at IS NOT NULL AND updated_at < $1)`, now-CLEANUP_RETENTION_MS)
	return nil
}

type queryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func scanState(row pgx.Row) (*shared.SessionState, error) {
	var s shared.SessionState
	var itemsRaw, grantsRaw string
	var publishedByID, approvedByEmail, deniedByID, deniedByEmail, revokedBy, tokenHash *string
	var approvedAt, deniedAt, revokedAt, terminalAt, deliveredAt *int64
	err := row.Scan(
		&s.RequestID, &s.Code, &s.PollTokenHash, &s.Reason, &s.AgentLabel, &s.RequesterIP,
		&s.RequestedByUserID, &s.CreatedAt, new(int64), &s.PendingExpiresAt, &s.DeliveryExpiresAt, &s.DeliveryTtlSeconds, &s.Status,
		&itemsRaw, &grantsRaw, &publishedByID, &approvedByEmail, &approvedAt,
		&deniedByID, &deniedByEmail, &deniedAt, &revokedAt, &revokedBy, &terminalAt, &s.DeliveryExpired,
		&tokenHash, &deliveredAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(itemsRaw), &s.Items)
	_ = json.Unmarshal([]byte(grantsRaw), &s.Grants)
	if s.Items == nil {
		s.Items = []shared.RequestItem{}
	}
	if s.Grants == nil {
		s.Grants = []shared.Grant{}
	}
	if approvedAt != nil {
		s.ApprovedAt = approvedAt
	}
	if deniedAt != nil {
		s.DeniedAt = deniedAt
	}
	if revokedAt != nil {
		s.RevokedAt = revokedAt
	}
	if terminalAt != nil {
		s.TerminalAt = terminalAt
	}
	if deliveredAt != nil {
		s.DeliveredAt = deliveredAt
	}
	if tokenHash != nil {
		s.TokenHash = *tokenHash
	}
	if revokedBy != nil {
		s.RevokedBy = *revokedBy
	}
	if publishedByID != nil || approvedByEmail != nil {
		actor := &shared.Actor{}
		if publishedByID != nil {
			actor.Sub = *publishedByID
		}
		if approvedByEmail != nil {
			actor.Email = *approvedByEmail
		}
		s.ApprovedBy = actor
	}
	if deniedByID != nil || deniedByEmail != nil {
		actor := &shared.Actor{}
		if deniedByID != nil {
			actor.Sub = *deniedByID
		}
		if deniedByEmail != nil {
			actor.Email = *deniedByEmail
		}
		s.DeniedBy = actor
	}
	return &s, nil
}

const sessionColumns = `request_id, code, poll_token_hash, reason, agent_label, requester_ip,
	COALESCE(requested_by_user_id, ''), created_at, updated_at, pending_expires_at, delivery_expires_at, delivery_ttl_seconds, status,
	items, grants, approved_by_id, approved_by_email, approved_at,
	denied_by_id, denied_by_email, denied_at, revoked_at, revoked_by, terminal_at, delivery_expired,
	token_hash, delivered_at`

func (m *Manager) loadState(ctx context.Context, q queryRower, requestID string) (*shared.SessionState, error) {
	return scanState(q.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE request_id=$1`, requestID))
}

func (m *Manager) loadForUpdate(ctx context.Context, tx pgx.Tx, requestID string) (*shared.SessionState, error) {
	return scanState(tx.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE request_id=$1 FOR UPDATE`, requestID))
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (m *Manager) saveTx(ctx context.Context, tx pgx.Tx, s *shared.SessionState, notify bool) error {
	now := time.Now().UnixMilli()
	itemsJSON, _ := json.Marshal(s.Items)
	grantsJSON, _ := json.Marshal(s.Grants)
	var appSub, appEmail, denSub, denEmail any
	if s.ApprovedBy != nil {
		appSub = nullableStr(s.ApprovedBy.Sub)
		appEmail = nullableStr(s.ApprovedBy.Email)
	}
	if s.DeniedBy != nil {
		denSub = nullableStr(s.DeniedBy.Sub)
		denEmail = nullableStr(s.DeniedBy.Email)
	}
	_, err := tx.Exec(ctx, `UPDATE sessions SET
		updated_at=$1, pending_expires_at=$2, delivery_expires_at=$3, delivery_ttl_seconds=$4, status=$5,
		items=$6, grants=$7, approved_by_id=$8, approved_by_email=$9, approved_at=$10,
		denied_by_id=$11, denied_by_email=$12, denied_at=$13, revoked_at=$14, revoked_by=$15,
		terminal_at=$16, delivery_expired=$17, token_hash=$18, delivered_at=$19
		WHERE request_id=$20`,
		now, s.PendingExpiresAt, s.DeliveryExpiresAt, s.DeliveryTtlSeconds, s.Status,
		string(itemsJSON), string(grantsJSON), appSub, appEmail, s.ApprovedAt,
		denSub, denEmail, s.DeniedAt, s.RevokedAt, nullableStr(s.RevokedBy),
		s.TerminalAt, s.DeliveryExpired, nullableStr(s.TokenHash), s.DeliveredAt, s.RequestID)
	if err != nil {
		return err
	}
	if err := m.updateIndexTx(ctx, tx, s); err != nil {
		log.Printf("[session] index update failed request=%s error=%s", s.RequestID, shared.SanitizeErrorMessage(err))
	}
	if notify {
		if _, err := tx.Exec(ctx, `SELECT pg_notify('claimcheck_session_events', $1)`, s.RequestID); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) effectiveStatus(s *shared.SessionState) string {
	if s.Status == "approved" && s.DeliveredAt != nil {
		return "delivered"
	}
	if s.Status == "approved" && s.DeliveryExpired {
		return "expired"
	}
	return s.Status
}

func (m *Manager) indexArgs(s *shared.SessionState, now int64) []any {
	var expiresAt any
	if len(s.Grants) > 0 {
		var max int64
		for _, g := range s.Grants {
			if g.ExpiresAt > max {
				max = g.ExpiresAt
			}
		}
		expiresAt = max
	} else if s.Status == "pending" {
		expiresAt = s.PendingExpiresAt
	}
	var userID, email any
	if s.ApprovedBy != nil {
		userID = nullableStr(s.ApprovedBy.Sub)
		email = nullableStr(s.ApprovedBy.Email)
	}
	items := make([]map[string]string, 0, len(s.Items))
	for _, item := range s.Items {
		items = append(items, map[string]string{"connection": item.ConnectionID, "capability": item.Capability})
	}
	itemsJSON, _ := json.Marshal(items)
	return []any{s.RequestID, userID, email, m.effectiveStatus(s), s.CreatedAt, now, expiresAt, s.Reason, string(itemsJSON)}
}

const upsertIndexSQL = `INSERT INTO sessions_index (session_id, request_id, user_id, email, status, created_at, updated_at, expires_at, reason, items)
	VALUES ($1,$1,$2,$3,$4,$5,$6,$7,$8,$9)
	ON CONFLICT(session_id) DO UPDATE SET user_id=EXCLUDED.user_id, email=EXCLUDED.email,
	  status=EXCLUDED.status, updated_at=EXCLUDED.updated_at, expires_at=EXCLUDED.expires_at`

func (m *Manager) updateIndexTx(ctx context.Context, tx pgx.Tx, s *shared.SessionState) error {
	_, err := tx.Exec(ctx, upsertIndexSQL, m.indexArgs(s, time.Now().UnixMilli())...)
	return err
}

func (m *Manager) updateIndexPool(ctx context.Context, s *shared.SessionState) error {
	_, err := m.pool.Exec(ctx, upsertIndexSQL, m.indexArgs(s, time.Now().UnixMilli())...)
	return err
}

func (m *Manager) Init(ctx context.Context, input InitInput) error {
	now := time.Now().UnixMilli()
	itemsJSON, _ := json.Marshal(input.Items)
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO sessions (request_id, code, poll_token_hash, reason, agent_label, requester_ip, requested_by_user_id,
		created_at, updated_at, pending_expires_at, delivery_expires_at, delivery_ttl_seconds, status, items, grants)
		VALUES ($1,$2,$3,$4,$5,$6,$12,$7,$7,$8,$9,$10,'pending',$11,'[]')
		ON CONFLICT(request_id) DO NOTHING`,
		input.RequestID, input.Code, input.PollTokenHash, input.Reason, input.AgentLabel, input.RequesterIP,
		now, now+int64(input.PendingTtlSeconds)*1000, now+int64(input.DeliveryTtlSeconds)*1000, input.DeliveryTtlSeconds, string(itemsJSON),
		input.RequestedByUserID)
	if err != nil {
		return err
	}
	state := &shared.SessionState{
		RequestID: input.RequestID, Code: input.Code, PollTokenHash: input.PollTokenHash,
		Reason: input.Reason, AgentLabel: input.AgentLabel, RequesterIP: input.RequesterIP,
		RequestedByUserID: input.RequestedByUserID,
		CreatedAt:         now, PendingExpiresAt: now + int64(input.PendingTtlSeconds)*1000,
		DeliveryExpiresAt:  now + int64(input.DeliveryTtlSeconds)*1000,
		DeliveryTtlSeconds: input.DeliveryTtlSeconds, Status: "pending",
		Items: input.Items, Grants: []shared.Grant{},
	}
	if err := m.updateIndexTx(ctx, tx, state); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (m *Manager) PublicState(ctx context.Context, requestID string) (*shared.PublicSessionState, error) {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	s, err := m.loadForUpdate(ctx, tx, requestID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, nil
	}
	changed, err := m.refreshExpiryTx(ctx, tx, s)
	if err != nil {
		return nil, err
	}
	if changed {
		if err := m.saveTx(ctx, tx, s, true); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		m.notifyLocal(s.RequestID)
	} else {
		_ = tx.Rollback(ctx)
	}
	pub := &shared.PublicSessionState{
		RequestID: s.RequestID, Code: s.Code, Reason: s.Reason, AgentLabel: s.AgentLabel,
		RequesterIP: s.RequesterIP, RequestedByUserID: s.RequestedByUserID,
		CreatedAt: s.CreatedAt, PendingExpiresAt: s.PendingExpiresAt,
		Status: s.Status, Items: s.Items, ApprovedBy: s.ApprovedBy, ApprovedAt: s.ApprovedAt,
	}
	if len(s.Grants) > 0 {
		max := s.Grants[0].ExpiresAt
		for _, g := range s.Grants[1:] {
			if g.ExpiresAt > max {
				max = g.ExpiresAt
			}
		}
		pub.ExpiresAt = &max
	}
	return pub, nil
}

func (m *Manager) refreshExpiryTx(ctx context.Context, tx pgx.Tx, s *shared.SessionState) (bool, error) {
	_ = ctx
	_ = tx
	now := time.Now().UnixMilli()
	if s.Status == "pending" && now >= s.PendingExpiresAt {
		s.Status = "expired"
		s.TerminalAt = &now
		s.Grants = []shared.Grant{}
		return true, nil
	}
	if s.Status == "approved" {
		if s.DeliveredAt == nil && now >= s.DeliveryExpiresAt {
			s.Status = "expired"
			s.TerminalAt = &now
			s.DeliveryExpired = true
			s.Grants = []shared.Grant{}
			return true, nil
		}
		active := make([]shared.Grant, 0, len(s.Grants))
		for _, g := range s.Grants {
			if g.ExpiresAt > now {
				active = append(active, g)
			}
		}
		if len(active) != len(s.Grants) {
			s.Grants = active
			if len(active) == 0 {
				s.Status = "expired"
				s.TerminalAt = &now
			}
			return true, nil
		}
	}
	return false, nil
}

func (m *Manager) Approve(ctx context.Context, requestID string, by shared.Actor, input []shared.ApproveGrantInput) error {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	s, err := m.loadForUpdate(ctx, tx, requestID)
	if err != nil {
		return err
	}
	if s == nil {
		return codeErr("not_found")
	}
	changed, err := m.refreshExpiryTx(ctx, tx, s)
	if err != nil {
		return err
	}
	if changed {
		if err := m.saveTx(ctx, tx, s, true); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		m.notifyLocal(s.RequestID)
		return codeErr("not_pending")
	}
	if s.Status != "pending" {
		return codeErr("not_pending")
	}
	now := time.Now().UnixMilli()
	if now >= s.PendingExpiresAt {
		s.Status = "expired"
		s.TerminalAt = &now
		s.Grants = []shared.Grant{}
		if err := m.saveTx(ctx, tx, s, true); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		m.notifyLocal(s.RequestID)
		return codeErr("expired")
	}
	if len(input) == 0 {
		return codeErr("no_items_selected")
	}
	itemsByKey := map[string]shared.RequestItem{}
	for _, item := range s.Items {
		itemsByKey[item.Key] = item
	}
	seenItems := map[string]bool{}
	seenConnections := map[string]bool{}
	seenServices := map[string]bool{}
	grants := make([]shared.Grant, 0, len(input))
	for _, requested := range input {
		item, ok := itemsByKey[requested.ItemKey]
		if !ok {
			return codeErr("unknown_item")
		}
		if seenItems[requested.ItemKey] {
			return codeErr("duplicate_item")
		}
		seenItems[requested.ItemKey] = true
		if item.ConnectionID != requested.ConnectionID || item.Capability != requested.Capability {
			return codeErr("item_mismatch")
		}
		if seenConnections[item.ConnectionID] {
			return codeErr("duplicate_connection")
		}
		seenConnections[item.ConnectionID] = true
		if seenServices[item.Service] {
			return codeErr("duplicate_service")
		}
		seenServices[item.Service] = true
		if requested.Version < 1 {
			return codeErr("invalid_version")
		}
		ttlSeconds := float64(item.TtlSeconds)
		if float64(item.MaxTtlSeconds) < ttlSeconds {
			ttlSeconds = float64(item.MaxTtlSeconds)
		}
		if requested.TtlSeconds < ttlSeconds {
			ttlSeconds = requested.TtlSeconds
		}
		if ttlSeconds < 1 {
			return codeErr("invalid_ttl")
		}
		grants = append(grants, shared.Grant{
			ItemKey: item.Key, ConnectionID: item.ConnectionID, Version: requested.Version,
			Capability: item.Capability, ExpiresAt: now + int64(ttlSeconds)*1000,
		})
	}
	s.Status = "approved"
	s.ApprovedBy = &by
	s.ApprovedAt = &now
	s.Grants = grants
	s.DeliveryExpiresAt = now + int64(s.DeliveryTtlSeconds)*1000
	s.DeliveryExpired = false
	s.TokenHash = ""
	s.DeliveredAt = nil
	if err := m.saveTx(ctx, tx, s, true); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	m.notifyLocal(s.RequestID)
	return nil
}

func (m *Manager) Deny(ctx context.Context, requestID string, by shared.Actor) error {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	s, err := m.loadForUpdate(ctx, tx, requestID)
	if err != nil {
		return err
	}
	if s == nil {
		return codeErr("not_found")
	}
	changed, err := m.refreshExpiryTx(ctx, tx, s)
	if err != nil {
		return err
	}
	if changed {
		if err := m.saveTx(ctx, tx, s, true); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		m.notifyLocal(s.RequestID)
		return codeErr("not_pending")
	}
	if s.Status != "pending" {
		return codeErr("not_pending")
	}
	now := time.Now().UnixMilli()
	s.Status = "denied"
	s.DeniedBy = &by
	s.DeniedAt = &now
	s.TerminalAt = &now
	if err := m.saveTx(ctx, tx, s, true); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	m.notifyLocal(s.RequestID)
	return nil
}

func (m *Manager) VerifyPollToken(ctx context.Context, requestID, pollToken string) (bool, error) {
	s, err := m.loadState(ctx, m.pool, requestID)
	if err != nil {
		return false, err
	}
	if s == nil {
		return false, nil
	}
	return shared.ConstantTimeEqualStrings(shared.SHA256Base64URL(pollToken), s.PollTokenHash), nil
}

func (m *Manager) Poll(ctx context.Context, requestID, pollToken string, waitSeconds int) (*PollResult, error) {
	valid, err := m.VerifyPollToken(ctx, requestID, pollToken)
	if err != nil {
		return nil, err
	}
	if !valid {
		return &PollResult{Status: 410, Body: map[string]any{"status": "expired"}}, nil
	}
	if waitSeconds > 0 {
		ch, cancel := m.Subscribe(requestID)
		defer cancel()
		s, err := m.loadState(ctx, m.pool, requestID)
		if err != nil {
			return nil, err
		}
		if s != nil && s.Status == "pending" {
			clamped := waitSeconds
			if clamped > MAX_WAIT_SECONDS {
				clamped = MAX_WAIT_SECONDS
			}
			if clamped < 1 {
				clamped = 1
			}
			remaining := time.Until(time.UnixMilli(s.PendingExpiresAt))
			timeout := time.Duration(clamped) * time.Second
			if remaining < timeout {
				timeout = remaining
			}
			if timeout > 0 {
				timer := time.NewTimer(timeout)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-ch:
					timer.Stop()
				case <-timer.C:
				}
			}
		}
	}
	return m.BuildPollResult(ctx, requestID)
}

func (m *Manager) BuildPollResult(ctx context.Context, requestID string) (*PollResult, error) {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	s, err := m.loadForUpdate(ctx, tx, requestID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return &PollResult{Status: 410, Body: map[string]any{"status": "expired"}}, nil
	}
	changed, err := m.refreshExpiryTx(ctx, tx, s)
	if err != nil {
		return nil, err
	}
	res := &PollResult{}
	notify := false
	switch s.Status {
	case "pending":
		res.Status = 202
		res.Body = map[string]any{"status": "pending", "expiresAt": s.PendingExpiresAt}
	case "denied":
		res.Status = 403
		res.Body = map[string]any{"status": "denied"}
	case "revoked":
		res.Status = 410
		res.Body = map[string]any{"status": "revoked"}
	case "expired":
		res.Status = 410
		res.Body = map[string]any{"status": "expired"}
	case "approved":
		now := time.Now().UnixMilli()
		if s.DeliveredAt == nil && now >= s.DeliveryExpiresAt {
			s.Status = "expired"
			s.DeliveryExpired = true
			s.TerminalAt = &now
			s.Grants = []shared.Grant{}
			changed = true
			notify = true
			res.Status = 410
			res.Body = map[string]any{"status": "expired"}
			break
		}
		if s.TokenHash != "" || s.DeliveredAt != nil {
			res.Status = 410
			res.Body = map[string]any{"status": "delivered"}
			break
		}
		activeGrants := make([]shared.Grant, 0, len(s.Grants))
		for _, g := range s.Grants {
			if g.ExpiresAt > now {
				activeGrants = append(activeGrants, g)
			}
		}
		if len(activeGrants) != len(s.Grants) {
			s.Grants = activeGrants
			changed = true
		}
		if len(activeGrants) == 0 {
			s.Status = "expired"
			s.TerminalAt = &now
			changed = true
			notify = true
			res.Status = 410
			res.Body = map[string]any{"status": "expired"}
			break
		}
		secret := shared.RandomToken(32)
		token := "vs_" + s.RequestID + "." + secret
		s.TokenHash = shared.SHA256Base64URL(secret)
		s.DeliveredAt = &now
		changed = true
		connIDs := []string{}
		maxExpiry := activeGrants[0].ExpiresAt
		for _, g := range activeGrants {
			connIDs = append(connIDs, g.ConnectionID)
			if g.ExpiresAt > maxExpiry {
				maxExpiry = g.ExpiresAt
			}
		}
		res.Status = 200
		res.Body = map[string]any{
			"status": "approved", "token": token, "expiresAt": maxExpiry, "connectionIds": connIDs,
		}
	default:
		res.Status = 410
		res.Body = map[string]any{"status": "expired"}
	}
	if changed {
		if err := m.saveTx(ctx, tx, s, notify); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		if notify {
			m.notifyLocal(s.RequestID)
		}
	}
	return res, nil
}

func (m *Manager) CheckSession(ctx context.Context, requestID, secretHash string) (*CheckResult, error) {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	s, err := m.loadForUpdate(ctx, tx, requestID)
	if err != nil {
		return nil, err
	}
	if s == nil || s.TokenHash == "" || s.ApprovedBy == nil {
		return &CheckResult{Valid: false, Reason: "invalid_session"}, nil
	}
	if !shared.ConstantTimeEqualStrings(secretHash, s.TokenHash) {
		return &CheckResult{Valid: false, Reason: "invalid_session"}, nil
	}
	changed, err := m.refreshExpiryTx(ctx, tx, s)
	if err != nil {
		return nil, err
	}
	commitChanged := func() error {
		if !changed {
			return nil
		}
		if err := m.saveTx(ctx, tx, s, true); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		m.notifyLocal(s.RequestID)
		return nil
	}
	if s.Status == "revoked" {
		if err := commitChanged(); err != nil {
			return nil, err
		}
		return &CheckResult{Valid: false, Reason: "session_revoked"}, nil
	}
	if s.Status == "expired" {
		if err := commitChanged(); err != nil {
			return nil, err
		}
		return &CheckResult{Valid: false, Reason: "session_expired"}, nil
	}
	if s.Status != "approved" {
		if err := commitChanged(); err != nil {
			return nil, err
		}
		return &CheckResult{Valid: false, Reason: "invalid_session"}, nil
	}
	now := time.Now().UnixMilli()
	active := make([]shared.Grant, 0, len(s.Grants))
	for _, g := range s.Grants {
		if g.ExpiresAt > now {
			active = append(active, g)
		}
	}
	if len(active) != len(s.Grants) {
		s.Grants = active
		changed = true
	}
	if len(active) == 0 {
		s.Status = "expired"
		s.TerminalAt = &now
		changed = true
		if err := commitChanged(); err != nil {
			return nil, err
		}
		return &CheckResult{Valid: false, Reason: "session_expired"}, nil
	}
	if err := commitChanged(); err != nil {
		return nil, err
	}
	return &CheckResult{Valid: true, Reason: "ok", User: s.ApprovedBy, Grants: active}, nil
}

func (m *Manager) Revoke(ctx context.Context, requestID, actor string) (string, error) {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	s, err := m.loadForUpdate(ctx, tx, requestID)
	if err != nil {
		return "", err
	}
	if s == nil {
		return "expired", nil
	}
	if s.Status != "revoked" {
		now := time.Now().UnixMilli()
		s.Status = "revoked"
		s.RevokedAt = &now
		s.TerminalAt = &now
		s.RevokedBy = actor
		s.Grants = []shared.Grant{}
		if err := m.saveTx(ctx, tx, s, true); err != nil {
			return "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return "", err
		}
		m.notifyLocal(s.RequestID)
	}
	return s.Status, nil
}
