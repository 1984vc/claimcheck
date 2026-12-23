package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"claimcheck/internal/shared"
)

type AgentLoginRow struct {
	ID                string  `json:"id"`
	Label             string  `json:"label"`
	RequesterIP       string  `json:"requesterIp"`
	Code              string  `json:"code"`
	PollTokenHash     string  `json:"pollTokenHash"`
	TtlDays           int     `json:"ttlDays"`
	Status            string  `json:"status"`
	UserID            *string `json:"userId,omitempty"`
	Email             *string `json:"email,omitempty"`
	CreatedAt         int64   `json:"createdAt"`
	ExpiresAt         int64   `json:"expiresAt"`
	ApprovedAt        *int64  `json:"approvedAt,omitempty"`
	DeliveryExpiresAt *int64  `json:"deliveryExpiresAt,omitempty"`
	DeliveredAt       *int64  `json:"deliveredAt,omitempty"`
}

type AgentTokenRow struct {
	ID         string `json:"id"`
	UserID     string `json:"userId"`
	Label      string `json:"label"`
	CreatedAt  int64  `json:"createdAt"`
	LastUsedAt *int64 `json:"lastUsedAt,omitempty"`
	ExpiresAt  int64  `json:"expiresAt"`
	RevokedAt  *int64 `json:"revokedAt,omitempty"`
}

type VerifiedAgentToken struct {
	TokenID    string
	UserID     string
	Email      string
	Label      string
	CreatedAt  int64
	ExpiresAt  int64
	LastUsedAt *int64
}

func (s *Store) CreateAgentLogin(ctx context.Context, id, label, ip, code, pollHash string, ttlDays int, now, expiresAt int64) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO agent_login_requests (id, label, requester_ip, code, poll_token_hash, ttl_days, status, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,$8)`, id, label, ip, code, pollHash, ttlDays, now, expiresAt)
	return err
}

func (s *Store) PruneAgentLogins(ctx context.Context, before int64) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM agent_login_requests WHERE expires_at < $1`, before)
}

func (s *Store) GetAgentLogin(ctx context.Context, id string) (*AgentLoginRow, error) {
	var r AgentLoginRow
	err := s.pool.QueryRow(ctx, `SELECT id, label, requester_ip, code, poll_token_hash, ttl_days, status, user_id, email, created_at, expires_at, approved_at, delivery_expires_at, delivered_at
		FROM agent_login_requests WHERE id=$1`, id).
		Scan(&r.ID, &r.Label, &r.RequesterIP, &r.Code, &r.PollTokenHash, &r.TtlDays, &r.Status, &r.UserID, &r.Email, &r.CreatedAt, &r.ExpiresAt, &r.ApprovedAt, &r.DeliveryExpiresAt, &r.DeliveredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) MarkAgentLoginExpired(ctx context.Context, id, fromStatus string) error {
	_, err := s.pool.Exec(ctx, `UPDATE agent_login_requests SET status='expired' WHERE id=$1 AND status=$2`, id, fromStatus)
	return err
}

func (s *Store) ApproveAgentLogin(ctx context.Context, id, userID, email string, now, deliveryExpiresAt int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_login_requests SET status='approved', user_id=$1, email=$2, approved_at=$3, delivery_expires_at=$4
		WHERE id=$5 AND status='pending'`, userID, email, now, deliveryExpiresAt, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) DenyAgentLogin(ctx context.Context, id, userID, email string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_login_requests SET status='denied', user_id=$1, email=$2 WHERE id=$3 AND status='pending'`, userID, email, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ClaimAgentLoginDelivery atomically claims one-time delivery and issues the
// `va_...` catalog token in the same transaction. It returns the current row
// and, when this caller won the claim, the plaintext token metadata.
func (s *Store) ClaimAgentLoginDelivery(ctx context.Context, id string) (row *AgentLoginRow, token string, tokenID string, tokenExpiresAt int64, delivered bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, "", "", 0, false, err
	}
	defer tx.Rollback(ctx)
	var r AgentLoginRow
	scanErr := tx.QueryRow(ctx, `SELECT id, label, requester_ip, code, poll_token_hash, ttl_days, status, user_id, email, created_at, expires_at, approved_at, delivery_expires_at, delivered_at
		FROM agent_login_requests WHERE id=$1 FOR UPDATE`, id).
		Scan(&r.ID, &r.Label, &r.RequesterIP, &r.Code, &r.PollTokenHash, &r.TtlDays, &r.Status, &r.UserID, &r.Email, &r.CreatedAt, &r.ExpiresAt, &r.ApprovedAt, &r.DeliveryExpiresAt, &r.DeliveredAt)
	if errors.Is(scanErr, pgx.ErrNoRows) {
		return nil, "", "", 0, false, nil
	}
	if scanErr != nil {
		return nil, "", "", 0, false, scanErr
	}
	now := time.Now().UnixMilli()
	if r.Status != "approved" || r.UserID == nil {
		return &r, "", "", 0, false, nil
	}
	if r.DeliveryExpiresAt != nil && now >= *r.DeliveryExpiresAt {
		if _, err := tx.Exec(ctx, `UPDATE agent_login_requests SET status='expired' WHERE id=$1 AND status='approved'`, id); err != nil {
			return nil, "", "", 0, false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, "", "", 0, false, err
		}
		r.Status = "expired"
		return &r, "", "", 0, false, nil
	}
	nowPtr := now
	if r.DeliveredAt != nil {
		return &r, "", "", 0, false, nil
	}
	tag, err := tx.Exec(ctx, `UPDATE agent_login_requests SET status='delivered', delivered_at=$1 WHERE id=$2 AND status='approved' AND delivered_at IS NULL`, now, id)
	if err != nil {
		return nil, "", "", 0, false, err
	}
	if tag.RowsAffected() == 0 {
		return &r, "", "", 0, false, nil
	}
	tokenID = NewUUID()
	token = "va_" + tokenID + "." + shared.RandomToken(32)
	hash := shared.SHA256Base64URL(token[len("va_"+tokenID+"."):])
	tokenExpiresAt = now + int64(r.TtlDays)*24*60*60*1000
	if _, err := tx.Exec(ctx, `INSERT INTO agent_tokens (id, user_id, label, token_hash, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		tokenID, *r.UserID, r.Label, hash, now, tokenExpiresAt); err != nil {
		return nil, "", "", 0, false, err
	}
	email := "unknown"
	if r.Email != nil {
		email = *r.Email
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: *r.UserID, ActorEmail: email, Action: "agent_token.issued", TargetType: "agent_token", TargetID: tokenID, Detail: map[string]any{"label": r.Label, "ttlDays": r.TtlDays}}); err != nil {
		return nil, "", "", 0, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, "", "", 0, false, err
	}
	r.Status = "delivered"
	r.DeliveredAt = &nowPtr
	return &r, token, tokenID, tokenExpiresAt, true, nil
}

func (s *Store) VerifyAgentToken(ctx context.Context, rawToken string) (*VerifiedAgentToken, error) {
	m := shared.AgentTokenRe.FindStringSubmatch(rawToken)
	if m == nil {
		return nil, nil
	}
	tokenID := lowerString(m[1])
	secret := m[2]
	var id, userID, label, tokenHash, email, userStatus string
	var createdAt, expiresAt int64
	var lastUsedAt, revokedAt *int64
	err := s.pool.QueryRow(ctx, `SELECT t.id, t.user_id, t.label, t.token_hash, t.created_at, t.last_used_at, t.expires_at, t.revoked_at, u.email, u.status
		FROM agent_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1`, tokenID).
		Scan(&id, &userID, &label, &tokenHash, &createdAt, &lastUsedAt, &expiresAt, &revokedAt, &email, &userStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	suppliedHash := shared.SHA256Base64URL(secret)
	if !shared.ConstantTimeEqualStrings(suppliedHash, tokenHash) {
		return nil, nil
	}
	now := time.Now().UnixMilli()
	if revokedAt != nil || now >= expiresAt || userStatus != "active" {
		return nil, nil
	}
	if lastUsedAt == nil || now-*lastUsedAt > 60_000 {
		_, _ = s.pool.Exec(ctx, `UPDATE agent_tokens SET last_used_at=$1 WHERE id=$2`, now, id)
	}
	return &VerifiedAgentToken{TokenID: id, UserID: userID, Email: email, Label: label, CreatedAt: createdAt, ExpiresAt: expiresAt, LastUsedAt: lastUsedAt}, nil
}

func (s *Store) ListAgentTokens(ctx context.Context, userID string) ([]AgentTokenRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, user_id, label, created_at, last_used_at, expires_at, revoked_at FROM agent_tokens WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentTokenRow{}
	for rows.Next() {
		var t AgentTokenRow
		if err := rows.Scan(&t.ID, &t.UserID, &t.Label, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetAgentToken(ctx context.Context, tokenID string) (*AgentTokenRow, error) {
	var t AgentTokenRow
	err := s.pool.QueryRow(ctx, `SELECT id, user_id, label, created_at, last_used_at, expires_at, revoked_at FROM agent_tokens WHERE id=$1`, tokenID).
		Scan(&t.ID, &t.UserID, &t.Label, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt, &t.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) RevokeAgentToken(ctx context.Context, actor IdentityLike, token *AgentTokenRow) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE agent_tokens SET revoked_at=$1 WHERE id=$2 AND revoked_at IS NULL`, time.Now().UnixMilli(), token.ID); err != nil {
		return err
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "agent_token.revoked", TargetType: "agent_token", TargetID: token.ID, Detail: map[string]any{"label": token.Label}}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func lowerString(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 32
		}
	}
	return string(out)
}
