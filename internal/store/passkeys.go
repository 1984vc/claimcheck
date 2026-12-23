package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"claimcheck/internal/shared"
)

type PasskeyRow struct {
	ID           string `json:"id"`
	UserID       string `json:"userId"`
	CredentialID string `json:"credentialId"`
	PublicKeyJWK string `json:"publicKeyJwk"`
	Alg          int    `json:"alg"`
	SignCount    int64  `json:"signCount"`
	Transports   string `json:"transports"`
	Name         string `json:"name"`
	AAGUID       string `json:"aaguid"`
	BackedUp     int    `json:"backedUp"`
	CreatedAt    int64  `json:"createdAt"`
	LastUsedAt   *int64 `json:"lastUsedAt,omitempty"`
}

type PasskeyChallengeRow struct {
	ID           string  `json:"id"`
	UserID       string  `json:"userId"`
	Purpose      string  `json:"purpose"`
	RequestID    *string `json:"requestId,omitempty"`
	ConnectionID *string `json:"connectionId,omitempty"`
	Challenge    string  `json:"challenge"`
	ExpiresAt    int64   `json:"expiresAt"`
	UsedAt       *int64  `json:"usedAt,omitempty"`
	CreatedAt    int64   `json:"createdAt"`
}

func scanPasskey(row pgx.Row) (*PasskeyRow, error) {
	var p PasskeyRow
	err := row.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.PublicKeyJWK, &p.Alg, &p.SignCount, &p.Transports, &p.Name, &p.AAGUID, &p.BackedUp, &p.CreatedAt, &p.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

const passkeyColumns = `id, user_id, credential_id, public_key_jwk, alg, sign_count, transports, name, aaguid, backed_up, created_at, last_used_at`

func (s *Store) ListPasskeys(ctx context.Context, userID string) ([]PasskeyRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+passkeyColumns+` FROM user_passkeys WHERE user_id=$1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PasskeyRow{}
	for rows.Next() {
		var p PasskeyRow
		if err := rows.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.PublicKeyJWK, &p.Alg, &p.SignCount, &p.Transports, &p.Name, &p.AAGUID, &p.BackedUp, &p.CreatedAt, &p.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) PasskeyCountsByUser(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT user_id, COUNT(*) FROM user_passkeys GROUP BY user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var userID string
		var count int
		if err := rows.Scan(&userID, &count); err != nil {
			return nil, err
		}
		out[userID] = count
	}
	return out, rows.Err()
}

func (s *Store) CreatePasskeyChallenge(ctx context.Context, userID, purpose, requestID, connectionID string) (*PasskeyChallengeRow, error) {
	now := time.Now().UnixMilli()
	_, _ = s.pool.Exec(ctx, `DELETE FROM passkey_challenges WHERE expires_at < $1`, now-3_600_000)
	id := NewUUID()
	challenge := shared.RandomToken(32)
	expiresAt := now + 5*60*1000
	var reqID, connID any
	if requestID != "" {
		reqID = requestID
	}
	if connectionID != "" {
		connID = connectionID
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO passkey_challenges (id, user_id, purpose, request_id, connection_id, challenge, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, userID, purpose, reqID, connID, challenge, expiresAt, now); err != nil {
		return nil, err
	}
	return &PasskeyChallengeRow{ID: id, UserID: userID, Purpose: purpose, Challenge: challenge, ExpiresAt: expiresAt, CreatedAt: now}, nil
}

func (s *Store) GetPasskeyChallenge(ctx context.Context, id string) (*PasskeyChallengeRow, error) {
	var c PasskeyChallengeRow
	err := s.pool.QueryRow(ctx, `SELECT id, user_id, purpose, request_id, connection_id, challenge, expires_at, used_at, created_at FROM passkey_challenges WHERE id=$1`, id).
		Scan(&c.ID, &c.UserID, &c.Purpose, &c.RequestID, &c.ConnectionID, &c.Challenge, &c.ExpiresAt, &c.UsedAt, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ConsumePasskeyChallenge(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE passkey_challenges SET used_at=$1 WHERE id=$2 AND used_at IS NULL`, time.Now().UnixMilli(), id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) GetPasskeyByCredential(ctx context.Context, credentialID, userID string) (*PasskeyRow, error) {
	return scanPasskey(s.pool.QueryRow(ctx, `SELECT `+passkeyColumns+` FROM user_passkeys WHERE credential_id=$1 AND user_id=$2`, credentialID, userID))
}

func (s *Store) GetPasskeyByCredentialAny(ctx context.Context, credentialID string) (*PasskeyRow, error) {
	return scanPasskey(s.pool.QueryRow(ctx, `SELECT `+passkeyColumns+` FROM user_passkeys WHERE credential_id=$1`, credentialID))
}

func (s *Store) CreatePasskey(ctx context.Context, p PasskeyRow) (*PasskeyRow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id=$1 FOR UPDATE`, p.UserID).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, Err("User not found.", 404)
		}
		return nil, err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_passkeys WHERE user_id=$1`, p.UserID).Scan(&count); err != nil {
		return nil, err
	}
	if count >= 10 {
		return nil, Err("passkey_limit", 409)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_passkeys (id, user_id, credential_id, public_key_jwk, alg, sign_count, transports, name, aaguid, backed_up, created_at, last_used_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULL)`,
		p.ID, p.UserID, p.CredentialID, p.PublicKeyJWK, p.Alg, p.SignCount, p.Transports, p.Name, p.AAGUID, p.BackedUp, p.CreatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return scanPasskey(s.pool.QueryRow(ctx, `SELECT `+passkeyColumns+` FROM user_passkeys WHERE id=$1`, p.ID))
}

func (s *Store) UpdatePasskeyAfterAssertion(ctx context.Context, id string, signCount int64, backedUp bool, lastUsedAt int64) error {
	b := 0
	if backedUp {
		b = 1
	}
	_, err := s.pool.Exec(ctx, `UPDATE user_passkeys SET sign_count=$1, last_used_at=$2, backed_up=$3 WHERE id=$4`, signCount, lastUsedAt, b, id)
	return err
}

func (s *Store) DeletePasskey(ctx context.Context, actor IdentityLike, passkeyID, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Err("Passkey not found.", 404)
		}
		return err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_passkeys WHERE id=$1 AND user_id=$2)`, passkeyID, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return Err("Passkey not found.", 404)
	}
	if status == "active" {
		var count int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_passkeys WHERE user_id=$1`, userID).Scan(&count); err != nil {
			return err
		}
		if count <= 1 {
			return Err("You cannot remove your last passkey. Add another passkey first.", 409)
		}
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "passkey.removed", TargetType: "passkey", TargetID: passkeyID}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_passkeys WHERE id=$1 AND user_id=$2`, passkeyID, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func PasskeyTransports(row PasskeyRow) []string {
	var out []string
	if err := json.Unmarshal([]byte(row.Transports), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}
