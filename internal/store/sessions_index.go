package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type SessionIndexRow struct {
	SessionID string  `json:"sessionId"`
	UserID    *string `json:"userId,omitempty"`
	Email     *string `json:"email,omitempty"`
	Status    string  `json:"status"`
	CreatedAt int64   `json:"createdAt"`
	UpdatedAt int64   `json:"updatedAt"`
	ExpiresAt *int64  `json:"expiresAt,omitempty"`
	Reason    string  `json:"reason"`
	Items     string  `json:"items"`
}

func (s *Store) UpsertSessionIndex(ctx context.Context, row SessionIndexRow) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO sessions_index (session_id, request_id, user_id, email, status, created_at, updated_at, expires_at, reason, items)
		VALUES ($1,$1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT(session_id) DO UPDATE SET
		  user_id=EXCLUDED.user_id, email=EXCLUDED.email, status=EXCLUDED.status,
		  updated_at=EXCLUDED.updated_at, expires_at=EXCLUDED.expires_at, reason=EXCLUDED.reason, items=EXCLUDED.items`,
		row.SessionID, row.UserID, row.Email, row.Status, row.CreatedAt, row.UpdatedAt, row.ExpiresAt, row.Reason, row.Items)
	return err
}

func (s *Store) ListSessionsForUser(ctx context.Context, userID, email string) ([]SessionIndexRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT session_id, user_id, email, status, created_at, updated_at, expires_at, reason, items
		FROM sessions_index WHERE user_id=$1 OR lower(email)=lower($2) ORDER BY updated_at DESC LIMIT 100`, userID, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionIndexRow{}
	for rows.Next() {
		var r SessionIndexRow
		if err := rows.Scan(&r.SessionID, &r.UserID, &r.Email, &r.Status, &r.CreatedAt, &r.UpdatedAt, &r.ExpiresAt, &r.Reason, &r.Items); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListAllSessions(ctx context.Context) ([]SessionIndexRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT session_id, user_id, email, status, created_at, updated_at, expires_at, reason, items
		FROM sessions_index ORDER BY updated_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionIndexRow{}
	for rows.Next() {
		var r SessionIndexRow
		if err := rows.Scan(&r.SessionID, &r.UserID, &r.Email, &r.Status, &r.CreatedAt, &r.UpdatedAt, &r.ExpiresAt, &r.Reason, &r.Items); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetSessionIndex(ctx context.Context, sessionID string) (*SessionIndexRow, error) {
	var r SessionIndexRow
	err := s.pool.QueryRow(ctx, `SELECT session_id, user_id, email, status, created_at, updated_at, expires_at, reason, items FROM sessions_index WHERE session_id=$1`, sessionID).
		Scan(&r.SessionID, &r.UserID, &r.Email, &r.Status, &r.CreatedAt, &r.UpdatedAt, &r.ExpiresAt, &r.Reason, &r.Items)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) DeleteOldSessionIndex(ctx context.Context, before int64) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM sessions_index WHERE expires_at IS NOT NULL AND expires_at < $1`, before)
}
