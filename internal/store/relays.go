package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"claimcheck/internal/shared"
)

type RelayRow struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	URL        string  `json:"url"`
	Status     string  `json:"status"`
	CreatedAt  int64   `json:"createdAt"`
	CreatedBy  string  `json:"createdBy"`
	LastUsedAt *int64  `json:"lastUsedAt,omitempty"`
	RevokedAt  *int64  `json:"revokedAt,omitempty"`
	RevokedBy  *string `json:"revokedBy,omitempty"`
}

type CreatedRelay struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Token     string `json:"token"`
	CreatedAt int64  `json:"createdAt"`
}

type VerifiedRelay struct {
	ID   string
	Name string
}

func scanRelay(row pgx.Row) (*RelayRow, error) {
	var r RelayRow
	err := row.Scan(&r.ID, &r.Name, &r.URL, &r.Status, &r.CreatedAt, &r.CreatedBy, &r.LastUsedAt, &r.RevokedAt, &r.RevokedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListRelays(ctx context.Context) ([]RelayRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, url, status, created_at, created_by, last_used_at, revoked_at, revoked_by FROM relays ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RelayRow{}
	for rows.Next() {
		var r RelayRow
		if err := rows.Scan(&r.ID, &r.Name, &r.URL, &r.Status, &r.CreatedAt, &r.CreatedBy, &r.LastUsedAt, &r.RevokedAt, &r.RevokedBy); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRelay(ctx context.Context, id string) (*RelayRow, error) {
	return scanRelay(s.pool.QueryRow(ctx, `SELECT id, name, url, status, created_at, created_by, last_used_at, revoked_at, revoked_by FROM relays WHERE id=$1`, id))
}

func (s *Store) RelayNameExists(ctx context.Context, name, exceptID string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM relays WHERE lower(name)=lower($1) AND id <> $2)`, name, exceptID).Scan(&exists)
	return exists, err
}

func (s *Store) ListRelayConnectionIds(ctx context.Context, relayID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT connection_id FROM relay_connections WHERE relay_id=$1 ORDER BY connection_id`, relayID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) ListConnectionRelayIds(ctx context.Context, connectionID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT relay_id FROM relay_connections WHERE connection_id=$1 ORDER BY relay_id`, connectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) ListRelayConnectionMap(ctx context.Context) (map[string][]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT relay_id, connection_id FROM relay_connections ORDER BY connection_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var relayID, connID string
		if err := rows.Scan(&relayID, &connID); err != nil {
			return nil, err
		}
		out[relayID] = append(out[relayID], connID)
	}
	return out, rows.Err()
}

func (s *Store) ActiveRelaysByConnection(ctx context.Context) (map[string][]shared.RelayInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT rc.connection_id, r.id, r.name, r.url
		FROM relay_connections rc JOIN relays r ON r.id=rc.relay_id
		WHERE r.status='active' AND btrim(r.url) <> '' ORDER BY lower(r.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]shared.RelayInfo{}
	for rows.Next() {
		var connID string
		var info shared.RelayInfo
		if err := rows.Scan(&connID, &info.ID, &info.Name, &info.URL); err != nil {
			return nil, err
		}
		info.URL = trimTrailingSlash(info.URL)
		out[connID] = append(out[connID], info)
	}
	return out, rows.Err()
}

func (s *Store) RelayAllowsConnection(ctx context.Context, relayID, connectionID string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM relay_connections rc JOIN relays r ON r.id=rc.relay_id
		WHERE rc.relay_id=$1 AND rc.connection_id=$2 AND r.status='active')`, relayID, connectionID).Scan(&ok)
	return ok, err
}

func (s *Store) CreateRelay(ctx context.Context, actor IdentityLike, name, url string, connectionIDs []string) (*CreatedRelay, error) {
	id := NewUUID()
	token := "vr_" + id + "." + shared.RandomToken(32)
	hash := shared.SHA256Base64URL(token)
	now := time.Now().UnixMilli()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "relay.created", TargetType: "relay", TargetID: id, Detail: map[string]any{"name": name, "url": url, "connections": connectionIDs}}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO relays (id, name, url, secret_hash, status, created_at, created_by, updated_at) VALUES ($1,$2,$3,$4,'active',$5,$6,$5)`,
		id, name, url, hash, now, actor.Email); err != nil {
		return nil, err
	}
	for _, connID := range connectionIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by) VALUES ($1,$2,$3,$4)`, id, connID, now, actor.Email); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &CreatedRelay{ID: id, Name: name, URL: url, Token: token, CreatedAt: now}, nil
}

func (s *Store) UpdateRelay(ctx context.Context, actor IdentityLike, id, name, url string, connectionIDs []string) error {
	now := time.Now().UnixMilli()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "relay.updated", TargetType: "relay", TargetID: id, Detail: map[string]any{"name": name, "url": url, "connections": connectionIDs}}); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE relays SET name=$1, url=$2, updated_at=$3 WHERE id=$4 AND status='active'`, name, url, now, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return Err("revoked relays cannot be edited", 409)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM relay_connections WHERE relay_id=$1`, id); err != nil {
		return err
	}
	for _, connID := range connectionIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by) VALUES ($1,$2,$3,$4)`, id, connID, now, actor.Email); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) RotateRelay(ctx context.Context, actor IdentityLike, relay *RelayRow) (*CreatedRelay, error) {
	token := "vr_" + relay.ID + "." + shared.RandomToken(32)
	hash := shared.SHA256Base64URL(token)
	now := time.Now().UnixMilli()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "relay.rotated", TargetType: "relay", TargetID: relay.ID, Detail: map[string]any{"name": relay.Name, "url": relay.URL}}); err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE relays SET secret_hash=$1, updated_at=$2 WHERE id=$3 AND status='active'`, hash, now, relay.ID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, Err("revoked relays cannot be rotated", 409)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &CreatedRelay{ID: relay.ID, Name: relay.Name, URL: relay.URL, Token: token, CreatedAt: now}, nil
}

func (s *Store) RevokeRelay(ctx context.Context, actor IdentityLike, relay *RelayRow) error {
	now := time.Now().UnixMilli()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "relay.revoked", TargetType: "relay", TargetID: relay.ID, Detail: map[string]any{"name": relay.Name}}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE relays SET status='revoked', revoked_at=COALESCE(revoked_at,$1), revoked_by=COALESCE(revoked_by,$2), updated_at=$1 WHERE id=$3`,
		now, actor.Email, relay.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) VerifyRelayToken(ctx context.Context, presented string) (*VerifiedRelay, error) {
	token := trimSpace(presented)
	m := shared.RelayTokenRe.FindStringSubmatch(token)
	if m == nil {
		return nil, nil
	}
	relayID := m[1]
	hash := shared.SHA256Base64URL(token)
	var id, name, status, secretHash string
	var lastUsed *int64
	err := s.pool.QueryRow(ctx, `SELECT id, name, status, secret_hash, last_used_at FROM relays WHERE id=$1`, relayID).Scan(&id, &name, &status, &secretHash, &lastUsed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if status != "active" || !shared.ConstantTimeEqualStrings(hash, secretHash) {
		return nil, nil
	}
	now := time.Now().UnixMilli()
	if lastUsed == nil || now-*lastUsed > 60_000 {
		_, _ = s.pool.Exec(ctx, `UPDATE relays SET last_used_at=$1 WHERE id=$2 AND status='active'`, now, relayID)
	}
	return &VerifiedRelay{ID: id, Name: name}, nil
}

func (s *Store) UpdateConnectionRelays(ctx context.Context, actor IdentityLike, connection *ConnectionRow, relayIDs []string) error {
	now := time.Now().UnixMilli()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "connection.relays_updated", TargetType: "connection", TargetID: connection.ID, Detail: map[string]any{"name": connection.Name, "relays": relayIDs}}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM relay_connections WHERE connection_id=$1`, connection.ID); err != nil {
		return err
	}
	for _, relayID := range relayIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by) VALUES ($1,$2,$3,$4)`, relayID, connection.ID, now, actor.Email); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) GrantConnectionRelays(ctx context.Context, actor IdentityLike, connectionID string, relayIDs []string) ([]string, error) {
	if len(relayIDs) == 0 {
		return []string{}, nil
	}
	existingList, err := s.ListConnectionRelayIds(ctx, connectionID)
	if err != nil {
		return nil, err
	}
	existing := map[string]bool{}
	for _, id := range existingList {
		existing[id] = true
	}
	toAdd := []string{}
	for _, id := range relayIDs {
		if !existing[id] {
			toAdd = append(toAdd, id)
			existing[id] = true
		}
	}
	if len(toAdd) == 0 {
		return []string{}, nil
	}
	now := time.Now().UnixMilli()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "connection.relays_granted", TargetType: "connection", TargetID: connectionID, Detail: map[string]any{"relays": toAdd}}); err != nil {
		return nil, err
	}
	for _, relayID := range toAdd {
		if _, err := tx.Exec(ctx, `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, relayID, connectionID, now, actor.Email); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return toAdd, nil
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}
