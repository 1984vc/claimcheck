package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type ConnectionRow struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Service        string `json:"service"`
	Kind           string `json:"kind"`
	CurrentVersion int    `json:"currentVersion"`
	Status         string `json:"status"`
	CreatedAt      int64  `json:"createdAt"`
	UpdatedAt      int64  `json:"updatedAt"`
	CreatedBy      string `json:"createdBy"`
}

type VersionRow struct {
	ConnectionID      string  `json:"connectionId"`
	Version           int     `json:"version"`
	Envelope          string  `json:"envelope"`
	Capabilities      string  `json:"capabilities"`
	MaxTtlSeconds     int     `json:"maxTtlSeconds"`
	DefaultTtlSeconds int     `json:"defaultTtlSeconds"`
	RequirePasskey    int     `json:"requirePasskey"`
	Status            string  `json:"status"`
	CreatedAt         int64   `json:"createdAt"`
	CreatedBy         string  `json:"createdBy"`
	RevokedAt         *int64  `json:"revokedAt,omitempty"`
	RevokedBy         *string `json:"revokedBy,omitempty"`
}

type ActiveConnection struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	Description       string  `json:"description"`
	Service           string  `json:"service"`
	Kind              string  `json:"kind"`
	CurrentVersion    int     `json:"currentVersion"`
	ConnectionStatus  string  `json:"connectionStatus"`
	ConnectionCreated int64   `json:"connectionCreatedAt"`
	ConnectionUpdated int64   `json:"connectionUpdatedAt"`
	ConnectionBy      string  `json:"connectionCreatedBy"`
	Version           int     `json:"version"`
	Envelope          string  `json:"envelope"`
	Capabilities      string  `json:"capabilities"`
	MaxTtlSeconds     int     `json:"maxTtlSeconds"`
	DefaultTtlSeconds int     `json:"defaultTtlSeconds"`
	RequirePasskey    int     `json:"requirePasskey"`
	VersionStatus     string  `json:"versionStatus"`
	VersionCreated    int64   `json:"versionCreatedAt"`
	VersionBy         string  `json:"versionCreatedBy"`
	RevokedAt         *int64  `json:"revokedAt,omitempty"`
	RevokedBy         *string `json:"revokedBy,omitempty"`
}

type NewVersion struct {
	Envelope          string
	Capabilities      string
	MaxTtlSeconds     int
	DefaultTtlSeconds int
	RequirePasskey    int
}

type NewConnection struct {
	ID          string
	Name        string
	Description string
	Service     string
	Kind        string
	Version     NewVersion
}

func (s *Store) ConnectionExists(ctx context.Context, id string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connections WHERE id=$1)`, id).Scan(&exists)
	return exists, err
}

func scanConnection(row pgx.Row) (*ConnectionRow, error) {
	var c ConnectionRow
	err := row.Scan(&c.ID, &c.Name, &c.Description, &c.Service, &c.Kind, &c.CurrentVersion, &c.Status, &c.CreatedAt, &c.UpdatedAt, &c.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) GetConnection(ctx context.Context, id string) (*ConnectionRow, error) {
	return scanConnection(s.pool.QueryRow(ctx, `SELECT id, name, description, service, kind, current_version, status, created_at, updated_at, created_by FROM connections WHERE id=$1`, id))
}

func (s *Store) ListConnections(ctx context.Context) ([]ConnectionRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, description, service, kind, current_version, status, created_at, updated_at, created_by FROM connections ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConnectionRow{}
	for rows.Next() {
		var c ConnectionRow
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.Service, &c.Kind, &c.CurrentVersion, &c.Status, &c.CreatedAt, &c.UpdatedAt, &c.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanActive(row pgx.Row) (*ActiveConnection, error) {
	var a ActiveConnection
	err := row.Scan(&a.ID, &a.Name, &a.Description, &a.Service, &a.Kind, &a.CurrentVersion,
		&a.ConnectionStatus, &a.ConnectionCreated, &a.ConnectionUpdated, &a.ConnectionBy,
		&a.Version, &a.Envelope, &a.Capabilities, &a.MaxTtlSeconds, &a.DefaultTtlSeconds,
		&a.RequirePasskey, &a.VersionStatus, &a.VersionCreated, &a.VersionBy, &a.RevokedAt, &a.RevokedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

const activeConnectionSelect = `SELECT c.id, c.name, c.description, c.service, c.kind, c.current_version,
	c.status, c.created_at, c.updated_at, c.created_by,
	v.version, v.envelope, v.capabilities, v.max_ttl_seconds, v.default_ttl_seconds,
	v.require_passkey, v.status, v.created_at, v.created_by, v.revoked_at, v.revoked_by
	FROM connections c
	JOIN connection_versions v ON v.connection_id = c.id AND v.version = c.current_version`

func (s *Store) ListActiveConnections(ctx context.Context) ([]ActiveConnection, error) {
	rows, err := s.pool.Query(ctx, activeConnectionSelect+` WHERE c.status='active' AND v.status='active' ORDER BY lower(c.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActiveConnection{}
	for rows.Next() {
		var a ActiveConnection
		if err := rows.Scan(&a.ID, &a.Name, &a.Description, &a.Service, &a.Kind, &a.CurrentVersion,
			&a.ConnectionStatus, &a.ConnectionCreated, &a.ConnectionUpdated, &a.ConnectionBy,
			&a.Version, &a.Envelope, &a.Capabilities, &a.MaxTtlSeconds, &a.DefaultTtlSeconds,
			&a.RequirePasskey, &a.VersionStatus, &a.VersionCreated, &a.VersionBy, &a.RevokedAt, &a.RevokedBy); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetActiveVersion(ctx context.Context, connectionID string) (*ActiveConnection, error) {
	return scanActive(s.pool.QueryRow(ctx, activeConnectionSelect+` WHERE c.id=$1 AND c.status='active' AND v.status='active'`, connectionID))
}

func (s *Store) GetVersionForAuth(ctx context.Context, connectionID string, version int) (*ActiveConnection, error) {
	return scanActive(s.pool.QueryRow(ctx, activeConnectionSelect+` WHERE c.id=$1 AND v.version=$2`, connectionID, version))
}

func (s *Store) ListVersions(ctx context.Context, connectionID string) ([]VersionRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT connection_id, version, envelope, capabilities, max_ttl_seconds, default_ttl_seconds, require_passkey, status, created_at, created_by, revoked_at, revoked_by FROM connection_versions WHERE connection_id=$1 ORDER BY version DESC`, connectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VersionRow{}
	for rows.Next() {
		var v VersionRow
		if err := rows.Scan(&v.ConnectionID, &v.Version, &v.Envelope, &v.Capabilities, &v.MaxTtlSeconds, &v.DefaultTtlSeconds, &v.RequirePasskey, &v.Status, &v.CreatedAt, &v.CreatedBy, &v.RevokedAt, &v.RevokedBy); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) GetVersion(ctx context.Context, connectionID string, version int) (*VersionRow, error) {
	var v VersionRow
	err := s.pool.QueryRow(ctx, `SELECT connection_id, version, envelope, capabilities, max_ttl_seconds, default_ttl_seconds, require_passkey, status, created_at, created_by, revoked_at, revoked_by FROM connection_versions WHERE connection_id=$1 AND version=$2`, connectionID, version).
		Scan(&v.ConnectionID, &v.Version, &v.Envelope, &v.Capabilities, &v.MaxTtlSeconds, &v.DefaultTtlSeconds, &v.RequirePasskey, &v.Status, &v.CreatedAt, &v.CreatedBy, &v.RevokedAt, &v.RevokedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Store) CreateConnection(ctx context.Context, actor IdentityLike, input NewConnection) (*ConnectionRow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var existing bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connections WHERE id=$1)`, input.ID).Scan(&existing); err != nil {
		return nil, err
	}
	if existing {
		return nil, Err("a connection with that id already exists", 409)
	}
	now := time.Now().UnixMilli()
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "connection.created", TargetType: "connection", TargetID: input.ID, Detail: map[string]any{"name": input.Name, "service": input.Service, "kind": input.Kind}}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO connections (id, name, description, service, kind, current_version, status, created_at, updated_at, created_by) VALUES ($1,$2,$3,$4,$5,1,'active',$6,$6,$7)`,
		input.ID, input.Name, input.Description, input.Service, input.Kind, now, actor.Email); err != nil {
		return nil, err
	}
	v := input.Version
	if _, err := tx.Exec(ctx, `INSERT INTO connection_versions (connection_id, version, envelope, capabilities, max_ttl_seconds, default_ttl_seconds, require_passkey, status, created_at, created_by) VALUES ($1,1,$2,$3,$4,$5,$6,'active',$7,$8)`,
		input.ID, v.Envelope, v.Capabilities, v.MaxTtlSeconds, v.DefaultTtlSeconds, v.RequirePasskey, now, actor.Email); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetConnection(ctx, input.ID)
}

func (s *Store) RotateConnection(ctx context.Context, actor IdentityLike, connectionID, name, description string, version int, v NewVersion) (*ConnectionRow, *VersionRow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	var current int
	err = tx.QueryRow(ctx, `SELECT current_version FROM connections WHERE id=$1 FOR UPDATE`, connectionID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, Err("connection not found", 404)
	}
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UnixMilli()
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "connection.version_created", TargetType: "connection", TargetID: connectionID, Detail: map[string]any{"name": name, "version": version}}); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO connection_versions (connection_id, version, envelope, capabilities, max_ttl_seconds, default_ttl_seconds, require_passkey, status, created_at, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8,$9)`,
		connectionID, version, v.Envelope, v.Capabilities, v.MaxTtlSeconds, v.DefaultTtlSeconds, v.RequirePasskey, now, actor.Email); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE connections SET current_version=$1, name=$2, description=$3, status='active', updated_at=$4 WHERE id=$5`,
		version, name, description, now, connectionID); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	conn, err := s.GetConnection(ctx, connectionID)
	if err != nil {
		return nil, nil, err
	}
	ver, err := s.GetVersion(ctx, connectionID, version)
	return conn, ver, err
}

func (s *Store) RevokeVersion(ctx context.Context, actor IdentityLike, connectionID string, version int) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM connection_versions WHERE connection_id=$1 AND version=$2 FOR UPDATE`, connectionID, version).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, Err("connection version not found", 404)
	}
	if err != nil {
		return false, err
	}
	now := time.Now().UnixMilli()
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "connection.version_revoked", TargetType: "connection", TargetID: connectionID, Detail: map[string]any{"version": version}}); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE connection_versions SET status='revoked', revoked_at=$1, revoked_by=$2 WHERE connection_id=$3 AND version=$4 AND status='active'`,
		now, actor.Email, connectionID, version); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE connections SET status='disabled', updated_at=$1 WHERE id=$2 AND current_version=$3`, now, connectionID, version); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return status == "active", nil
}

func (s *Store) RevokeConnection(ctx context.Context, actor IdentityLike, connectionID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connections WHERE id=$1)`, connectionID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return Err("connection not found", 404)
	}
	now := time.Now().UnixMilli()
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "connection.revoked", TargetType: "connection", TargetID: connectionID}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE connection_versions SET status='revoked', revoked_at=$1, revoked_by=$2 WHERE connection_id=$3 AND status='active'`, now, actor.Email, connectionID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE connections SET status='disabled', updated_at=$1 WHERE id=$2`, now, connectionID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type AccessConnectionRow struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Capabilities string `json:"capabilities"`
	Status       string `json:"status"`
	Service      string `json:"service"`
}

func (s *Store) ListAccessConnections(ctx context.Context) ([]AccessConnectionRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.name, c.kind, v.capabilities, c.status, c.service
		FROM connections c JOIN connection_versions v ON v.connection_id=c.id AND v.version=c.current_version
		WHERE c.status='active' AND v.status='active' ORDER BY lower(c.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessConnectionRow{}
	for rows.Next() {
		var a AccessConnectionRow
		if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.Capabilities, &a.Status, &a.Service); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
