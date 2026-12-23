package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"claimcheck/internal/shared"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Error struct {
	Message string
	Status  int
}

func (e *Error) Error() string { return e.Message }

func Err(message string, status int) *Error { return &Error{Message: message, Status: status} }

var ErrNotFound = Err("not found", 404)

func IsNotFound(err error) bool {
	var se *Error
	if errors.As(err, &se) {
		return se.Status == 404
	}
	return errors.Is(err, pgx.ErrNoRows)
}

type Store struct {
	pool *pgxpool.Pool
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	databaseURL = strings.TrimSpace(databaseURL)
	if databaseURL == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database ping: %w", err)
	}
	s := &Store{pool: pool}
	if err := s.Migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close()              { s.pool.Close() }
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

func (s *Store) Migrate(ctx context.Context) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(744239001)`); err != nil {
		return err
	}
	defer func() { _, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock(744239001)`) }()
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at BIGINT NOT NULL)`); err != nil {
		return err
	}
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	names := []string{}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name = $1)`, name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		raw, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		for _, stmt := range splitSQL(string(raw)) {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				_ = tx.Rollback(ctx)
				return fmt.Errorf("migration %s: %w", name, err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name, applied_at) VALUES ($1, $2)`, name, time.Now().UnixMilli()); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		log.Printf("[store] applied migration %s", name)
	}
	return nil
}

func splitSQL(script string) []string {
	out := []string{}
	var b strings.Builder
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") || trimmed == "" {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
		if strings.HasSuffix(trimmed, ";") {
			stmt := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(b.String()), ";"))
			if stmt != "" {
				out = append(out, stmt)
			}
			b.Reset()
		}
	}
	if rest := strings.TrimSpace(b.String()); rest != "" {
		if stmt := strings.TrimSpace(strings.TrimSuffix(rest, ";")); stmt != "" {
			out = append(out, stmt)
		}
	}
	return out
}

func NewUUID() string {
	b := shared.RandomBytes(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := shared.BytesToHex(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

type AuditInput struct {
	ActorSub   string
	ActorEmail string
	Action     string
	TargetType string
	TargetID   string
	RequestID  string
	SessionID  string
	Detail     map[string]any
}

func (s *Store) auditWith(ctx context.Context, exec func(context.Context, string, ...any) (pgconn.CommandTag, error), input AuditInput) error {
	detail := shared.MustJSON(input.Detail)
	if input.Detail == nil {
		detail = []byte("{}")
	}
	_, err := exec(ctx, `INSERT INTO audit_events (id, at, actor_sub, actor_email, action, target_type, target_id, request_id, session_id, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		NewUUID(), time.Now().UnixMilli(), input.ActorSub, input.ActorEmail, input.Action,
		nullable(input.TargetType), nullable(input.TargetID), nullable(input.RequestID), nullable(input.SessionID), string(detail))
	return err
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Store) Audit(ctx context.Context, input AuditInput) error {
	return s.auditWith(ctx, func(c context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
		return s.pool.Exec(c, sql, args...)
	}, input)
}

func (s *Store) AuditBestEffort(ctx context.Context, input AuditInput) {
	if err := s.Audit(ctx, input); err != nil {
		log.Printf("[audit] write failed action=%s error=%s", input.Action, shared.SanitizeErrorMessage(err))
	}
}

type IdentityLike struct {
	Sub   string
	Email string
	Name  string
}

// EnsureUser records a human login. Unknown users are only created when
// allowCreate is true (bootstrap admins); otherwise "not_invited" is returned.
// The first login for an invited user moves them into onboarding.
func (s *Store) EnsureUser(ctx context.Context, identity IdentityLike, allowCreate bool) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	now := time.Now().UnixMilli()
	var id, email, status string
	err = tx.QueryRow(ctx, `SELECT id, email, status FROM users WHERE id = $1 FOR UPDATE`, identity.Sub).Scan(&id, &email, &status)
	if err == nil {
		if status == "invited" {
			status = "onboarding"
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET email = $1, name = $2, last_login_at = $3, status = $4 WHERE id = $5`, identity.Email, identity.Name, now, status, identity.Sub); err != nil {
			return "", err
		}
		return status, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	err = tx.QueryRow(ctx, `SELECT id, email, status FROM users WHERE email = $1 FOR UPDATE`, identity.Email).Scan(&id, &email, &status)
	if err == nil {
		// Only unclaimed invitations may be rebound from their placeholder
		// "invite-..." id to the Access subject on first login. Never rewrite
		// the id of an existing active/suspended account if Access starts
		// issuing a different subject for the same email.
		if status != "invited" || !strings.HasPrefix(id, "invite-") {
			return "identity_mismatch", nil
		}
		oldID := id
		status = "onboarding"
		if _, err := tx.Exec(ctx, `UPDATE users SET id = $1, name = $2, last_login_at = $3, status = $4 WHERE id = $5`, identity.Sub, identity.Name, now, status, oldID); err != nil {
			return "", err
		}
		// FKs on group_members, user_passkeys, agent_tokens use ON UPDATE CASCADE.
		if _, err := tx.Exec(ctx, `UPDATE permissions SET subject_id = $1 WHERE subject_type = 'user' AND subject_id = $2`, identity.Sub, oldID); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE passkey_challenges SET user_id = $1 WHERE user_id = $2`, identity.Sub, oldID); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions_index SET user_id = $1 WHERE user_id = $2`, identity.Sub, oldID); err != nil {
			return "", err
		}
		return status, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if !allowCreate {
		return "not_invited", nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users (id, email, name, status, created_at, last_login_at) VALUES ($1,$2,$3,'onboarding',$4,$5)`,
		identity.Sub, identity.Email, identity.Name, now, now); err != nil {
		return "", err
	}
	return "onboarding", tx.Commit(ctx)
}

func (s *Store) GetUserStatus(ctx context.Context, userID string) (string, error) {
	var status string
	err := s.pool.QueryRow(ctx, `SELECT status FROM users WHERE id = $1`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return status, err
}

type AccountState struct {
	Status            string
	PasskeyCount      int
	PasskeyVerifiedAt int64
}

func (s *Store) GetAccountState(ctx context.Context, userID string) (*AccountState, error) {
	var st AccountState
	err := s.pool.QueryRow(ctx, `SELECT status, passkey_verified_at,
		(SELECT COUNT(*) FROM user_passkeys p WHERE p.user_id = users.id)
		FROM users WHERE id = $1`, userID).Scan(&st.Status, &st.PasskeyVerifiedAt, &st.PasskeyCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Store) MarkPasskeyVerified(ctx context.Context, userID string, at int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE users SET passkey_verified_at = $1 WHERE id = $2`, at, userID)
	return err
}

func (s *Store) InviteUser(ctx context.Context, actor IdentityLike, email, name string) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	id := "invite-" + NewUUID()
	now := time.Now().UnixMilli()
	if _, err := tx.Exec(ctx, `INSERT INTO users (id, email, name, status, created_at, last_login_at) VALUES ($1,$2,$3,'invited',$4,0)`,
		id, email, name, now); err != nil {
		if pgErr, ok := err.(*pgconn.PgError); ok && pgErr.Code == "23505" {
			return "", Err("A user with that email already exists.", 409)
		}
		return "", err
	}
	if err := s.auditTx(ctx, tx, AuditInput{
		ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "user.invited",
		TargetType: "user", TargetID: id, Detail: map[string]any{"email": email, "name": name},
	}); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) CancelInvite(ctx context.Context, actor IdentityLike, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Err("User not found.", 404)
	}
	if err != nil {
		return err
	}
	if status != "invited" {
		return Err("Only pending invitations can be cancelled.", 409)
	}
	if err := s.auditTx(ctx, tx, AuditInput{
		ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "user.invite_cancelled",
		TargetType: "user", TargetID: userID, Detail: map[string]any{},
	}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) CompleteOnboarding(ctx context.Context, actor IdentityLike, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Err("User not found.", 404)
	}
	if err != nil {
		return err
	}
	if status == "active" {
		return tx.Commit(ctx)
	}
	if status != "onboarding" {
		return Err("Your account is not in onboarding.", 409)
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_passkeys WHERE user_id = $1`, userID).Scan(&count); err != nil {
		return err
	}
	if count < 1 {
		return Err("Add at least one passkey before finishing onboarding.", 409)
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET status = 'active' WHERE id = $1`, userID); err != nil {
		return err
	}
	if err := s.auditTx(ctx, tx, AuditInput{
		ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "user.onboarded",
		TargetType: "user", TargetID: userID, Detail: map[string]any{"passkeys": count},
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) EffectivePermissions(ctx context.Context, userID string) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT connection_id, capability FROM permissions
		WHERE (subject_type = 'user' AND subject_id = $1)
		   OR (subject_type = 'group' AND subject_id IN (SELECT group_id FROM group_members WHERE user_id = $2))`, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var connID, capName string
		if err := rows.Scan(&connID, &capName); err != nil {
			return nil, err
		}
		out[connID+":"+capName] = true
	}
	return out, rows.Err()
}

func (s *Store) HasPermission(ctx context.Context, userID, connectionID, capability string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM permissions WHERE connection_id=$1 AND capability=$2
		AND ((subject_type='user' AND subject_id=$3) OR (subject_type='group' AND subject_id IN (SELECT group_id FROM group_members WHERE user_id=$4))))`,
		connectionID, capability, userID, userID).Scan(&ok)
	return ok, err
}

func (s *Store) IsKillSwitchOn(ctx context.Context) (bool, error) {
	var value string
	err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = 'kill_switch'`).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return value == "1", err
}

func (s *Store) SetKillSwitch(ctx context.Context, actor IdentityLike, on bool) error {
	state := "0"
	label := "off"
	if on {
		state = "1"
		label = "on"
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "kill_switch.changed", TargetType: "setting", TargetID: "kill_switch", Detail: map[string]any{"state": label}}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value, updated_at, updated_by) VALUES ('kill_switch',$1,$2,$3)
		ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at, updated_by=EXCLUDED.updated_by`, state, time.Now().UnixMilli(), actor.Email); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) CheckRateLimit(ctx context.Context, key string, limit, windowSeconds int) (*int, error) {
	now := time.Now().Unix()
	windowStart := (now / int64(windowSeconds)) * int64(windowSeconds)
	var count int
	var ws int64
	err := s.pool.QueryRow(ctx, `INSERT INTO rate_limits (key, window_start, count) VALUES ($1,$2,1)
		ON CONFLICT(key) DO UPDATE SET
		  count = CASE WHEN rate_limits.window_start = EXCLUDED.window_start THEN rate_limits.count + 1 ELSE 1 END,
		  window_start = EXCLUDED.window_start
		RETURNING count, window_start`, key, windowStart).Scan(&count, &ws)
	if err != nil {
		return nil, err
	}
	if count > limit {
		retry := int(ws + int64(windowSeconds) - now)
		if retry < 1 {
			retry = 1
		}
		return &retry, nil
	}
	return nil, nil
}

type UserRow struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	LastLoginAt int64  `json:"lastLoginAt"`
}

type GroupRow struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CreatedAt   int64  `json:"createdAt"`
	CreatedBy   string `json:"createdBy"`
}

type GroupMemberRow struct {
	GroupID string `json:"groupId"`
	UserID  string `json:"userId"`
	Email   string `json:"email"`
}

type PermissionRow struct {
	ID           string `json:"id"`
	SubjectType  string `json:"subjectType"`
	SubjectID    string `json:"subjectId"`
	SubjectLabel string `json:"subjectLabel"`
	ConnectionID string `json:"connectionId"`
	Capability   string `json:"capability"`
	CreatedBy    string `json:"createdBy"`
	CreatedAt    int64  `json:"createdAt"`
}

func (s *Store) ListUsers(ctx context.Context) ([]UserRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, email, name, status, last_login_at FROM users ORDER BY lower(email)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserRow{}
	for rows.Next() {
		var u UserRow
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Status, &u.LastLoginAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) ListGroups(ctx context.Context) ([]GroupRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, description, created_at, created_by FROM groups ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupRow{}
	for rows.Next() {
		var g GroupRow
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt, &g.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) ListGroupMembers(ctx context.Context) ([]GroupMemberRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT gm.group_id, gm.user_id, u.email FROM group_members gm JOIN users u ON u.id = gm.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupMemberRow{}
	for rows.Next() {
		var m GroupMemberRow
		if err := rows.Scan(&m.GroupID, &m.UserID, &m.Email); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) ListPermissions(ctx context.Context, connectionID string) ([]PermissionRow, error) {
	query := `SELECT p.id, p.subject_type, p.subject_id, p.capability,
		COALESCE(CASE WHEN p.subject_type='group' THEN g.name ELSE u.email END, p.subject_id) AS subject_label,
		p.created_by, p.created_at
		FROM permissions p
		LEFT JOIN groups g ON p.subject_type='group' AND g.id = p.subject_id
		LEFT JOIN users u ON p.subject_type='user' AND u.id = p.subject_id`
	args := []any{}
	if connectionID != "" {
		query += ` WHERE p.connection_id = $1`
		args = append(args, connectionID)
	}
	query += ` ORDER BY p.created_at`
	if connectionID != "" {
		query = strings.Replace(query, `ORDER BY p.created_at`, `ORDER BY p.subject_type, lower(COALESCE(CASE WHEN p.subject_type='group' THEN g.name ELSE u.email END, p.subject_id)), p.capability`, 1)
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PermissionRow{}
	for rows.Next() {
		var p PermissionRow
		if err := rows.Scan(&p.ID, &p.SubjectType, &p.SubjectID, &p.Capability, &p.SubjectLabel, &p.CreatedBy, &p.CreatedAt); err != nil {
			return nil, err
		}
		if connectionID != "" {
			p.ConnectionID = connectionID
		} else {
			// Caller needing connection id uses ListPermissionsDetailed.
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListPermissionsDetailed(ctx context.Context) ([]PermissionRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT p.id, p.subject_type, p.subject_id, p.connection_id, p.capability,
		COALESCE(CASE WHEN p.subject_type='group' THEN g.name ELSE u.email END, p.subject_id) AS subject_label,
		p.created_by, p.created_at
		FROM permissions p
		LEFT JOIN groups g ON p.subject_type='group' AND g.id = p.subject_id
		LEFT JOIN users u ON p.subject_type='user' AND u.id = p.subject_id
		ORDER BY p.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PermissionRow{}
	for rows.Next() {
		var p PermissionRow
		if err := rows.Scan(&p.ID, &p.SubjectType, &p.SubjectID, &p.ConnectionID, &p.Capability, &p.SubjectLabel, &p.CreatedBy, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) CreateGroup(ctx context.Context, actor IdentityLike, name, description string) (string, error) {
	id := NewUUID()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "group.created", TargetType: "group", TargetID: id, Detail: map[string]any{"name": name}}); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO groups (id, name, description, created_at, created_by) VALUES ($1,$2,$3,$4,$5)`,
		id, name, description, time.Now().UnixMilli(), actor.Email); err != nil {
		return "", Err("a group with that name already exists", 409)
	}
	return id, tx.Commit(ctx)
}

func (s *Store) AddGroupMember(ctx context.Context, actor IdentityLike, groupID, email string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var userID, userEmail, userStatus string
	err = tx.QueryRow(ctx, `SELECT id, email, status FROM users WHERE email = $1`, email).Scan(&userID, &userEmail, &userStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return Err("That person must be invited and finish onboarding before being added to a group.", 400)
	}
	if err != nil {
		return err
	}
	if userStatus != "active" {
		return Err("That person must finish onboarding and add a passkey before being added to a group.", 400)
	}
	var groupExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM groups WHERE id = $1)`, groupID).Scan(&groupExists); err != nil {
		return err
	}
	if !groupExists {
		return Err("Group not found.", 404)
	}
	var membership bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2)`, groupID, userID).Scan(&membership); err != nil {
		return err
	}
	if !membership {
		if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "group.member_added", TargetType: "group", TargetID: groupID, Detail: map[string]any{"user": userEmail}}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id, added_by, added_at) VALUES ($1,$2,$3,$4)`, groupID, userID, actor.Email, time.Now().UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) RemoveGroupMember(ctx context.Context, actor IdentityLike, groupID, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM group_members WHERE group_id=$1 AND user_id=$2`, groupID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return Err("Group member not found.", 404)
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "group.member_removed", TargetType: "group", TargetID: groupID, Detail: map[string]any{"userId": userID}}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) GrantPermission(ctx context.Context, actor IdentityLike, subjectType, subjectID, connectionID, capability string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM permissions WHERE subject_type=$1 AND subject_id=$2 AND connection_id=$3 AND capability=$4)`,
		subjectType, subjectID, connectionID, capability).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		id := NewUUID()
		if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "permission.granted", TargetType: "permission", TargetID: id, Detail: map[string]any{"subjectType": subjectType, "subjectId": subjectID, "connectionId": connectionID, "capability": capability}}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO permissions (id, subject_type, subject_id, connection_id, capability, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, subjectType, subjectID, connectionID, capability, actor.Email, time.Now().UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) DeletePermission(ctx context.Context, actor IdentityLike, permissionID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM permissions WHERE id = $1`, permissionID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return Err("Permission not found.", 404)
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "permission.revoked", TargetType: "permission", TargetID: permissionID}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) SetUserStatus(ctx context.Context, actor IdentityLike, userID, status string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var current string
	err = tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return Err("User not found.", 404)
	}
	if err != nil {
		return err
	}
	if current == "invited" && status == "suspended" {
		return Err("Cancel the invitation instead of suspending an invited user.", 400)
	}
	if current == "invited" {
		return Err("Invited users activate by signing in and onboarding.", 400)
	}
	if status == "suspended" {
		if _, err := tx.Exec(ctx, `UPDATE users SET status = $1, passkey_verified_at = 0 WHERE id = $2`, status, userID); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE users SET status = $1 WHERE id = $2`, status, userID); err != nil {
			return err
		}
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "user.status_changed", TargetType: "user", TargetID: userID, Detail: map[string]any{"status": status}}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ResetUserPasskeys(ctx context.Context, actor IdentityLike, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Err("User not found.", 404)
	}
	if err != nil {
		return err
	}
	if err := s.auditTx(ctx, tx, AuditInput{ActorSub: actor.Sub, ActorEmail: actor.Email, Action: "user.passkeys_reset", TargetType: "user", TargetID: userID}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_passkeys WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM passkey_challenges WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET status = CASE WHEN status = 'active' THEN 'onboarding' ELSE status END, passkey_verified_at = 0 WHERE id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) auditTx(ctx context.Context, tx pgx.Tx, input AuditInput) error {
	return s.auditWith(ctx, func(c context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
		return tx.Exec(c, sql, args...)
	}, input)
}

// helper to expose audit inside transactions for other files in package
func (s *Store) AuditTx(ctx context.Context, tx pgx.Tx, input AuditInput) error {
	return s.auditTx(ctx, tx, input)
}

func (s *Store) QueryAudit(ctx context.Context, limit int) ([]AuditEventRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, actor_email, action, COALESCE(target_type,''), COALESCE(target_id,''), COALESCE(request_id,''), detail
		FROM audit_events ORDER BY at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEventRow{}
	for rows.Next() {
		var e AuditEventRow
		if err := rows.Scan(&e.At, &e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID, &e.RequestID, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

type AuditEventRow struct {
	At         int64  `json:"at"`
	ActorEmail string `json:"actorEmail"`
	Action     string `json:"action"`
	TargetType string `json:"targetType"`
	TargetID   string `json:"targetId"`
	RequestID  string `json:"requestId"`
	Detail     string `json:"detail"`
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
