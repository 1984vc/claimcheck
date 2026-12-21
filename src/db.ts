import type { Identity, Risk } from "./shared/types";
import { postgresCapabilities } from "./shared/validation";

export function nowMs(): number {
  return Date.now();
}

export interface AuditInput {
  actorSub: string;
  actorEmail: string;
  action: string;
  targetType?: string;
  targetId?: string;
  requestId?: string;
  sessionId?: string;
  detail?: Record<string, unknown>;
}

export function auditStatement(db: D1Database, input: AuditInput): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO audit_events
       (id, at, actor_sub, actor_email, action, target_type, target_id, request_id, session_id, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      crypto.randomUUID(),
      Date.now(),
      input.actorSub,
      input.actorEmail,
      input.action,
      input.targetType ?? null,
      input.targetId ?? null,
      input.requestId ?? null,
      input.sessionId ?? null,
      JSON.stringify(input.detail ?? {}),
    );
}

/** Synchronous, fail-closed audit write for sensitive mutations and decisions. */
export async function auditOrThrow(db: D1Database, input: AuditInput): Promise<void> {
  await auditStatement(db, input).run();
}

export async function auditBestEffort(db: D1Database, input: AuditInput): Promise<void> {
  try {
    await auditOrThrow(db, input);
  } catch (error) {
    console.error("[audit] async audit write failed", {
      action: input.action,
      error: error instanceof Error ? error.message : "unknown",
    });
  }
}

export async function ensureUser(db: D1Database, identity: Identity): Promise<{ status: string }> {
  const now = Date.now();
  const existingById = await db
    .prepare("SELECT id, email, status FROM users WHERE id = ?")
    .bind(identity.sub)
    .first<{ id: string; email: string; status: string }>();
  if (existingById) {
    await db
      .prepare("UPDATE users SET email = ?, name = ?, last_login_at = ? WHERE id = ?")
      .bind(identity.email, identity.name, now, identity.sub)
      .run();
    return { status: existingById.status };
  }
  const existingByEmail = await db
    .prepare("SELECT id, email, status FROM users WHERE email = ?")
    .bind(identity.email)
    .first<{ id: string; email: string; status: string }>();
  if (existingByEmail) {
    // The same person may receive a different Access `sub` across identity
    // providers (for example Google Workspace vs One-time PIN). Rebind the
    // account and its ACL/passkey references atomically instead of failing on
    // the UNIQUE(email) constraint.
    await db.batch([
      db.prepare("UPDATE users SET id = ?, name = ?, last_login_at = ? WHERE id = ?")
        .bind(identity.sub, identity.name, now, existingByEmail.id),
      db.prepare("UPDATE group_members SET user_id = ? WHERE user_id = ?").bind(identity.sub, existingByEmail.id),
      db
        .prepare("UPDATE permissions SET subject_id = ? WHERE subject_type = 'user' AND subject_id = ?")
        .bind(identity.sub, existingByEmail.id),
      db.prepare("UPDATE user_passkeys SET user_id = ? WHERE user_id = ?").bind(identity.sub, existingByEmail.id),
      db.prepare("UPDATE passkey_challenges SET user_id = ? WHERE user_id = ?").bind(identity.sub, existingByEmail.id),
      db.prepare("UPDATE agent_tokens SET user_id = ? WHERE user_id = ?").bind(identity.sub, existingByEmail.id),
      db.prepare("UPDATE sessions_index SET user_id = ? WHERE user_id = ?").bind(identity.sub, existingByEmail.id),
    ]);
    return { status: existingByEmail.status };
  }
  await db
    .prepare(
      `INSERT INTO users (id, email, name, status, created_at, last_login_at)
       VALUES (?, ?, ?, 'active', ?, ?)`,
    )
    .bind(identity.sub, identity.email, identity.name, now, now)
    .run();
  return { status: "active" };
}

export async function getUserStatus(db: D1Database, userId: string): Promise<string | null> {
  const row = await db.prepare("SELECT status FROM users WHERE id = ?").bind(userId).first<{ status: string }>();
  return row?.status ?? null;
}

export async function effectivePermissions(
  db: D1Database,
  userId: string,
): Promise<Set<string>> {
  const result = await db
    .prepare(
      `SELECT DISTINCT connection_id, capability FROM permissions
       WHERE (subject_type = 'user' AND subject_id = ?)
          OR (subject_type = 'group' AND subject_id IN (
                SELECT group_id FROM group_members WHERE user_id = ?
              ))`,
    )
    .bind(userId, userId)
    .all<{ connection_id: string; capability: string }>();
  return new Set((result.results ?? []).map((row) => `${row.connection_id}:${row.capability}`));
}

export async function hasPermission(
  db: D1Database,
  userId: string,
  connectionId: string,
  capability: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 AS ok FROM permissions
       WHERE connection_id = ? AND capability = ?
         AND ((subject_type = 'user' AND subject_id = ?)
              OR (subject_type = 'group' AND subject_id IN (
                    SELECT group_id FROM group_members WHERE user_id = ?
                  )))
       LIMIT 1`,
    )
    .bind(connectionId, capability, userId, userId)
    .first<{ ok: number }>();
  return Boolean(row?.ok);
}

export async function isKillSwitchOn(db: D1Database): Promise<boolean> {
  const row = await db.prepare("SELECT value FROM settings WHERE key = 'kill_switch'").first<{ value: string }>();
  return row?.value === "1";
}

/**
 * Fixed-window limiter backed by D1 so it works across Worker isolates.
 * Returns null when allowed, or the seconds to wait when limited.
 */
export async function checkRateLimit(
  db: D1Database,
  key: string,
  limit: number,
  windowSeconds: number,
): Promise<number | null> {
  const now = Math.floor(Date.now() / 1000);
  const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
  const row = await db
    .prepare(
      `INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, 1)
       ON CONFLICT(key) DO UPDATE SET
         count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END,
         window_start = excluded.window_start
       RETURNING count, window_start`,
    )
    .bind(key, windowStart)
    .first<{ count: number; window_start: number }>();
  if (Math.random() < 0.02) {
    await db.prepare("DELETE FROM rate_limits WHERE window_start < ?").bind(now - 86_400).run().catch(() => {});
  }
  if (!row) return null;
  if (row.count > limit) return Math.max(1, row.window_start + windowSeconds - now);
  return null;
}

export interface ConnectionRow {
  id: string;
  name: string;
  description: string;
  service: string;
  kind: string;
  current_version: number;
  status: string;
  created_at: number;
  updated_at: number;
  created_by: string;
}

export interface VersionRow {
  connection_id: string;
  version: number;
  envelope: string;
  capabilities: string;
  max_ttl_seconds: number;
  default_ttl_seconds: number;
  require_passkey: number;
  status: string;
  created_at: number;
  created_by: string;
  revoked_at: number | null;
  revoked_by: string | null;
}

export interface CapabilityMeta {
  methods: string[];
  risk: Risk;
}

export async function getActiveVersion(db: D1Database, connectionId: string): Promise<(VersionRow & { connection: ConnectionRow }) | null> {
  const connection = await db
    .prepare("SELECT * FROM connections WHERE id = ? AND status = 'active'")
    .bind(connectionId)
    .first<ConnectionRow>();
  if (!connection) return null;
  const version = await db
    .prepare("SELECT * FROM connection_versions WHERE connection_id = ? AND version = ? AND status = 'active'")
    .bind(connectionId, connection.current_version)
    .first<VersionRow>();
  if (!version) return null;
  return { ...version, connection };
}

export async function listActiveConnections(db: D1Database): Promise<Array<ConnectionRow & VersionRow>> {
  const result = await db
    .prepare(
      `SELECT c.id, c.name, c.description, c.service, c.kind, c.current_version, c.status,
              c.created_at, c.updated_at, c.created_by,
              v.connection_id, v.version, v.envelope, v.capabilities, v.max_ttl_seconds, v.default_ttl_seconds,
              v.require_passkey,
              v.status AS v_status, v.created_at AS version_created_at, v.created_by AS version_created_by,
              v.revoked_at, v.revoked_by
       FROM connections c
       JOIN connection_versions v ON v.connection_id = c.id AND v.version = c.current_version
       WHERE c.status = 'active' AND v.status = 'active'
       ORDER BY c.name COLLATE NOCASE`,
    )
    .all<ConnectionRow & Omit<VersionRow, "status"> & {
      v_status: string;
      version_created_at: number;
      version_created_by: string;
    }>();
  return (result.results ?? []).map((row) => ({
    ...row,
    status: row.v_status,
    version_status: row.v_status,
    created_at: row.created_at,
    version_created_at: row.version_created_at,
  })) as unknown as Array<ConnectionRow & VersionRow>;
}

export function parseCapabilities(raw: string): Record<string, CapabilityMeta> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed as Record<string, CapabilityMeta>;
  } catch {
    return {};
  }
}

/** Postgres connections always expose exactly one fixed `write` capability. */
export function connectionCapabilities(kind: string, raw: string): Record<string, CapabilityMeta> {
  if (kind === "postgres") return postgresCapabilities();
  return parseCapabilities(raw);
}
