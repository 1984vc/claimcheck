import {
  constantTimeEqualStrings,
  randomToken,
  sha256Base64Url,
} from "../shared/encoding";
import { UUID_RE } from "../shared/validation";
import { auditStatement } from "../db";

export class RelayError extends Error {
  constructor(
    message: string,
    public status = 400,
  ) {
    super(message);
    this.name = "RelayError";
  }
}

export interface RelayRow {
  id: string;
  name: string;
  status: string;
  created_at: number;
  created_by: string;
  last_used_at: number | null;
  revoked_at: number | null;
}

export interface CreatedRelay {
  id: string;
  name: string;
  token: string;
  createdAt: number;
}

const RELAY_TOKEN_RE = /^vr_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/;
const MAX_NAME_LENGTH = 120;

function relayToken(id: string): string {
  return `vr_${id}.${randomToken(32)}`;
}

function cleanName(raw: unknown): string {
  const name = String(raw ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .trim();
  if (!name || name.length > MAX_NAME_LENGTH) {
    throw new RelayError(`relay name must be 1-${MAX_NAME_LENGTH} characters`);
  }
  return name;
}

function requireRelayId(value: string): string {
  const id = value.trim().toLowerCase();
  if (!UUID_RE.test(id)) throw new RelayError("invalid relay id", 400);
  return id;
}

export async function listRelays(db: D1Database): Promise<RelayRow[]> {
  const result = await db
    .prepare(
      `SELECT id, name, status, created_at, created_by, last_used_at, revoked_at
       FROM relays ORDER BY created_at DESC`,
    )
    .all<RelayRow>();
  return result.results ?? [];
}

export async function createRelay(
  db: D1Database,
  actor: { sub: string; email: string },
  rawName: unknown,
): Promise<CreatedRelay> {
  const name = cleanName(rawName);
  const id = crypto.randomUUID();
  const token = relayToken(id);
  const hash = await sha256Base64Url(token);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "relay.created",
      targetType: "relay",
      targetId: id,
      detail: { name },
    }),
    db
      .prepare(
        `INSERT INTO relays (id, name, secret_hash, status, created_at, created_by, updated_at)
         VALUES (?, ?, ?, 'active', ?, ?, ?)`,
      )
      .bind(id, name, hash, now, actor.email, now),
  ]);
  return { id, name, token, createdAt: now };
}

export async function rotateRelay(
  db: D1Database,
  actor: { sub: string; email: string },
  rawId: string,
): Promise<CreatedRelay> {
  const id = requireRelayId(rawId);
  const existing = await db
    .prepare("SELECT id, name, status FROM relays WHERE id = ?")
    .bind(id)
    .first<{ id: string; name: string; status: string }>();
  if (!existing) throw new RelayError("relay not found", 404);
  if (existing.status !== "active") throw new RelayError("revoked relays cannot be rotated", 409);
  const token = relayToken(id);
  const hash = await sha256Base64Url(token);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "relay.rotated",
      targetType: "relay",
      targetId: id,
      detail: { name: existing.name },
    }),
    db
      .prepare("UPDATE relays SET secret_hash = ?, updated_at = ? WHERE id = ? AND status = 'active'")
      .bind(hash, now, id),
  ]);
  return { id, name: existing.name, token, createdAt: now };
}

export async function revokeRelay(
  db: D1Database,
  actor: { sub: string; email: string },
  rawId: string,
): Promise<void> {
  const id = requireRelayId(rawId);
  const existing = await db
    .prepare("SELECT id, name FROM relays WHERE id = ?")
    .bind(id)
    .first<{ id: string; name: string }>();
  if (!existing) throw new RelayError("relay not found", 404);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "relay.revoked",
      targetType: "relay",
      targetId: id,
      detail: { name: existing.name },
    }),
    db
      .prepare(
        `UPDATE relays
         SET status = 'revoked', revoked_at = COALESCE(revoked_at, ?), revoked_by = COALESCE(revoked_by, ?), updated_at = ?
         WHERE id = ?`,
      )
      .bind(now, actor.email, now, id),
  ]);
}

export interface VerifiedRelay {
  id: string;
  name: string;
}

/**
 * Authenticate a relay from its `X-Vault-Relay-Token` value. Returns null for
 * malformed, unknown, revoked, or mismatched tokens. The token alone never
 * authorizes a credential; the caller must still validate the agent session.
 */
export async function verifyRelayToken(
  db: D1Database,
  presentedToken: string,
): Promise<VerifiedRelay | null> {
  const token = presentedToken.trim();
  const match = RELAY_TOKEN_RE.exec(token);
  if (!match) return null;
  const relayId = match[1]!;
  const hash = await sha256Base64Url(token);
  const row = await db
    .prepare("SELECT id, name, status, secret_hash, last_used_at FROM relays WHERE id = ?")
    .bind(relayId)
    .first<{
      id: string;
      name: string;
      status: string;
      secret_hash: string;
      last_used_at: number | null;
    }>();
  if (!row || row.status !== "active") return null;
  if (!constantTimeEqualStrings(hash, row.secret_hash)) return null;
  const now = Date.now();
  if (!row.last_used_at || now - row.last_used_at > 60_000) {
    await db
      .prepare("UPDATE relays SET last_used_at = ? WHERE id = ? AND status = 'active'")
      .bind(now, relayId)
      .run()
      .catch(() => {});
  }
  return { id: row.id, name: row.name };
}
