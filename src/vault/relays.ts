import {
  constantTimeEqualStrings,
  randomToken,
  sha256Base64Url,
} from "../shared/encoding";
import type { RelayInfo } from "../shared/types";
import { CONNECTION_ID_RE, UUID_RE } from "../shared/validation";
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
  url: string;
  status: string;
  created_at: number;
  created_by: string;
  last_used_at: number | null;
  revoked_at: number | null;
}

export interface CreatedRelay {
  id: string;
  name: string;
  url: string;
  token: string;
  createdAt: number;
}

export interface RelayInput {
  name?: unknown;
  url?: unknown;
  connectionIds?: string[];
}

const RELAY_TOKEN_RE = /^vr_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/;
const MAX_NAME_LENGTH = 120;
const MAX_URL_LENGTH = 500;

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

function normalizeRelayUrl(raw: unknown): string {
  const value = String(raw ?? "").trim();
  if (!value || value.length > MAX_URL_LENGTH) throw new RelayError("relay URL is required");
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new RelayError("relay URL must be a valid URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new RelayError("relay URL must use https://");
  }
  if (
    parsed.protocol === "http:" &&
    parsed.hostname !== "localhost" &&
    parsed.hostname !== "127.0.0.1" &&
    parsed.hostname !== "::1"
  ) {
    throw new RelayError("relay URL must use https://");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new RelayError("relay URL must be a base URL without credentials, query, or fragment");
  }
  if (parsed.hostname.endsWith(".")) throw new RelayError("relay URL host is not allowed");
  if (/[\u0000-\u001f\u007f]/.test(value)) throw new RelayError("relay URL contains control characters");
  const path = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${path}`;
}

function requireRelayId(value: string): string {
  const id = value.trim().toLowerCase();
  if (!UUID_RE.test(id)) throw new RelayError("invalid relay id", 400);
  return id;
}

function normalizeConnectionIds(raw: string[] | undefined): string[] {
  const out: string[] = [];
  for (const item of raw ?? []) {
    const id = String(item).trim();
    if (!CONNECTION_ID_RE.test(id)) throw new RelayError(`invalid connection id: ${id}`);
    if (!out.includes(id)) out.push(id);
  }
  return out;
}

async function validateConnectionsExist(db: D1Database, ids: string[]): Promise<void> {
  for (const id of ids) {
    const row = await db.prepare("SELECT 1 AS ok FROM connections WHERE id = ?").bind(id).first<{ ok: number }>();
    if (!row?.ok) throw new RelayError(`connection not found: ${id}`, 404);
  }
}

async function validateUniqueName(db: D1Database, name: string, exceptId?: string): Promise<void> {
  const existing = await db
    .prepare("SELECT id FROM relays WHERE name = ? COLLATE NOCASE AND id <> ?")
    .bind(name, exceptId ?? "")
    .first<{ id: string }>();
  if (existing) throw new RelayError("a relay with that name already exists", 409);
}

export async function listRelays(db: D1Database): Promise<RelayRow[]> {
  const result = await db
    .prepare(
      `SELECT id, name, url, status, created_at, created_by, last_used_at, revoked_at
       FROM relays ORDER BY name COLLATE NOCASE`,
    )
    .all<RelayRow>();
  return result.results ?? [];
}

export async function getRelay(db: D1Database, rawId: string): Promise<RelayRow | null> {
  const id = requireRelayId(rawId);
  return db
    .prepare(
      `SELECT id, name, url, status, created_at, created_by, last_used_at, revoked_at
       FROM relays WHERE id = ?`,
    )
    .bind(id)
    .first<RelayRow>();
}

export async function listRelayConnectionIds(db: D1Database, rawId: string): Promise<string[]> {
  const id = requireRelayId(rawId);
  const result = await db
    .prepare("SELECT connection_id FROM relay_connections WHERE relay_id = ? ORDER BY connection_id")
    .bind(id)
    .all<{ connection_id: string }>();
  return (result.results ?? []).map((row) => row.connection_id);
}

export async function listConnectionRelayIds(db: D1Database, connectionId: string): Promise<string[]> {
  if (!CONNECTION_ID_RE.test(connectionId)) return [];
  const result = await db
    .prepare("SELECT relay_id FROM relay_connections WHERE connection_id = ? ORDER BY relay_id")
    .bind(connectionId)
    .all<{ relay_id: string }>();
  return (result.results ?? []).map((row) => row.relay_id);
}

async function validateRelaysExist(db: D1Database, ids: string[]): Promise<void> {
  for (const id of ids) {
    const relay = await db
      .prepare("SELECT status FROM relays WHERE id = ?")
      .bind(id)
      .first<{ status: string }>();
    if (!relay) throw new RelayError(`relay not found: ${id}`, 404);
    if (relay.status !== "active") throw new RelayError(`relay is revoked: ${id}`, 409);
  }
}

/** Replace the set of relays allowed to relay one connection. */
export async function updateConnectionRelays(
  db: D1Database,
  actor: { sub: string; email: string },
  connectionId: string,
  rawRelayIds: string[],
): Promise<string[]> {
  if (!CONNECTION_ID_RE.test(connectionId)) throw new RelayError("invalid connection id", 400);
  const connection = await db
    .prepare("SELECT id, name FROM connections WHERE id = ?")
    .bind(connectionId)
    .first<{ id: string; name: string }>();
  if (!connection) throw new RelayError("connection not found", 404);
  const relayIds: string[] = [];
  for (const raw of rawRelayIds) {
    const id = requireRelayId(raw);
    if (!relayIds.includes(id)) relayIds.push(id);
  }
  await validateRelaysExist(db, relayIds);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "connection.relays_updated",
      targetType: "connection",
      targetId: connectionId,
      detail: { name: connection.name, relays: relayIds },
    }),
    db.prepare("DELETE FROM relay_connections WHERE connection_id = ?").bind(connectionId),
    ...relayIds.map((relayId) =>
      db
        .prepare(
          `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(relayId, connectionId, now, actor.email),
    ),
  ]);
  return relayIds;
}

/** Add relay access for a connection without removing existing assignments. */
export async function grantConnectionRelays(
  db: D1Database,
  actor: { sub: string; email: string },
  connectionId: string,
  rawRelayIds: string[],
): Promise<string[]> {
  if (!CONNECTION_ID_RE.test(connectionId)) throw new RelayError("invalid connection id", 400);
  const relayIds: string[] = [];
  for (const raw of rawRelayIds) {
    const id = requireRelayId(raw);
    if (!relayIds.includes(id)) relayIds.push(id);
  }
  if (relayIds.length === 0) return [];
  await validateRelaysExist(db, relayIds);
  const existing = new Set(await listConnectionRelayIds(db, connectionId));
  const toAdd = relayIds.filter((id) => !existing.has(id));
  if (toAdd.length === 0) return [];
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "connection.relays_granted",
      targetType: "connection",
      targetId: connectionId,
      detail: { relays: toAdd },
    }),
    ...toAdd.map((relayId) =>
      db
        .prepare(
          `INSERT OR IGNORE INTO relay_connections (relay_id, connection_id, created_at, created_by)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(relayId, connectionId, now, actor.email),
    ),
  ]);
  return toAdd;
}

export async function listRelayConnectionMap(db: D1Database): Promise<Map<string, string[]>> {
  const result = await db
    .prepare("SELECT relay_id, connection_id FROM relay_connections ORDER BY connection_id")
    .all<{ relay_id: string; connection_id: string }>();
  const out = new Map<string, string[]>();
  for (const row of result.results ?? []) {
    const list = out.get(row.relay_id) ?? [];
    list.push(row.connection_id);
    out.set(row.relay_id, list);
  }
  return out;
}

/** Map active relays (with a public URL) to every connection they can relay. */
export async function activeRelaysByConnection(db: D1Database): Promise<Map<string, RelayInfo[]>> {
  const result = await db
    .prepare(
      `SELECT rc.connection_id, r.id, r.name, r.url
       FROM relay_connections rc
       JOIN relays r ON r.id = rc.relay_id
       WHERE r.status = 'active' AND TRIM(r.url) <> ''
       ORDER BY r.name COLLATE NOCASE`,
    )
    .all<{ connection_id: string; id: string; name: string; url: string }>();
  const out = new Map<string, RelayInfo[]>();
  for (const row of result.results ?? []) {
    const list = out.get(row.connection_id) ?? [];
    list.push({ id: row.id, name: row.name, url: row.url.replace(/\/+$/, "") });
    out.set(row.connection_id, list);
  }
  return out;
}

export async function relayAllowsConnection(
  db: D1Database,
  rawRelayId: string,
  connectionId: string,
): Promise<boolean> {
  if (!UUID_RE.test(rawRelayId) || !CONNECTION_ID_RE.test(connectionId)) return false;
  const row = await db
    .prepare(
      `SELECT 1 AS ok
       FROM relay_connections rc
       JOIN relays r ON r.id = rc.relay_id
       WHERE rc.relay_id = ? AND rc.connection_id = ? AND r.status = 'active'
       LIMIT 1`,
    )
    .bind(rawRelayId, connectionId)
    .first<{ ok: number }>();
  return Boolean(row?.ok);
}

export async function createRelay(
  db: D1Database,
  actor: { sub: string; email: string },
  input: RelayInput,
): Promise<CreatedRelay> {
  const name = cleanName(input.name);
  const url = normalizeRelayUrl(input.url);
  const connectionIds = normalizeConnectionIds(input.connectionIds);
  await validateUniqueName(db, name);
  await validateConnectionsExist(db, connectionIds);
  const id = crypto.randomUUID();
  const token = relayToken(id);
  const hash = await sha256Base64Url(token);
  const now = Date.now();
  const statements = [
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "relay.created",
      targetType: "relay",
      targetId: id,
      detail: { name, url, connections: connectionIds },
    }),
    db
      .prepare(
        `INSERT INTO relays (id, name, url, secret_hash, status, created_at, created_by, updated_at)
         VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`,
      )
      .bind(id, name, url, hash, now, actor.email, now),
    ...connectionIds.map((connectionId) =>
      db
        .prepare(
          `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(id, connectionId, now, actor.email),
    ),
  ];
  await db.batch(statements);
  return { id, name, url, token, createdAt: now };
}

export async function updateRelay(
  db: D1Database,
  actor: { sub: string; email: string },
  rawId: string,
  input: RelayInput,
): Promise<{ id: string; name: string; url: string; connectionIds: string[] }> {
  const id = requireRelayId(rawId);
  const existing = await db
    .prepare("SELECT id, name, url, status FROM relays WHERE id = ?")
    .bind(id)
    .first<{ id: string; name: string; url: string; status: string }>();
  if (!existing) throw new RelayError("relay not found", 404);
  if (existing.status !== "active") throw new RelayError("revoked relays cannot be edited", 409);
  const name = cleanName(input.name);
  const url = normalizeRelayUrl(input.url);
  const connectionIds = normalizeConnectionIds(input.connectionIds);
  await validateUniqueName(db, name, id);
  await validateConnectionsExist(db, connectionIds);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "relay.updated",
      targetType: "relay",
      targetId: id,
      detail: { name, url, connections: connectionIds },
    }),
    db
      .prepare("UPDATE relays SET name = ?, url = ?, updated_at = ? WHERE id = ? AND status = 'active'")
      .bind(name, url, now, id),
    db.prepare("DELETE FROM relay_connections WHERE relay_id = ?").bind(id),
    ...connectionIds.map((connectionId) =>
      db
        .prepare(
          `INSERT INTO relay_connections (relay_id, connection_id, created_at, created_by)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(id, connectionId, now, actor.email),
    ),
  ]);
  return { id, name, url, connectionIds };
}

export async function rotateRelay(
  db: D1Database,
  actor: { sub: string; email: string },
  rawId: string,
): Promise<CreatedRelay> {
  const id = requireRelayId(rawId);
  const existing = await db
    .prepare("SELECT id, name, url, status FROM relays WHERE id = ?")
    .bind(id)
    .first<{ id: string; name: string; url: string; status: string }>();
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
      detail: { name: existing.name, url: existing.url },
    }),
    db
      .prepare("UPDATE relays SET secret_hash = ?, updated_at = ? WHERE id = ? AND status = 'active'")
      .bind(hash, now, id),
  ]);
  return { id, name: existing.name, url: existing.url, token, createdAt: now };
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
 * authorizes a credential; the caller must still validate the agent session
 * and that this relay is allowed to relay the requested connection.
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
