import type { Env } from "../env";
import { testDecryptHttpRecord, testDecryptPostgresRecord } from "../crypto/keyring";
import { EnvelopeError, parseEnvelope } from "../crypto/hpke";
import {
  CONNECTION_ID_RE,
  SERVICE_RE,
  ValidationError,
  canonicalService,
  normalizeCapabilities,
} from "../shared/validation";
import { blockedHosts } from "./service";
import { auditStatement, type ConnectionRow, type VersionRow } from "../db";

export class RegistryError extends Error {
  constructor(
    message: string,
    public status = 400,
  ) {
    super(message);
    this.name = "RegistryError";
  }
}

export interface ConnectionInput {
  id?: unknown;
  name?: unknown;
  description?: unknown;
  service?: unknown;
  kind?: unknown;
  envelope?: unknown;
}

function clean(value: unknown, max: number): string {
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .trim()
    .slice(0, max + 1);
}

function normalizeIdentityFields(input: ConnectionInput): {
  id: string;
  name: string;
  description: string;
  service: string;
  kind: string;
} {
  const id = clean(input.id, 100).toLowerCase();
  if (!CONNECTION_ID_RE.test(id)) throw new RegistryError("connection id must match ^[a-z0-9][a-z0-9-]{1,62}$");
  const name = clean(input.name, 120);
  if (!name || name.length > 120) throw new RegistryError("name must be 1-120 characters");
  const description = clean(input.description, 500);
  if (description.length > 500) throw new RegistryError("description must be at most 500 characters");
  const service = canonicalService(clean(input.service, 100));
  if (!SERVICE_RE.test(service)) throw new RegistryError("service must match ^[a-z0-9][a-z0-9-]{1,62}$");
  const kind = clean(input.kind, 20).toLowerCase();
  if (kind !== "http" && kind !== "postgres") {
    throw new RegistryError("connection kind must be http or postgres");
  }
  return { id, name, description, service, kind };
}

function metadataFromBody(body: {
  capabilities: unknown;
  maxTtlSeconds: number;
  defaultTtlSeconds: number;
  requirePasskey: boolean;
}): {
  capabilities: string;
  maxTtl: number;
  defaultTtl: number;
  requirePasskey: number;
} {
  return {
    capabilities: JSON.stringify(body.capabilities),
    maxTtl: body.maxTtlSeconds,
    defaultTtl: body.defaultTtlSeconds,
    requirePasskey: body.requirePasskey ? 1 : 0,
  };
}

async function decryptRecordForCreate(
  env: Env,
  envelope: string,
  input: { connectionId: string; version: number; service: string; kind: string },
): Promise<{ capabilities: unknown; maxTtlSeconds: number; defaultTtlSeconds: number; requirePasskey: boolean }> {
  if (input.kind === "postgres") {
    const sealed = await testDecryptPostgresRecord({
      env,
      envelope,
      connectionId: input.connectionId,
      version: input.version,
      service: input.service,
      kind: input.kind,
      blockedHosts: blockedHosts(env),
    });
    return sealed.body;
  }
  const sealed = await testDecryptHttpRecord({
    env,
    envelope,
    connectionId: input.connectionId,
    version: input.version,
    service: input.service,
    kind: input.kind,
    blockedHosts: blockedHosts(env),
  });
  return sealed.body;
}

export async function createConnection(
  db: D1Database,
  env: Env,
  actor: { sub: string; email: string },
  input: ConnectionInput,
): Promise<ConnectionRow> {
  const identity = normalizeIdentityFields(input);
  const existing = await db.prepare("SELECT id FROM connections WHERE id = ?").bind(identity.id).first();
  if (existing) throw new RegistryError("a connection with that id already exists", 409);

  let envelopeText: string;
  try {
    const envelope = parseEnvelope(input.envelope);
    envelopeText = JSON.stringify(envelope);
  } catch (error) {
    throw new RegistryError(error instanceof Error ? error.message : "invalid sealed envelope");
  }

  let sealed;
  try {
    sealed = await decryptRecordForCreate(env, envelopeText, {
      connectionId: identity.id,
      version: 1,
      service: identity.service,
      kind: identity.kind,
    });
  } catch (error) {
    if (error instanceof EnvelopeError || error instanceof ValidationError) {
      throw new RegistryError(`sealed record rejected: ${error.message}`);
    }
    throw error;
  }
  const meta = metadataFromBody(sealed);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "connection.created",
      targetType: "connection",
      targetId: identity.id,
      detail: { name: identity.name, service: identity.service, kind: identity.kind },
    }),
    db
      .prepare(
        `INSERT INTO connections (id, name, description, service, kind, current_version, status, created_at, updated_at, created_by)
         VALUES (?, ?, ?, ?, ?, 1, 'active', ?, ?, ?)`,
      )
      .bind(
        identity.id,
        identity.name,
        identity.description,
        identity.service,
        identity.kind,
        now,
        now,
        actor.email,
      ),
    db
      .prepare(
        `INSERT INTO connection_versions
         (connection_id, version, envelope, capabilities, max_ttl_seconds, default_ttl_seconds, require_passkey, status, created_at, created_by)
         VALUES (?, 1, ?, ?, ?, ?, ?, 'active', ?, ?)`,
      )
      .bind(
        identity.id,
        envelopeText,
        meta.capabilities,
        meta.maxTtl,
        meta.defaultTtl,
        meta.requirePasskey,
        now,
        actor.email,
      ),
  ]);
  return (await db.prepare("SELECT * FROM connections WHERE id = ?").bind(identity.id).first<ConnectionRow>())!;
}

export async function rotateConnection(
  db: D1Database,
  env: Env,
  actor: { sub: string; email: string },
  connectionId: string,
  input: { envelope?: unknown; name?: unknown; description?: unknown },
): Promise<{ connection: ConnectionRow; version: VersionRow }> {
  const connection = await db.prepare("SELECT * FROM connections WHERE id = ?").bind(connectionId).first<ConnectionRow>();
  if (!connection) throw new RegistryError("connection not found", 404);

  let name = connection.name;
  if (input.name !== undefined) {
    name = clean(input.name, 120);
    if (!name || name.length > 120) throw new RegistryError("name must be 1-120 characters");
  }
  let description = connection.description;
  if (input.description !== undefined) {
    description = clean(input.description, 500);
    if (description.length > 500) throw new RegistryError("description must be at most 500 characters");
  }

  let envelopeText: string;
  try {
    const envelope = parseEnvelope(input.envelope);
    envelopeText = JSON.stringify(envelope);
  } catch (error) {
    throw new RegistryError(error instanceof Error ? error.message : "invalid sealed envelope");
  }

  const version = connection.current_version + 1;
  let sealed;
  try {
    sealed = await decryptRecordForCreate(env, envelopeText, {
      connectionId: connection.id,
      version,
      service: connection.service,
      kind: connection.kind,
    });
  } catch (error) {
    if (error instanceof EnvelopeError || error instanceof ValidationError) {
      throw new RegistryError(`sealed record rejected: ${error.message}`);
    }
    throw error;
  }
  const meta = metadataFromBody(sealed);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "connection.version_created",
      targetType: "connection",
      targetId: connection.id,
      detail: { name, version },
    }),
    db
      .prepare(
        `INSERT INTO connection_versions
         (connection_id, version, envelope, capabilities, max_ttl_seconds, default_ttl_seconds, require_passkey, status, created_at, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
      )
      .bind(
        connection.id,
        version,
        envelopeText,
        meta.capabilities,
        meta.maxTtl,
        meta.defaultTtl,
        meta.requirePasskey,
        now,
        actor.email,
      ),
    db
      .prepare(
        `UPDATE connections SET current_version = ?, name = ?, description = ?, status = 'active', updated_at = ? WHERE id = ?`,
      )
      .bind(version, name, description, now, connection.id),
  ]);
  const updated = (await db.prepare("SELECT * FROM connections WHERE id = ?").bind(connection.id).first<ConnectionRow>())!;
  const versionRow = (await db
    .prepare("SELECT * FROM connection_versions WHERE connection_id = ? AND version = ?")
    .bind(connection.id, version)
    .first<VersionRow>())!;
  return { connection: updated, version: versionRow };
}

export async function revokeVersion(
  db: D1Database,
  actor: { sub: string; email: string },
  connectionId: string,
  version: number,
): Promise<boolean> {
  const row = await db
    .prepare("SELECT * FROM connection_versions WHERE connection_id = ? AND version = ?")
    .bind(connectionId, version)
    .first<VersionRow>();
  if (!row) throw new RegistryError("connection version not found", 404);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "connection.version_revoked",
      targetType: "connection",
      targetId: connectionId,
      detail: { version },
    }),
    db
      .prepare(
        `UPDATE connection_versions SET status = 'revoked', revoked_at = ?, revoked_by = ?
         WHERE connection_id = ? AND version = ? AND status = 'active'`,
      )
      .bind(now, actor.email, connectionId, version),
    db
      .prepare(
        `UPDATE connections SET status = 'disabled', updated_at = ?
         WHERE id = ? AND current_version = ?`,
      )
      .bind(now, connectionId, version),
  ]);
  return row.status === "active";
}

export async function revokeConnection(
  db: D1Database,
  actor: { sub: string; email: string },
  connectionId: string,
): Promise<void> {
  const connection = await db.prepare("SELECT id FROM connections WHERE id = ?").bind(connectionId).first();
  if (!connection) throw new RegistryError("connection not found", 404);
  const now = Date.now();
  await db.batch([
    auditStatement(db, {
      actorSub: actor.sub,
      actorEmail: actor.email,
      action: "connection.revoked",
      targetType: "connection",
      targetId: connectionId,
      detail: {},
    }),
    db
      .prepare(
        `UPDATE connection_versions SET status = 'revoked', revoked_at = ?, revoked_by = ?
         WHERE connection_id = ? AND status = 'active'`,
      )
      .bind(now, actor.email, connectionId),
    db.prepare("UPDATE connections SET status = 'disabled', updated_at = ? WHERE id = ?").bind(now, connectionId),
  ]);
}

export { normalizeCapabilities };
