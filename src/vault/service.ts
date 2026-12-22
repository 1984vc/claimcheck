import type { Env } from "../env";
import type {
  AuthorizeInput,
  AuthorizeResult,
  CatalogHttpConnection,
  Grant,
  Risk,
  SealedHttpBody,
} from "../shared/types";
import {
  constantTimeEqualStrings,
  sha256Base64Url,
} from "../shared/encoding";
import {
  buildTargetUrl,
  splitRawRequestUrl,
  validateRawQuery,
  validateRelativePath,
} from "../shared/path";
import {
  CONNECTION_ID_RE,
  HEADER_NAME_RE,
  SESSION_TOKEN_RE,
  UUID_RE,
  ALLOWED_METHODS,
  injectionHeaderValue,
} from "../shared/validation";
import {
  connectionCapabilities,
  effectivePermissions,
  getActiveVersion,
  getUserStatus,
  isKillSwitchOn,
  listActiveConnections,
  type CapabilityMeta,
  type ConnectionRow,
  type VersionRow,
} from "../db";
import { loadKeyring, decryptHttpVersion, decryptPostgresVersion } from "../crypto/keyring";
import type { NormalizedPostgresBody } from "../shared/validation";
import { sanitizeErrorMessage } from "../shared/headers";
import { activeRelaysByConnection, relayAllowsConnection } from "./relays";

export function blockedHosts(env: Pick<Env, "BLOCKED_UPSTREAM_HOSTS" | "VAULT_PUBLIC_HOST" | "PROXY_PUBLIC_HOST" | "VAULT_PUBLIC_URL" | "PROXY_PUBLIC_URL" | "ACCESS_TEAM_DOMAIN">): Set<string> {
  const hosts = new Set<string>();
  for (const raw of (env.BLOCKED_UPSTREAM_HOSTS ?? "").split(",")) {
    const host = raw.trim().toLowerCase();
    if (host) hosts.add(host);
  }
  const addUrlHost = (value: string | undefined) => {
    if (!value) return;
    try {
      const host = new URL(value).hostname.toLowerCase();
      if (host && host !== "localhost" && host !== "127.0.0.1" && host !== "::1") hosts.add(host);
    } catch {
      // ignore malformed config
    }
  };
  addUrlHost(env.VAULT_PUBLIC_URL);
  addUrlHost(env.PROXY_PUBLIC_URL);
  for (const host of [env.VAULT_PUBLIC_HOST, env.PROXY_PUBLIC_HOST]) {
    if (host?.trim()) hosts.add(host.trim().toLowerCase());
  }
  const teamDomain = env.ACCESS_TEAM_DOMAIN?.trim();
  if (teamDomain) {
    addUrlHost(/^https?:\/\//.test(teamDomain) ? teamDomain : `https://${teamDomain}.cloudflareaccess.com`);
  }
  return hosts;
}

export function catalogEntry(row: ConnectionRow & VersionRow): CatalogHttpConnection {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    service: row.service,
    kind: row.kind as "http" | "postgres",
    version: row.version,
    capabilities: connectionCapabilities(row.kind, row.capabilities) as Record<string, CapabilityMeta>,
    maxTtlSeconds: row.max_ttl_seconds,
    defaultTtlSeconds: row.default_ttl_seconds,
    requirePasskey: Boolean(row.require_passkey),
    relays: [],
  };
}

async function withRelayAccess(db: D1Database, entries: CatalogHttpConnection[]): Promise<CatalogHttpConnection[]> {
  const byConnection = await activeRelaysByConnection(db);
  return entries.map((entry) => ({ ...entry, relays: byConnection.get(entry.id) ?? [] }));
}

export async function catalog(db: D1Database): Promise<CatalogHttpConnection[]> {
  return withRelayAccess(db, (await listActiveConnections(db)).map(catalogEntry));
}

/**
 * Catalog with safe path-layout hints. Only the configured basePath is
 * exposed for HTTP connections; origins, headers, secrets, and sealed bodies
 * never leave the vault. Failure to decrypt one record degrades to no hint
 * rather than hiding the connection from the catalog.
 */
export async function catalogForEnv(db: D1Database, env: Env): Promise<CatalogHttpConnection[]> {
  const rows = await listActiveConnections(db);
  let keys: Awaited<ReturnType<typeof loadKeyring>> | null = null;
  try {
    keys = await loadKeyring(env);
  } catch {
    keys = null;
  }
  const entries = await Promise.all(
    rows.map(async (row) => {
      const entry = catalogEntry(row);
      if (keys && row.kind === "http") {
        try {
          const body = await decryptHttpVersion({
            keys,
            envelope: row.envelope,
            connectionId: row.id,
            version: row.version,
            service: row.service,
            kind: row.kind,
            blockedHosts: blockedHosts(env),
          });
          entry.basePath = body.basePath;
        } catch (error) {
          console.error("[catalog] could not read path hint", {
            connectionId: row.id,
            error: error instanceof Error ? error.message : "unknown",
          });
        }
      }
      return entry;
    }),
  );
  return withRelayAccess(db, entries);
}

export function parseSessionToken(token: string): { sessionId: string; secret: string } | null {
  const match = SESSION_TOKEN_RE.exec(token.trim());
  if (!match) return null;
  const sessionId = match[1]!;
  const secret = match[2]!;
  if (!UUID_RE.test(sessionId)) return null;
  return { sessionId, secret };
}

function deny(reason: string): AuthorizeResult {
  return { allow: false, reason };
}

export function capabilitiesEqual(
  metadata: Record<string, CapabilityMeta>,
  sealed: Record<string, CapabilityMeta>,
): boolean {
  const a = Object.keys(metadata).sort();
  const b = Object.keys(sealed).sort();
  if (a.length !== b.length || a.some((key, index) => key !== b[index])) return false;
  return a.every((key) => {
    const left = metadata[key]!;
    const right = sealed[key]!;
    return (
      left.risk === right.risk &&
      left.methods.length === right.methods.length &&
      left.methods.every((method, index) => method === right.methods[index])
    );
  });
}

/**
 * The single authorization path used both by the proxy Worker (via private
 * WorkerEntrypoint RPC) and by the combined-role Worker. Never throws with a
 * credential; every failure is a closed deny.
 */
export async function authorizeRequest(
  env: Env,
  input: AuthorizeInput,
  options: { relayId?: string } = {},
): Promise<AuthorizeResult> {
  const activeSecrets: string[] = [];
  try {
    if (!input || typeof input !== "object") return deny("invalid_request");
    const mode = input.mode === "sql" ? "sql" : input.mode === "tunnel" ? "tunnel" : "http";
    const method = String(input.method ?? "").toUpperCase();
    if (!(ALLOWED_METHODS as readonly string[]).includes(method)) return deny("method_not_allowed");
    const connectionId = String(input.connection ?? "").trim();
    if (!CONNECTION_ID_RE.test(connectionId)) return deny("invalid_connection");
    if (typeof input.rawPath !== "string" || typeof input.rawQuery !== "string") return deny("invalid_path");

    let relativePath: string;
    let rawQuery: string;
    try {
      relativePath = validateRelativePath(input.rawPath || "/");
      rawQuery = validateRawQuery(input.rawQuery);
    } catch {
      return deny("invalid_path");
    }

    if (await isKillSwitchOn(env.DB)) return deny("kill_switch");

    const parsed = parseSessionToken(String(input.sessionToken ?? ""));
    if (!parsed) return deny("invalid_session");
    activeSecrets.push(String(input.sessionToken ?? ""));
    const secretHash = await sha256Base64Url(parsed.secret);
    const stub = env.SESSIONS.get(env.SESSIONS.idFromName(parsed.sessionId)) as unknown as {
      checkSession(secretHash: string): Promise<{
        valid: boolean;
        reason: string;
        user?: { sub: string; email: string };
        grants?: Grant[];
      }>;
    };
    const check = await stub.checkSession(secretHash);
    if (!check.valid || !check.user || !check.grants) return deny(check.reason || "invalid_session");

    const grant = check.grants.find((candidate) => candidate.connectionId === connectionId);
    if (!grant) return deny("not_granted");

    const sessionUser = check.user;
    const [userStatus, permitted] = await Promise.all([
      getUserStatus(env.DB, sessionUser.sub),
      (async () => {
        const set = await effectivePermissions(env.DB, sessionUser.sub);
        return set.has(`${connectionId}:${grant.capability}`);
      })(),
    ]);
    if (userStatus !== "active") return deny("user_suspended");
    if (!permitted) return deny("not_permitted");

    if (options.relayId) {
      const relayAllowed = await relayAllowsConnection(env.DB, options.relayId, connectionId);
      if (!relayAllowed) return deny("relay_not_allowed");
    }

    const versionRow = await env.DB.prepare(
      `SELECT v.*, c.id AS c_id, c.name AS c_name, c.description AS c_description,
              c.service AS c_service, c.kind AS c_kind, c.current_version AS c_current_version,
              c.status AS c_status, c.created_at AS c_created_at, c.updated_at AS c_updated_at,
              c.created_by AS c_created_by
       FROM connection_versions v
       JOIN connections c ON c.id = v.connection_id
       WHERE v.connection_id = ? AND v.version = ?`,
    )
      .bind(connectionId, grant.version)
      .first<
        VersionRow & {
          c_id: string;
          c_name: string;
          c_description: string;
          c_service: string;
          c_kind: string;
          c_current_version: number;
          c_status: string;
          c_created_at: number;
          c_updated_at: number;
          c_created_by: string;
        }
      >();
    if (!versionRow || versionRow.status !== "active" || versionRow.c_status !== "active") {
      return deny("connection_revoked");
    }

    const keys = await loadKeyring(env);
    let sealed: SealedHttpBody | NormalizedPostgresBody;
    try {
      if (versionRow.c_kind === "postgres") {
        sealed = await decryptPostgresVersion({
          keys,
          envelope: versionRow.envelope,
          connectionId,
          version: versionRow.version,
          service: versionRow.c_service,
          kind: versionRow.c_kind,
          blockedHosts: blockedHosts(env),
        });
      } else if (versionRow.c_kind === "http") {
        sealed = await decryptHttpVersion({
          keys,
          envelope: versionRow.envelope,
          connectionId,
          version: versionRow.version,
          service: versionRow.c_service,
          kind: versionRow.c_kind,
          blockedHosts: blockedHosts(env),
        });
      } else {
        return deny("record_integrity");
      }
    } catch (error) {
      console.error("[authorize] sealed record failed validation", {
        connectionId,
        version: versionRow.version,
        error: sanitizeErrorMessage(error, activeSecrets),
      });
      return deny("record_integrity");
    }

    // The sealed body is authoritative for limits and rules, but its public
    // identity must exactly match the D1 row the grant was approved against.
    const metadataCaps = connectionCapabilities(versionRow.c_kind, versionRow.capabilities);
    if (
      !capabilitiesEqual(metadataCaps, sealed.capabilities) ||
      Boolean(versionRow.require_passkey) !== sealed.requirePasskey ||
      versionRow.max_ttl_seconds !== sealed.maxTtlSeconds
    ) {
      console.error("[authorize] sealed record does not match D1 metadata", { connectionId });
      return deny("record_integrity");
    }
    const capability = sealed.capabilities[grant.capability];
    if (!capability) return deny("capability_not_granted");
    if (!capability.methods.includes(method)) return deny("method_not_allowed");

    if (mode === "sql" || mode === "tunnel") {
      if (sealed.kind !== "postgres") return deny("kind_mismatch");
      activeSecrets.push(sealed.password);
      return {
        allow: true,
        plan: {
          kind: "postgres",
          connectionId,
          host: sealed.host,
          port: sealed.port,
          database: sealed.database,
          user: sealed.user,
          password: sealed.password,
          sslMode: sealed.sslMode,
          maxBodyBytes: sealed.maxBodyBytes,
          timeoutMs: sealed.timeoutMs,
          expiresAt: grant.expiresAt,
        },
      };
    }

    if (sealed.kind !== "http") return deny("kind_mismatch");
    let url: string;
    try {
      url = buildTargetUrl(sealed.origin, sealed.basePath, relativePath, rawQuery);
    } catch {
      return deny("invalid_path");
    }
    const parsedTarget = new URL(url);
    if (parsedTarget.origin !== sealed.origin) return deny("forbidden_target");
    if (!parsedTarget.pathname.startsWith(sealed.basePath)) return deny("forbidden_target");

    const headerValue = injectionHeaderValue(sealed);
    activeSecrets.push(sealed.injection.secret, headerValue);
    if (!HEADER_NAME_RE.test(sealed.injection.header) || /[\r\n]/.test(headerValue)) {
      return deny("record_integrity");
    }

    return {
      allow: true,
      plan: {
        kind: "http",
        connectionId,
        url,
        method,
        headers: { [sealed.injection.header]: headerValue },
        allowedRequestHeaders: sealed.allowedRequestHeaders,
        maxBodyBytes: sealed.maxBodyBytes,
        timeoutMs: 15_000,
      },
    };
  } catch (error) {
    console.error("[authorize] failed closed", {
      reason: sanitizeErrorMessage(error, activeSecrets),
    });
    return deny("internal_error");
  }
}

/** Extract connection + raw path/query from a normalized proxy request URL. */
export function parseProxyTarget(requestUrl: string): {
  connection: string;
  rawPath: string;
  rawQuery: string;
} | null {
  let split: { rawPath: string; rawQuery: string };
  try {
    split = splitRawRequestUrl(requestUrl);
  } catch {
    return null;
  }
  const prefix = "/v1/http/";
  if (!split.rawPath.startsWith(prefix)) return null;
  const rest = split.rawPath.slice(prefix.length);
  const slash = rest.indexOf("/");
  const connection = slash < 0 ? rest : rest.slice(0, slash);
  if (!CONNECTION_ID_RE.test(connection)) return null;
  const rawPath = slash < 0 ? "/" : rest.slice(slash);
  return { connection, rawPath, rawQuery: split.rawQuery };
}

export { getActiveVersion, constantTimeEqualStrings };
