import type { Env } from "../env";
import { auditBestEffort, checkRateLimit, connectionCapabilities, effectivePermissions, getActiveVersion } from "../db";
import { clientIp, jsonResponse, randomToken, readBoundedText } from "../http";
import { sha256Base64Url } from "../shared/encoding";
import { UUID_RE } from "../shared/validation";
import type { RequestItem } from "../shared/types";
import { verifyAgentToken } from "./agent-tokens";
import { parseSessionToken } from "./service";
import type { VaultSession } from "../session";

export const MAX_REQUEST_ITEMS = 10;
export const MAX_REASON_LENGTH = 500;
export const MAX_REQUEST_BODY_BYTES = 16_384;

function stubFor(env: Env, sessionId: string): VaultSession {
  return env.SESSIONS.get(env.SESSIONS.idFromName(sessionId)) as unknown as VaultSession;
}

function sixDigitCode(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const value = ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
  return String(value % 1_000_000).padStart(6, "0");
}

function intEnv(value: string | undefined, fallback: number, min: number, max: number): number {
  const parsed = Number(value);
  if (!Number.isInteger(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

function cleanText(value: unknown, max: number): string {
  return String(value ?? "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .trim()
    .slice(0, max);
}

export async function createAccessRequest(request: Request, env: Env, publicBaseUrl: string): Promise<Response> {
  const ip = clientIp(request);
  try {
    const ipLimit = await checkRateLimit(env.DB, `request:ip:${ip}`, 30, 60);
    if (ipLimit !== null) {
      return jsonResponse({ error: "rate_limited", retryAfter: ipLimit }, 429, { "Retry-After": String(ipLimit) });
    }
    const globalLimit = await checkRateLimit(env.DB, "request:global", 300, 60);
    if (globalLimit !== null) {
      return jsonResponse({ error: "rate_limited", retryAfter: globalLimit }, 429, { "Retry-After": String(globalLimit) });
    }

    const base = publicBaseUrl.replace(/\/+$/, "");
    const agent = await verifyAgentToken(request, env);
    if (!agent) {
      return jsonResponse(
        {
          authenticated: false,
          error: "authentication_required",
          message: "Sign in first with a va_... agent token before requesting credentials.",
          howToLogin: {
            "1_start": `POST ${base}/v1/login with {"label":"my-agent"} (optional ttlDays 1-90, default 30)`,
            "2_approve": "Show the returned loginUrl to the human. They sign in via Cloudflare Access and click Authorize.",
            "3_poll": `GET ${base}/v1/login/<loginId> with Authorization: Bearer <pollToken> until HTTP 200 returns your va_... token.`,
            "4_request": `POST ${base}/v1/requests with Authorization: Bearer <va_...>`,
          },
          guide: `${base}/`,
        },
        401,
        { "WWW-Authenticate": 'Bearer realm="claimcheck-catalog"' },
      );
    }

    const text = await readBoundedText(request, MAX_REQUEST_BODY_BYTES);
    if (text === null) return jsonResponse({ error: "request_too_large" }, 413);
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return jsonResponse({ error: "invalid_json" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse({ error: "invalid_request" }, 400);
    }
    const input = body as Record<string, unknown>;
    const reason = cleanText(input.reason, MAX_REASON_LENGTH + 1);
    if (!reason || reason.length > MAX_REASON_LENGTH) {
      return jsonResponse({ error: "invalid_reason", detail: `reason must be 1-${MAX_REASON_LENGTH} characters` }, 400);
    }
    const agentLabel = cleanText(input.label, 101) || "agent";
    if (agentLabel.length > 100) return jsonResponse({ error: "invalid_label" }, 400);
    const rawItems = input.items;
    if (!Array.isArray(rawItems) || rawItems.length === 0 || rawItems.length > MAX_REQUEST_ITEMS) {
      return jsonResponse({ error: "invalid_items", detail: `items must contain 1-${MAX_REQUEST_ITEMS} entries` }, 400);
    }

    const allowed = await effectivePermissions(env.DB, agent.userId);
    const items: RequestItem[] = [];
    const seenConnections = new Set<string>();
    const services = new Set<string>();
    const defaultPendingTtl = intEnv(env.PENDING_TTL_SECONDS, 600, 60, 3600);
    const defaultDeliveryTtl = intEnv(env.DELIVERY_TTL_SECONDS, 120, 30, 900);

    for (const rawItem of rawItems) {
      if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) {
        return jsonResponse({ error: "invalid_items" }, 400);
      }
      const item = rawItem as Record<string, unknown>;
      const connectionId = cleanText(item.connection, 100);
      const capability = cleanText(item.capability, 60).toLowerCase();
      if (!connectionId || !capability) return jsonResponse({ error: "invalid_items" }, 400);
      if (seenConnections.has(connectionId)) {
        return jsonResponse({ error: "duplicate_connection", connection: connectionId }, 400);
      }
      seenConnections.add(connectionId);

      if (!allowed.has(`${connectionId}:${capability}`)) {
        return jsonResponse(
          {
            error: "unavailable_item",
            detail: "One or more requested connections or capabilities are not available for your account.",
          },
          400,
        );
      }

      const row = await getActiveVersion(env.DB, connectionId);
      if (!row) {
        return jsonResponse(
          {
            error: "unavailable_item",
            detail: "One or more requested connections or capabilities are not available for your account.",
          },
          400,
        );
      }
      if (services.has(row.connection.service)) {
        return jsonResponse(
          {
            error: "service_conflict",
            service: row.connection.service,
            detail: "A session may contain at most one connection per service",
          },
          409,
        );
      }
      services.add(row.connection.service);

      const caps = connectionCapabilities(row.connection.kind, row.capabilities);
      const cap = caps[capability];
      if (!cap) {
        return jsonResponse(
          {
            error: "unavailable_item",
            detail: "One or more requested connections or capabilities are not available for your account.",
          },
          400,
        );
      }
      let requestedTtl: number | null = null;
      if (item.ttlSeconds !== undefined) {
        const value = Number(item.ttlSeconds);
        if (!Number.isInteger(value) || value < 10 || value > 3600) {
          return jsonResponse({ error: "invalid_ttl", detail: "ttlSeconds must be an integer between 10 and 3600" }, 400);
        }
        requestedTtl = value;
      }
      const ttlSeconds = Math.max(1, Math.min(requestedTtl ?? row.default_ttl_seconds, row.max_ttl_seconds));
      items.push({
        key: `${connectionId}:${capability}`,
        connectionId,
        connectionName: row.connection.name,
        service: row.connection.service,
        kind: row.connection.kind as "http" | "postgres",
        capability,
        risk: cap.risk,
        ttlSeconds,
        maxTtlSeconds: row.max_ttl_seconds,
        requiresPasskey: Boolean(row.require_passkey),
      });
    }

    const requestId = crypto.randomUUID();
    const pollToken = randomToken(32);
    const code = sixDigitCode();
    const stub = stubFor(env, requestId);
    await stub.init({
      requestId,
      code,
      pollTokenHash: await sha256Base64Url(pollToken),
      reason,
      agentLabel,
      requesterIp: ip,
      pendingTtlSeconds: defaultPendingTtl,
      deliveryTtlSeconds: defaultDeliveryTtl,
      items,
    });

    await auditBestEffort(env.DB, {
      actorSub: agent.userId,
      actorEmail: agent.email,
      action: "request.created",
      targetType: "request",
      targetId: requestId,
      requestId,
      detail: {
        items: items.map((entry) => ({
          connection: entry.connectionId,
          capability: entry.capability,
          ttlSeconds: entry.ttlSeconds,
        })),
        agentLabel,
        agentTokenId: agent.tokenId,
        requesterIp: ip,
      },
    });

    const expiresAt = Date.now() + defaultPendingTtl * 1000;
    const wsBase = base.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:");
    return jsonResponse(
      {
        requestId,
        approveUrl: `${base}/approve/${requestId}`,
        pollUrl: `${base}/v1/requests/${requestId}`,
        waitUrl: `${base}/v1/requests/${requestId}?wait=55`,
        wsUrl: `${wsBase}/v1/requests/${requestId}/ws`,
        pollToken,
        code,
        expiresAt,
      },
      201,
    );
  } catch (error) {
    console.error("[requests] create failed", {
      error: error instanceof Error ? error.message : "unknown",
    });
    return jsonResponse({ error: "service_unavailable" }, 503);
  }
}

function parseWaitSeconds(request: Request): number {
  const raw = new URL(request.url).searchParams.get("wait");
  if (raw === null) return 0;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "" || trimmed === "true") return 25;
  if (trimmed === "0" || trimmed === "false") return 0;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed <= 0) return 0;
  if (parsed === 1) return 25;
  return Math.min(55, Math.max(1, Math.floor(parsed)));
}

export async function pollAccessRequest(request: Request, env: Env, requestId: string): Promise<Response> {
  if (!UUID_RE.test(requestId)) return jsonResponse({ error: "not_found" }, 404);
  const authorization = request.headers.get("authorization") ?? "";
  const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(authorization.trim());
  if (!match) return jsonResponse({ error: "invalid_poll_token" }, 401);
  const pollToken = match[1]!;
  try {
    const limited = await checkRateLimit(env.DB, `poll:${requestId}:${clientIp(request)}`, 90, 60);
    if (limited !== null) {
      return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429, { "Retry-After": String(limited) });
    }
    const stub = stubFor(env, requestId);
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      return await (stub as unknown as { fetch(req: Request): Promise<Response> }).fetch(request);
    }
    const waitSeconds = parseWaitSeconds(request);
    const result = await stub.poll(pollToken, waitSeconds);
    return jsonResponse(result.body, result.status);
  } catch (error) {
    console.error("[requests] poll failed", {
      requestId,
      error: error instanceof Error ? error.message : "unknown",
    });
    return jsonResponse({ error: "service_unavailable" }, 503);
  }
}

export async function revokeSessionWithToken(request: Request, env: Env): Promise<Response> {
  try {
    const limited = await checkRateLimit(env.DB, `revoke:ip:${clientIp(request)}`, 120, 60);
    if (limited !== null) {
      return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429, { "Retry-After": String(limited) });
    }
  } catch {
    return jsonResponse({ error: "service_unavailable" }, 503);
  }
  let body: unknown;
  try {
    const text = await readBoundedText(request, 1024);
    if (text === null) return jsonResponse({ error: "request_too_large" }, 413);
    body = JSON.parse(text);
  } catch {
    return jsonResponse({ error: "invalid_json" }, 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return jsonResponse({ error: "invalid_request" }, 400);
  }
  const token = String((body as Record<string, unknown>).token ?? "");
  const parsed = parseSessionToken(token);
  if (!parsed) return jsonResponse({ error: "invalid_token" }, 400);
  try {
    const stub = stubFor(env, parsed.sessionId);
    const check = await stub.checkSession(await sha256Base64Url(parsed.secret));
    if (!check.valid) {
      if (check.reason === "session_revoked") return jsonResponse({ status: "revoked" }, 200);
      return jsonResponse({ error: "invalid_token" }, 404);
    }
    await stub.revoke("session_token");
    await auditBestEffort(env.DB, {
      actorSub: "agent",
      actorEmail: "agent",
      action: "session.revoked",
      targetType: "session",
      targetId: parsed.sessionId,
      requestId: parsed.sessionId,
      sessionId: parsed.sessionId,
      detail: { by: "session_token" },
    });
    return jsonResponse({ status: "revoked" }, 200);
  } catch (error) {
    console.error("[requests] revoke failed", {
      requestId: parsed.sessionId,
      error: error instanceof Error ? error.message : "unknown",
    });
    return jsonResponse({ error: "service_unavailable" }, 503);
  }
}
