import type { Env } from "../env";
import { auditBestEffort, checkRateLimit } from "../db";
import { clientIp, jsonResponse, randomToken, readBoundedText } from "../http";
import { constantTimeEqualStrings, sha256Base64Url } from "../shared/encoding";
import { UUID_RE } from "../shared/validation";

export const AGENT_TOKEN_RE = /^va_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/i;

export interface AgentLoginRow {
  id: string;
  label: string;
  requester_ip: string;
  poll_token_hash: string;
  ttl_days: number;
  status: string;
  user_id: string | null;
  email: string | null;
  created_at: number;
  expires_at: number;
  approved_at: number | null;
  delivery_expires_at: number | null;
  delivered_at: number | null;
}

export interface AgentTokenRow {
  id: string;
  user_id: string;
  label: string;
  created_at: number;
  last_used_at: number | null;
  expires_at: number;
  revoked_at: number | null;
}

export interface VerifiedAgentToken {
  tokenId: string;
  userId: string;
  email: string;
  label: string;
  createdAt: number;
  expiresAt: number;
  lastUsedAt: number | null;
}

function cleanLabel(value: unknown): string {
  const cleaned = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .trim()
    .slice(0, 100);
  return cleaned || "agent";
}

export async function createAgentLogin(request: Request, env: Env, publicBaseUrl: string): Promise<Response> {
  const ip = clientIp(request);
  try {
    const ipLimit = await checkRateLimit(env.DB, `login:ip:${ip}`, 30, 60);
    if (ipLimit !== null) {
      return jsonResponse({ error: "rate_limited", retryAfter: ipLimit }, 429, { "Retry-After": String(ipLimit) });
    }
    const text = await readBoundedText(request, 4096);
    if (text === null) return jsonResponse({ error: "request_too_large" }, 413);
    let input: Record<string, unknown> = {};
    if (text.trim()) {
      try {
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return jsonResponse({ error: "invalid_request" }, 400);
        }
        input = parsed as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "invalid_json" }, 400);
      }
    }
    const label = cleanLabel(input.label);
    let ttlDays = 30;
    if (input.ttlDays !== undefined) {
      const parsed = Number(input.ttlDays);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 90) {
        return jsonResponse({ error: "invalid_ttl_days", detail: "ttlDays must be an integer between 1 and 90" }, 400);
      }
      ttlDays = parsed;
    }

    const loginId = crypto.randomUUID();
    const pollToken = randomToken(32);
    const pollTokenHash = await sha256Base64Url(pollToken);
    const now = Date.now();
    const expiresAt = now + 10 * 60 * 1000;

    await env.DB.prepare(
      `INSERT INTO agent_login_requests
       (id, label, requester_ip, poll_token_hash, ttl_days, status, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`,
    )
      .bind(loginId, label, ip, pollTokenHash, ttlDays, now, expiresAt)
      .run();

    // Opportunistically prune old login requests.
    if (Math.random() < 0.05) {
      await env.DB.prepare("DELETE FROM agent_login_requests WHERE expires_at < ?")
        .bind(now - 24 * 60 * 60 * 1000)
        .run()
        .catch(() => {});
    }

    const base = publicBaseUrl.replace(/\/+$/, "");
    return jsonResponse(
      {
        loginId,
        loginUrl: `${base}/account/login/${loginId}`,
        pollUrl: `${base}/v1/login/${loginId}`,
        pollToken,
        ttlDays,
        expiresAt,
      },
      201,
    );
  } catch (error) {
    console.error("[agent-login] create failed", {
      error: error instanceof Error ? error.message : "unknown",
    });
    return jsonResponse({ error: "service_unavailable" }, 503);
  }
}

export async function pollAgentLogin(request: Request, env: Env, loginId: string): Promise<Response> {
  if (!UUID_RE.test(loginId)) return jsonResponse({ error: "not_found" }, 404);
  const authorization = request.headers.get("authorization") ?? "";
  const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(authorization.trim());
  if (!match) return jsonResponse({ error: "invalid_poll_token" }, 401);
  const pollToken = match[1]!;

  try {
    const limited = await checkRateLimit(env.DB, `login-poll:${loginId}:${clientIp(request)}`, 90, 60);
    if (limited !== null) {
      return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429, { "Retry-After": String(limited) });
    }
    const row = await env.DB.prepare("SELECT * FROM agent_login_requests WHERE id = ?")
      .bind(loginId)
      .first<AgentLoginRow>();
    if (!row) return jsonResponse({ status: "expired" }, 410);
    const suppliedHash = await sha256Base64Url(pollToken);
    if (!constantTimeEqualStrings(suppliedHash, row.poll_token_hash)) {
      return jsonResponse({ status: "expired" }, 410);
    }

    const now = Date.now();
    if (row.status === "pending") {
      if (now >= row.expires_at) {
        await env.DB.prepare("UPDATE agent_login_requests SET status = 'expired' WHERE id = ? AND status = 'pending'")
          .bind(loginId)
          .run();
        return jsonResponse({ status: "expired" }, 410);
      }
      return jsonResponse({ status: "pending", expiresAt: row.expires_at }, 202);
    }
    if (row.status === "denied") return jsonResponse({ status: "denied" }, 403);
    if (row.status === "delivered") return jsonResponse({ status: "delivered" }, 410);
    if (row.status !== "approved" || !row.user_id) return jsonResponse({ status: "expired" }, 410);

    if (row.delivery_expires_at && now >= row.delivery_expires_at) {
      await env.DB.prepare("UPDATE agent_login_requests SET status = 'expired' WHERE id = ? AND status = 'approved'")
        .bind(loginId)
        .run();
      return jsonResponse({ status: "expired" }, 410);
    }

    // Atomically claim one-time delivery.
    const claimed = await env.DB.prepare(
      `UPDATE agent_login_requests
       SET status = 'delivered', delivered_at = ?
       WHERE id = ? AND status = 'approved' AND delivered_at IS NULL`,
    )
      .bind(now, loginId)
      .run();
    if (!claimed.meta.changes) {
      return jsonResponse({ status: "delivered" }, 410);
    }

    const tokenId = crypto.randomUUID();
    const secret = randomToken(32);
    const token = `va_${tokenId}.${secret}`;
    const tokenHash = await sha256Base64Url(secret);
    const tokenExpiresAt = now + row.ttl_days * 24 * 60 * 60 * 1000;

    await env.DB.prepare(
      `INSERT INTO agent_tokens (id, user_id, label, token_hash, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
      .bind(tokenId, row.user_id, row.label, tokenHash, now, tokenExpiresAt)
      .run();

    await auditBestEffort(env.DB, {
      actorSub: row.user_id,
      actorEmail: row.email ?? "unknown",
      action: "agent_token.issued",
      targetType: "agent_token",
      targetId: tokenId,
      detail: { label: row.label, ttlDays: row.ttl_days },
    });

    return jsonResponse(
      {
        status: "approved",
        token,
        tokenId,
        label: row.label,
        expiresAt: tokenExpiresAt,
      },
      200,
    );
  } catch (error) {
    console.error("[agent-login] poll failed", {
      loginId,
      error: error instanceof Error ? error.message : "unknown",
    });
    return jsonResponse({ error: "service_unavailable" }, 503);
  }
}

export async function verifyAgentToken(request: Request, env: Env): Promise<VerifiedAgentToken | null> {
  const auth = request.headers.get("authorization")?.trim() ?? "";
  let rawToken = "";
  const bearerMatch = /^Bearer\s+(va_[^\s]+)$/i.exec(auth);
  if (bearerMatch?.[1]) {
    rawToken = bearerMatch[1];
  } else {
    const alt = request.headers.get("x-vault-agent-token")?.trim() ?? "";
    if (alt.startsWith("va_")) rawToken = alt;
  }
  if (!rawToken) return null;
  const parsed = AGENT_TOKEN_RE.exec(rawToken);
  if (!parsed) return null;
  const tokenId = parsed[1]!.toLowerCase();
  const secret = parsed[2]!;

  const row = await env.DB.prepare(
    `SELECT t.id, t.user_id, t.label, t.token_hash, t.created_at, t.last_used_at, t.expires_at, t.revoked_at,
            u.email, u.status AS user_status
     FROM agent_tokens t
     JOIN users u ON u.id = t.user_id
     WHERE t.id = ?`,
  )
    .bind(tokenId)
    .first<{
      id: string;
      user_id: string;
      label: string;
      token_hash: string;
      created_at: number;
      last_used_at: number | null;
      expires_at: number;
      revoked_at: number | null;
      email: string;
      user_status: string;
    }>();
  if (!row) return null;
  const suppliedHash = await sha256Base64Url(secret);
  if (!constantTimeEqualStrings(suppliedHash, row.token_hash)) return null;
  const now = Date.now();
  if (row.revoked_at !== null || now >= row.expires_at || row.user_status !== "active") return null;

  if (!row.last_used_at || now - row.last_used_at > 60_000) {
    await env.DB.prepare("UPDATE agent_tokens SET last_used_at = ? WHERE id = ?")
      .bind(now, row.id)
      .run()
      .catch(() => {});
  }

  return {
    tokenId: row.id,
    userId: row.user_id,
    email: row.email,
    label: row.label,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    lastUsedAt: row.last_used_at,
  };
}
