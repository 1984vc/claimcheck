import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";
import {
  constantTimeEqualStrings,
  randomToken,
  sha256Base64Url,
} from "./shared/encoding";
import type {
  ApproveGrantInput,
  Grant,
  PublicSessionState,
  RequestItem,
  SessionState,
  SessionStatus,
} from "./shared/types";

export interface SessionInitInput {
  requestId: string;
  code: string;
  pollTokenHash: string;
  reason: string;
  agentLabel: string;
  requesterIp: string;
  pendingTtlSeconds: number;
  deliveryTtlSeconds: number;
  items: RequestItem[];
}

export interface PollResult {
  status: 202 | 200 | 403 | 410;
  body: Record<string, unknown>;
}

export interface SessionCheck {
  valid: boolean;
  reason: string;
  user?: { sub: string; email: string };
  grants?: Grant[];
}

const STATE_KEY = "state";
const CLEANUP_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_WAIT_SECONDS = 55;
const MAX_WAITERS = 5;

function isTerminal(status: SessionStatus): boolean {
  return status === "denied" || status === "expired" || status === "revoked";
}

/**
 * One Durable Object per access request, and later per session. Approval,
 * delivery, and revocation are atomic here. Session tokens are never stored in
 * plaintext.
 */
export class VaultSession extends DurableObject<Env> {
  private state: SessionState | null = null;
  private delivering = false;
  private longPollWaiters = new Set<() => void>();

  private async load(): Promise<SessionState | null> {
    if (this.state) return this.state;
    const stored = await this.ctx.storage.get<SessionState>(STATE_KEY);
    if (stored) this.state = stored;
    return this.state;
  }

  private async save(state: SessionState): Promise<void> {
    this.state = state;
    await this.ctx.storage.put(STATE_KEY, state);
    await this.scheduleAlarm(state);
    await this.updateIndex(state);
  }

  private async updateIndex(state: SessionState): Promise<void> {
    const expiresAt = state.grants.length
      ? Math.max(...state.grants.map((grant) => grant.expiresAt))
      : state.status === "pending"
        ? state.pendingExpiresAt
        : null;
    try {
      if (Math.random() < 0.02) {
        await this.env.DB.prepare("DELETE FROM sessions_index WHERE expires_at IS NOT NULL AND expires_at < ?")
          .bind(Date.now() - 7 * 24 * 60 * 60 * 1000)
          .run()
          .catch(() => {});
      }
      await this.env.DB.prepare(
        `INSERT INTO sessions_index
         (session_id, request_id, user_id, email, status, created_at, updated_at, expires_at, reason, items)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(session_id) DO UPDATE SET
           user_id = excluded.user_id,
           email = excluded.email,
           status = excluded.status,
           updated_at = excluded.updated_at,
           expires_at = excluded.expires_at`,
      )
        .bind(
          state.requestId,
          state.requestId,
          state.approvedBy?.sub ?? null,
          state.approvedBy?.email ?? null,
          this.effectiveStatus(state),
          state.createdAt,
          Date.now(),
          expiresAt,
          state.reason,
          JSON.stringify(state.items.map((item) => ({ connection: item.connectionId, capability: item.capability }))),
        )
        .run();
    } catch (error) {
      console.error("[session] index update failed", {
        requestId: state.requestId,
        error: error instanceof Error ? error.message : "unknown",
      });
    }
  }

  private effectiveStatus(state: SessionState): string {
    if (state.status === "approved" && state.deliveredAt) return "delivered";
    if (state.status === "approved" && state.deliveryExpired) return "expired";
    return state.status;
  }

  private async scheduleAlarm(state: SessionState): Promise<void> {
    let next: number | null = null;
    const consider = (value: number | undefined | null) => {
      if (typeof value === "number" && value > Date.now() && (next === null || value < next)) next = value;
    };
    if (state.status === "pending") consider(state.pendingExpiresAt);
    if (state.status === "approved" && !state.deliveredAt) consider(state.deliveryExpiresAt);
    for (const grant of state.grants) consider(grant.expiresAt);
    if (isTerminal(state.status)) {
      consider((state.terminalAt ?? Date.now()) + CLEANUP_RETENTION_MS);
    }
    if (next !== null) await this.ctx.storage.setAlarm(next);
  }

  async init(input: SessionInitInput): Promise<void> {
    const existing = await this.load();
    if (existing) return;
    const now = Date.now();
    const state: SessionState = {
      requestId: input.requestId,
      code: input.code,
      pollTokenHash: input.pollTokenHash,
      reason: input.reason,
      agentLabel: input.agentLabel,
      requesterIp: input.requesterIp,
      createdAt: now,
      pendingExpiresAt: now + input.pendingTtlSeconds * 1000,
      deliveryExpiresAt: now + input.deliveryTtlSeconds * 1000,
      deliveryTtlSeconds: input.deliveryTtlSeconds,
      status: "pending",
      items: input.items,
      grants: [],
    };
    await this.save(state);
  }

  async publicState(): Promise<PublicSessionState | null> {
    const state = await this.load();
    if (!state) return null;
    await this.refreshExpiry(state);
    return {
      requestId: state.requestId,
      code: state.code,
      reason: state.reason,
      agentLabel: state.agentLabel,
      requesterIp: state.requesterIp,
      createdAt: state.createdAt,
      pendingExpiresAt: state.pendingExpiresAt,
      status: state.status,
      items: state.items,
      approvedBy: state.approvedBy,
      approvedAt: state.approvedAt,
      expiresAt: state.grants.length ? Math.max(...state.grants.map((grant) => grant.expiresAt)) : undefined,
    };
  }

  async approve(input: {
    by: { sub: string; email: string };
    grants: ApproveGrantInput[];
  }): Promise<{ ok: true } | { ok: false; error: string }> {
    const state = await this.load();
    if (!state) return { ok: false, error: "not_found" };
    await this.refreshExpiry(state);
    if (state.status !== "pending") return { ok: false, error: "not_pending" };
    const now = Date.now();
    if (now >= state.pendingExpiresAt) {
      await this.expirePending(state);
      return { ok: false, error: "expired" };
    }
    if (input.grants.length === 0) return { ok: false, error: "no_items_selected" };

    const itemsByKey = new Map(state.items.map((item) => [item.key, item]));
    const seenItems = new Set<string>();
    const seenConnections = new Set<string>();
    const seenServices = new Set<string>();
    const grants: Grant[] = [];
    for (const requested of input.grants) {
      const item = itemsByKey.get(requested.itemKey);
      if (!item) return { ok: false, error: "unknown_item" };
      if (seenItems.has(requested.itemKey)) return { ok: false, error: "duplicate_item" };
      seenItems.add(requested.itemKey);
      if (item.connectionId !== requested.connectionId || item.capability !== requested.capability) {
        return { ok: false, error: "item_mismatch" };
      }
      if (seenConnections.has(item.connectionId)) return { ok: false, error: "duplicate_connection" };
      seenConnections.add(item.connectionId);
      if (seenServices.has(item.service)) return { ok: false, error: "duplicate_service" };
      seenServices.add(item.service);
      if (!Number.isInteger(requested.version) || requested.version < 1) {
        return { ok: false, error: "invalid_version" };
      }
      const ttlSeconds = Math.min(item.ttlSeconds, item.maxTtlSeconds, requested.ttlSeconds);
      if (!Number.isFinite(ttlSeconds) || ttlSeconds < 1) return { ok: false, error: "invalid_ttl" };
      grants.push({
        itemKey: item.key,
        connectionId: item.connectionId,
        version: requested.version,
        capability: item.capability,
        expiresAt: now + ttlSeconds * 1000,
      });
    }
    state.status = "approved";
    state.approvedBy = input.by;
    state.approvedAt = now;
    state.grants = grants;
    state.deliveryExpiresAt = now + state.deliveryTtlSeconds * 1000;
    state.deliveryExpired = false;
    await this.save(state);
    await this.notifyWaiters();
    return { ok: true };
  }

  async deny(by: { sub: string; email: string }): Promise<{ ok: true } | { ok: false; error: string }> {
    const state = await this.load();
    if (!state) return { ok: false, error: "not_found" };
    await this.refreshExpiry(state);
    if (state.status !== "pending") return { ok: false, error: "not_pending" };
    state.status = "denied";
    state.deniedBy = by;
    state.deniedAt = Date.now();
    state.terminalAt = state.deniedAt;
    await this.save(state);
    await this.notifyWaiters();
    return { ok: true };
  }

  private async verifyPollToken(state: SessionState | null, pollToken: string): Promise<boolean> {
    if (!state) return false;
    const suppliedHash = await sha256Base64Url(pollToken);
    return constantTimeEqualStrings(suppliedHash, state.pollTokenHash);
  }

  private async buildPollResult(state: SessionState): Promise<PollResult> {
    await this.refreshExpiry(state);
    if (state.status === "pending") {
      return { status: 202, body: { status: "pending", expiresAt: state.pendingExpiresAt } };
    }
    if (state.status === "denied") return { status: 403, body: { status: "denied" } };
    if (state.status === "revoked") return { status: 410, body: { status: "revoked" } };
    if (state.status === "expired") return { status: 410, body: { status: "expired" } };
    if (state.status !== "approved") return { status: 410, body: { status: "expired" } };

    const now = Date.now();
    if (!state.deliveredAt && now >= state.deliveryExpiresAt) {
      state.status = "expired";
      state.deliveryExpired = true;
      state.terminalAt = now;
      state.grants = [];
      await this.save(state);
      return { status: 410, body: { status: "expired" } };
    }
    if (state.tokenHash || this.delivering) return { status: 410, body: { status: "delivered" } };

    const activeGrants = state.grants.filter((grant) => grant.expiresAt > now);
    if (activeGrants.length === 0) {
      state.status = "expired";
      state.terminalAt = now;
      state.grants = [];
      await this.save(state);
      return { status: 410, body: { status: "expired" } };
    }
    this.delivering = true;
    try {
      const secret = randomToken(32);
      const token = `vs_${state.requestId}.${secret}`;
      state.tokenHash = await sha256Base64Url(secret);
      state.deliveredAt = now;
      await this.save(state);
      return {
        status: 200,
        body: {
          status: "approved",
          token,
          expiresAt: Math.max(...activeGrants.map((grant) => grant.expiresAt)),
          connectionIds: activeGrants.map((grant) => grant.connectionId),
        },
      };
    } finally {
      this.delivering = false;
    }
  }

  private waitForChange(timeoutMs: number): Promise<void> {
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.longPollWaiters.delete(finish);
        resolve();
      };
      const timer = setTimeout(finish, timeoutMs);
      this.longPollWaiters.add(finish);
    });
  }

  private async notifyWaiters(): Promise<void> {
    // 1. Wake any connected Hibernatable WebSocket waiters first.
    const sockets = this.ctx.getWebSockets("waiter");
    if (sockets.length > 0) {
      const state = await this.load();
      if (state) {
        for (const ws of sockets) {
          try {
            const result = await this.buildPollResult(state);
            ws.send(JSON.stringify(result.body));
            ws.close(1000, String(result.body.status ?? "done"));
          } catch {
            try {
              ws.close(1011, "error");
            } catch {
              // ignore already-closed socket
            }
          }
        }
      }
    }
    // 2. Wake any active HTTP long-poll waiters.
    for (const wake of Array.from(this.longPollWaiters)) {
      wake();
    }
  }

  async poll(pollToken: string, waitSeconds = 0): Promise<PollResult> {
    const state = await this.load();
    if (!(await this.verifyPollToken(state, pollToken)) || !state) {
      return { status: 410, body: { status: "expired" } };
    }
    await this.refreshExpiry(state);
    if (state.status === "pending" && waitSeconds > 0 && this.longPollWaiters.size < MAX_WAITERS) {
      const clampedSeconds = Math.min(MAX_WAIT_SECONDS, Math.max(1, Math.floor(waitSeconds)));
      const remainingMs = Math.max(0, state.pendingExpiresAt - Date.now());
      const timeoutMs = Math.min(clampedSeconds * 1000, remainingMs);
      if (timeoutMs > 0) {
        await this.waitForChange(timeoutMs);
      }
    }
    const latest = await this.load();
    if (!latest) return { status: 410, body: { status: "expired" } };
    return this.buildPollResult(latest);
  }

  override async fetch(request: Request): Promise<Response> {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Upgrade Required", { status: 426 });
    }
    const authorization = request.headers.get("authorization") ?? "";
    const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(authorization.trim());
    if (!match) {
      return new Response(JSON.stringify({ error: "invalid_poll_token" }), {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    }
    const state = await this.load();
    if (!(await this.verifyPollToken(state, match[1]!)) || !state) {
      return new Response(JSON.stringify({ status: "expired" }), {
        status: 410,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    }
    await this.refreshExpiry(state);

    if (state.status === "pending" && this.ctx.getWebSockets("waiter").length >= MAX_WAITERS) {
      return new Response(JSON.stringify({ error: "too_many_waiters" }), {
        status: 429,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    if (state.status !== "pending") {
      const result = await this.buildPollResult(state);
      this.ctx.acceptWebSocket(server);
      try {
        server.send(JSON.stringify(result.body));
        server.close(1000, String(result.body.status ?? "done"));
      } catch {
        // ignore if peer closed immediately
      }
      return new Response(null, { status: 101, webSocket: client });
    }

    this.ctx.acceptWebSocket(server, ["waiter"]);
    try {
      server.send(JSON.stringify({ status: "pending", expiresAt: state.pendingExpiresAt }));
    } catch {
      // ignore if peer closed immediately
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    if (typeof message === "string" && message.trim().toLowerCase() === "ping") {
      try {
        ws.send("pong");
      } catch {
        // ignore
      }
    }
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // ignore
    }
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "error");
    } catch {
      // ignore
    }
  }

  async checkSession(secretHash: string): Promise<SessionCheck> {
    const state = await this.load();
    if (!state || !state.tokenHash || !state.approvedBy) {
      return { valid: false, reason: "invalid_session" };
    }
    // Verify the secret before revealing any session state to avoid an oracle
    // on pending/expired/revoked status for a known request id.
    if (!constantTimeEqualStrings(secretHash, state.tokenHash)) {
      return { valid: false, reason: "invalid_session" };
    }
    await this.refreshExpiry(state);
    if (state.status === "revoked") return { valid: false, reason: "session_revoked" };
    if (state.status === "expired") return { valid: false, reason: "session_expired" };
    if (state.status !== "approved") return { valid: false, reason: "invalid_session" };
    const now = Date.now();
    const activeGrants = state.grants.filter((grant) => grant.expiresAt > now);
    if (activeGrants.length === 0) {
      state.status = "expired";
      state.terminalAt = now;
      state.grants = [];
      await this.save(state);
      return { valid: false, reason: "session_expired" };
    }
    return { valid: true, reason: "ok", user: state.approvedBy, grants: activeGrants };
  }

  async revoke(actor: string): Promise<{ ok: true; status: SessionStatus }> {
    const state = await this.load();
    if (!state) return { ok: true, status: "expired" };
    if (state.status !== "revoked") {
      state.status = "revoked";
      state.revokedAt = Date.now();
      state.terminalAt = state.revokedAt;
      state.revokedBy = actor;
      state.grants = [];
      await this.save(state);
      await this.notifyWaiters();
    }
    return { ok: true, status: state.status };
  }

  async alarm(): Promise<void> {
    const state = await this.load();
    if (!state) return;
    const before = state.status;
    await this.refreshExpiry(state);
    if (isTerminal(state.status)) {
      if (!state.terminalAt) {
        state.terminalAt = Date.now();
        await this.save(state);
        return;
      }
      if (Date.now() >= state.terminalAt + CLEANUP_RETENTION_MS) {
        try {
          await this.env.DB.prepare("DELETE FROM sessions_index WHERE session_id = ?")
            .bind(state.requestId)
            .run();
        } catch {
          // Best effort; the Durable Object is still removed below.
        }
        await this.ctx.storage.deleteAll();
        this.state = null;
        return;
      }
    }
    if (before !== state.status) await this.save(state);
    else await this.scheduleAlarm(state);
  }

  private async refreshExpiry(state: SessionState): Promise<void> {
    const now = Date.now();
    if (state.status === "pending" && now >= state.pendingExpiresAt) {
      await this.expirePending(state);
      return;
    }
    if (state.status === "approved") {
      if (!state.deliveredAt && now >= state.deliveryExpiresAt) {
        state.status = "expired";
        state.terminalAt = now;
        state.deliveryExpired = true;
        state.grants = [];
        await this.save(state);
        return;
      }
      const active = state.grants.filter((grant) => grant.expiresAt > now);
      if (active.length !== state.grants.length) {
        state.grants = active;
        if (active.length === 0) {
          state.status = "expired";
          state.terminalAt = now;
          await this.save(state);
        } else {
          await this.save(state);
        }
      }
    }
  }

  private async expirePending(state: SessionState): Promise<void> {
    if (state.status === "pending") {
      state.status = "expired";
      state.terminalAt = Date.now();
      state.grants = [];
      await this.save(state);
      await this.notifyWaiters();
    }
  }
}
