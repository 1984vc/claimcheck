import type http from "node:http";
import type net from "node:net";
import type tls from "node:tls";
import type { Duplex } from "node:stream";
import { WebSocketServer, WebSocket, type RawData } from "ws";
import type { AuthorizeInput, AuthorizeResult, SqlPlan } from "../shared/types";
import { CONNECTION_ID_RE } from "../shared/validation";
import { sanitizeErrorMessage } from "../shared/headers";
import type { HttpVaultRpc } from "./vault-client";
import {
  PgWireError,
  buildPgErrorResponse,
  buildTerminateMessage,
  connectUpstreamAndAuthenticate,
  parseClientStartup,
  sendCancelRequest,
} from "./pg-wire";

const MAX_STARTUP_BYTES = 16 * 1024;
const WS_MAX_PAYLOAD = 16 * 1024 * 1024;

export interface PgTunnelOptions {
  vault: Pick<HttpVaultRpc, "authorize">;
  recheckIntervalMs?: number;
  idleTimeoutMs?: number;
  pingIntervalMs?: number;
  pongTimeoutMs?: number;
  handshakeTimeoutMs?: number;
  authTimeoutMs?: number;
  log?: (level: "info" | "warn" | "error", message: string, fields: Record<string, unknown>) => void;
}

export interface PgTunnelController {
  handleUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): void;
  closeAll(): void;
  size(): number;
}

type InboxItem =
  | { kind: "binary"; data: Buffer }
  | { kind: "text"; text: string }
  | { kind: "close"; code: number };

function rawDataToBuffer(data: RawData): Buffer {
  if (Array.isArray(data)) return Buffer.concat(data);
  if (Buffer.isBuffer(data)) return Buffer.from(data);
  return Buffer.from(data as unknown as ArrayBuffer);
}

function parsePgTunnelPath(rawUrl: string | undefined): string | null {
  if (!rawUrl) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl, "http://relay.local");
  } catch {
    return null;
  }
  if (parsed.search !== "") return null;
  const prefix = "/v1/pg/";
  if (!parsed.pathname.startsWith(prefix)) return null;
  const rest = parsed.pathname.slice(prefix.length);
  if (!rest || rest.includes("/")) return null;
  let connection: string;
  try {
    connection = decodeURIComponent(rest);
  } catch {
    return null;
  }
  return CONNECTION_ID_RE.test(connection) ? connection : null;
}

class WsInbox {
  private items: InboxItem[] = [];
  private waiter: (() => void) | null = null;
  private detached = false;

  constructor(private readonly ws: WebSocket) {
    ws.on("message", this.onMessage);
    ws.on("close", this.onClose);
    ws.on("error", this.onError);
  }

  private onMessage = (data: RawData, isBinary: boolean): void => {
    const buf = rawDataToBuffer(data);
    this.push(isBinary ? { kind: "binary", data: buf } : { kind: "text", text: buf.toString("utf8") });
  };

  private onClose = (code: number): void => {
    this.push({ kind: "close", code });
  };

  private onError = (): void => {};

  private push(item: InboxItem): void {
    this.items.push(item);
    const waiter = this.waiter;
    this.waiter = null;
    waiter?.();
  }

  async next(timeoutMs: number): Promise<InboxItem | null> {
    if (this.items.length === 0) {
      await new Promise<void>((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (this.waiter === finish) this.waiter = null;
          resolve();
        };
        const timer = setTimeout(finish, Math.max(1, timeoutMs));
        this.waiter = finish;
      });
    }
    return this.items.shift() ?? null;
  }

  detach(): InboxItem[] {
    if (this.detached) return [];
    this.detached = true;
    this.ws.off("message", this.onMessage);
    this.ws.off("close", this.onClose);
    this.ws.off("error", this.onError);
    const rest = this.items;
    this.items = [];
    return rest;
  }
}

export function createPgTunnelController(options: PgTunnelOptions): PgTunnelController {
  const recheckIntervalMs = options.recheckIntervalMs ?? 30_000;
  const idleTimeoutMs = options.idleTimeoutMs ?? 15 * 60 * 1000;
  const pingIntervalMs = options.pingIntervalMs ?? 25_000;
  const pongTimeoutMs = options.pongTimeoutMs ?? 15_000;
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? 12_000;
  const authTimeoutMs = options.authTimeoutMs ?? 5_000;
  const log = options.log ?? ((level, message, fields) => {
    const sink = level === "info" ? console.log : console.error;
    sink(message, fields);
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: WS_MAX_PAYLOAD, perMessageDeflate: false });
  const active = new Set<{ close(): void }>();

  function handleConnection(ws: WebSocket, req: http.IncomingMessage, connection: string): void {
    let closed = false;
    let opened = false;
    let openedAt = Date.now();
    let bytesIn = 0;
    let bytesOut = 0;
    let upstream: net.Socket | tls.TLSSocket | null = null;
    let idleTimer: ReturnType<typeof setTimeout> | null = null;
    let expiryTimer: ReturnType<typeof setTimeout> | null = null;
    let recheckTimer: ReturnType<typeof setInterval> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let pongTimer: ReturnType<typeof setTimeout> | null = null;

    type FinishOptions = {
      wsCode?: number;
      fatal?: { code: string; message: string };
      textError?: string;
      sendTerminate?: boolean;
    };

    const clearTimers = () => {
      if (idleTimer) clearTimeout(idleTimer);
      if (expiryTimer) clearTimeout(expiryTimer);
      if (recheckTimer) clearInterval(recheckTimer);
      if (pingTimer) clearInterval(pingTimer);
      if (pongTimer) clearTimeout(pongTimer);
      idleTimer = null;
      expiryTimer = null;
      recheckTimer = null;
      pingTimer = null;
      pongTimer = null;
    };

    const finish = (reason: string, opts: FinishOptions = {}): void => {
      if (closed) return;
      closed = true;
      clearTimers();
      active.delete(handle);

      const sock = upstream;
      if (sock) {
        if (opts.sendTerminate && !sock.destroyed && sock.writable) {
          try {
            sock.write(buildTerminateMessage());
          } catch {
            // best effort
          }
        }
        sock.destroy();
      }

      if (opened) {
        log("info", "[pg-tunnel] closed", {
          connection,
          durationMs: Date.now() - openedAt,
          bytesIn,
          bytesOut,
          reason,
        });
      } else {
        log("info", "[pg-tunnel] rejected", { connection, reason });
      }

      const closeWs = () => {
        try {
          if (ws.readyState === WebSocket.OPEN) {
            ws.close(opts.wsCode ?? 1000, reason.slice(0, 120));
          } else if (ws.readyState !== WebSocket.CLOSED) {
            ws.terminate();
          }
        } catch {
          // best effort
        }
      };

      if (ws.readyState === WebSocket.OPEN) {
        if (opts.fatal) {
          ws.send(buildPgErrorResponse("FATAL", opts.fatal.code, opts.fatal.message), { binary: true }, () => {
            closeWs();
          });
          const fallback = setTimeout(() => {
            try {
              ws.terminate();
            } catch {
              // ignore
            }
          }, 1000);
          fallback.unref?.();
          return;
        }
        if (opts.textError) {
          ws.send(JSON.stringify({ type: "error", reason: opts.textError }), () => closeWs());
          const fallback = setTimeout(() => {
            try {
              ws.terminate();
            } catch {
              // ignore
            }
          }, 1000);
          fallback.unref?.();
          return;
        }
      }
      closeWs();
    };

    const handle = {
      close: () => finish("relay_shutting_down", { wsCode: 1001, sendTerminate: true }),
    };
    active.add(handle);

    const authHeader = (req.headers["x-vault-session"]?.toString() ?? "").trim();
    const inbox = new WsInbox(ws);

    void (async () => {
      let token = authHeader;
      if (!token) {
        const first = await inbox.next(authTimeoutMs);
        if (!first) {
          finish("auth_timeout", { wsCode: 4401, textError: "auth_timeout" });
          return;
        }
        if (first.kind !== "text") {
          finish("auth_required", { wsCode: 4401, textError: "auth_required" });
          return;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(first.text);
        } catch {
          finish("invalid_auth_frame", { wsCode: 4400, textError: "invalid_auth_frame" });
          return;
        }
        if (
          !parsed ||
          typeof parsed !== "object" ||
          (parsed as { type?: unknown }).type !== "auth" ||
          typeof (parsed as { sessionToken?: unknown }).sessionToken !== "string"
        ) {
          finish("invalid_auth_frame", { wsCode: 4400, textError: "invalid_auth_frame" });
          return;
        }
        token = (parsed as { sessionToken: string }).sessionToken.trim();
      }
      if (!token || token.length > 256) {
        finish("invalid_session", { wsCode: 4401, textError: "invalid_session" });
        return;
      }

      const authInput: AuthorizeInput = {
        sessionToken: token,
        connection,
        method: "POST",
        rawPath: "/tunnel",
        rawQuery: "",
        mode: "tunnel",
      };

      let result: AuthorizeResult;
      try {
        result = await options.vault.authorize(authInput);
      } catch {
        finish("vault_unavailable", { wsCode: 1011, textError: "vault_unavailable" });
        return;
      }
      if (!result.allow) {
        finish(result.reason, { wsCode: 4403, textError: result.reason });
        return;
      }
      if (result.plan.kind !== "postgres") {
        finish("kind_mismatch", { wsCode: 4403, textError: "kind_mismatch" });
        return;
      }
      const plan: SqlPlan = result.plan;

      if (ws.readyState !== WebSocket.OPEN) {
        finish("client_closed", {});
        return;
      }
      ws.send(JSON.stringify({ type: "ready", connection, expiresAt: plan.expiresAt ?? null }));

      // Read the client PostgreSQL startup frame.
      let startupBuffer = Buffer.alloc(0);
      let startupParams: Record<string, string> | null = null;
      const startupDeadline = Date.now() + handshakeTimeoutMs;
      while (startupParams === null) {
        const remaining = startupDeadline - Date.now();
        if (remaining <= 0) {
          finish("handshake_timeout", {
            wsCode: 4408,
            fatal: { code: "08006", message: "Claimcheck tunnel handshake timed out" },
          });
          return;
        }
        const item = await inbox.next(remaining);
        if (!item) {
          finish("handshake_timeout", {
            wsCode: 4408,
            fatal: { code: "08006", message: "Claimcheck tunnel handshake timed out" },
          });
          return;
        }
        if (item.kind === "close") {
          finish("client_closed", {});
          return;
        }
        if (item.kind === "text") {
          finish("unexpected_text_frame", {
            wsCode: 4400,
            fatal: { code: "08P01", message: "expected PostgreSQL startup bytes" },
          });
          return;
        }
        bytesIn += item.data.length;
        startupBuffer = startupBuffer.length ? Buffer.concat([startupBuffer, item.data]) : item.data;
        if (startupBuffer.length > MAX_STARTUP_BYTES) {
          finish("startup_too_large", {
            wsCode: 4400,
            fatal: { code: "08P01", message: "PostgreSQL startup packet is too large" },
          });
          return;
        }
        let parsed;
        try {
          parsed = parseClientStartup(startupBuffer);
        } catch (error) {
          const wireError =
            error instanceof PgWireError
              ? error
              : new PgWireError("invalid_startup", sanitizeErrorMessage(error, [plan.password]));
          finish(wireError.code, {
            wsCode: 4400,
            fatal: { code: "08P01", message: wireError.message },
          });
          return;
        }
        if (!parsed) continue;
        startupBuffer = startupBuffer.subarray(parsed.consumed);
        if (parsed.kind === "ssl") {
          // Local TLS is expected to terminate in the CLI; decline raw SSL
          // negotiation over WSS and keep reading the actual startup frame.
          if (ws.readyState === WebSocket.OPEN) ws.send(Buffer.from("N"), { binary: true });
          continue;
        }
        if (parsed.kind === "cancel") {
          try {
            await sendCancelRequest(plan, parsed.raw, 5000);
          } catch {
            // Cancel requests are best-effort.
          }
          finish("cancel_requested", { wsCode: 1000 });
          return;
        }
        startupParams = parsed.params;
      }

      if (ws.readyState !== WebSocket.OPEN) {
        finish("client_closed", {});
        return;
      }

      try {
        const openedUpstream = await connectUpstreamAndAuthenticate(plan, startupParams, {
          timeoutMs: handshakeTimeoutMs,
        });
        upstream = openedUpstream.socket;

        if (closed || ws.readyState !== WebSocket.OPEN) {
          finish("client_closed", {});
          return;
        }

        const pending: Buffer[] = [];
        if (startupBuffer.length > 0) pending.push(startupBuffer);
        for (const item of inbox.detach()) {
          if (item.kind === "binary") {
            bytesIn += item.data.length;
            if (item.data.length > 0) pending.push(item.data);
          } else if (item.kind === "close") {
            finish("client_closed", {});
            return;
          } else {
            finish("unexpected_text_frame", {
              wsCode: 4400,
              sendTerminate: true,
              fatal: { code: "08P01", message: "expected PostgreSQL protocol bytes" },
            });
            return;
          }
        }

        opened = true;
        openedAt = Date.now();
        log("info", "[pg-tunnel] opened", {
          connection,
          expiresAt: plan.expiresAt ?? null,
        });

        bytesOut += openedUpstream.serverBytes.length;
        ws.send(openedUpstream.serverBytes, { binary: true });
        const sock = openedUpstream.socket;
        for (const chunk of pending) {
          if (chunk.length > 0) sock.write(chunk);
        }

        let pausedForWs = false;
        const resetIdle = () => {
          if (idleTimeoutMs <= 0) return;
          if (idleTimer) clearTimeout(idleTimer);
          idleTimer = setTimeout(() => {
            finish("idle_timeout", {
              wsCode: 4408,
              sendTerminate: true,
              fatal: { code: "08006", message: "Claimcheck tunnel idle timeout" },
            });
          }, idleTimeoutMs);
        };

        ws.on("message", (data: RawData, isBinary: boolean) => {
          if (closed) return;
          if (!isBinary) {
            finish("protocol_error", {
              wsCode: 4400,
              sendTerminate: true,
              fatal: { code: "08P01", message: "expected PostgreSQL protocol bytes" },
            });
            return;
          }
          const chunk = rawDataToBuffer(data);
          if (chunk.length === 0) return;
          bytesIn += chunk.length;
          resetIdle();
          if (!sock.write(chunk)) ws.pause();
        });

        ws.on("close", () => {
          finish("client_closed", { sendTerminate: true });
        });
        ws.on("error", () => {
          finish("client_error", { sendTerminate: true });
        });
        ws.on("pong", () => {
          if (pongTimer) {
            clearTimeout(pongTimer);
            pongTimer = null;
          }
        });

        sock.on("drain", () => {
          if (!closed) ws.resume();
        });
        sock.on("data", (chunk: Buffer) => {
          if (closed) return;
          bytesOut += chunk.length;
          resetIdle();
          if (ws.readyState !== WebSocket.OPEN) return;
          ws.send(chunk, { binary: true }, (error) => {
            if (error) {
              finish("client_send_failed", { sendTerminate: true });
              return;
            }
            if (pausedForWs && ws.bufferedAmount < 1_048_576 && !closed) {
              pausedForWs = false;
              sock.resume();
            }
          });
          if (ws.bufferedAmount > 4 * 1024 * 1024 && !pausedForWs) {
            pausedForWs = true;
            sock.pause();
          }
        });
        sock.on("close", () => {
          finish("upstream_closed", { wsCode: 1011 });
        });
        sock.on("error", (error: Error) => {
          log("error", "[pg-tunnel] upstream error", {
            connection,
            error: sanitizeErrorMessage(error, [plan.password]),
          });
          finish("upstream_error", { wsCode: 1011 });
        });
        sock.resume();

        if (typeof plan.expiresAt === "number" && Number.isFinite(plan.expiresAt)) {
          const expiresAt = plan.expiresAt;
          const armExpiry = () => {
            if (closed) return;
            const remaining = expiresAt - Date.now();
            if (remaining <= 0) {
              finish("grant_expired", {
                wsCode: 4408,
                sendTerminate: true,
                fatal: { code: "28000", message: "Claimcheck grant expired" },
              });
              return;
            }
            expiryTimer = setTimeout(armExpiry, Math.min(remaining, 2_147_483_647));
            expiryTimer.unref?.();
          };
          armExpiry();
        }

        let checking = false;
        let consecutiveFailures = 0;
        recheckTimer = setInterval(() => {
          if (closed || checking) return;
          checking = true;
          options.vault
            .authorize(authInput)
            .then((recheck) => {
              if (closed) return;
              if (!recheck.allow || recheck.plan.kind !== "postgres") {
                finish("session_revoked", {
                  wsCode: 4403,
                  sendTerminate: true,
                  fatal: { code: "28000", message: "Claimcheck session is no longer valid" },
                });
                return;
              }
              consecutiveFailures = 0;
            })
            .catch(() => {
              if (closed) return;
              consecutiveFailures += 1;
              if (consecutiveFailures >= 2) {
                finish("vault_unavailable", {
                  wsCode: 1011,
                  sendTerminate: true,
                  fatal: { code: "08006", message: "Claimcheck vault unavailable" },
                });
              }
            })
            .finally(() => {
              checking = false;
            });
        }, recheckIntervalMs);
        recheckTimer.unref?.();

        if (pingIntervalMs > 0) {
          pingTimer = setInterval(() => {
            if (closed) return;
            if (pongTimer) {
              finish("keepalive_timeout", { wsCode: 4408, sendTerminate: true });
              return;
            }
            try {
              ws.ping();
            } catch {
              finish("keepalive_failed", { wsCode: 1011, sendTerminate: true });
              return;
            }
            pongTimer = setTimeout(() => {
              finish("keepalive_timeout", { wsCode: 4408, sendTerminate: true });
            }, pongTimeoutMs);
            pongTimer.unref?.();
          }, pingIntervalMs);
          pingTimer.unref?.();
        }

        resetIdle();
      } catch (error) {
        const wireError =
          error instanceof PgWireError
            ? error
            : new PgWireError("upstream_error", sanitizeErrorMessage(error, [plan.password]));
        log("error", "[pg-tunnel] upstream handshake failed", {
          connection,
          code: wireError.code,
          error: sanitizeErrorMessage(wireError.message, [plan.password]),
        });
        finish(wireError.code, {
          wsCode: 1011,
          fatal: {
            code: wireError.code === "upstream_auth_failed" ? "28000" : "08006",
            message: wireError.message,
          },
        });
      }
    })();
  }

  return {
    handleUpgrade(req, socket, head) {
      const connection = parsePgTunnelPath(req.url);
      if ((req.method ?? "").toUpperCase() !== "GET" || !connection) {
        socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        handleConnection(ws, req, connection);
      });
    },
    closeAll() {
      for (const handle of [...active]) handle.close();
      active.clear();
      wss.close();
    },
    size() {
      return active.size;
    },
  };
}
