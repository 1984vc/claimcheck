import http from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { Env } from "../env";
import { sanitizeErrorMessage } from "../shared/headers";
import { handleProxyRequest } from "../proxy";
import { HttpVaultRpc } from "./vault-client";
import { createPgTunnelController, type PgTunnelController, type PgTunnelOptions } from "./pg-tunnel";

function envString(name: string): string {
  return (process.env[name] ?? "").trim();
}

function envInt(name: string): number | undefined {
  const raw = envString(name);
  if (!raw) return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) return undefined;
  return Math.floor(value);
}

function requestUrl(req: http.IncomingMessage, fallbackHost: string): string {
  const forwardedProto = req.headers["x-forwarded-proto"]?.toString().split(",")[0]?.trim().toLowerCase();
  const proto = forwardedProto === "https" ? "https" : "http";
  const host = req.headers.host?.trim() || fallbackHost;
  return new URL(req.url || "/", `${proto}://${host}`).toString();
}

function requestHeaders(req: http.IncomingMessage): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item);
    } else {
      headers.append(name, value);
    }
  }
  return headers;
}

function toRequest(req: http.IncomingMessage, url: string): Request {
  const method = (req.method ?? "GET").toUpperCase();
  const headers = requestHeaders(req);
  const init: RequestInit & { duplex?: "half" } = { method, headers };
  if (method !== "GET" && method !== "HEAD") {
    init.body = Readable.toWeb(req) as unknown as BodyInit;
    init.duplex = "half";
  }
  return new Request(url, init);
}

async function sendResponse(res: http.ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status;
  if (response.statusText) res.statusMessage = response.statusText;
  response.headers.forEach((value, name) => {
    res.setHeader(name, value);
  });
  if (!response.body) {
    res.end();
    return;
  }
  await pipeline(Readable.fromWeb(response.body as unknown as Parameters<typeof Readable.fromWeb>[0]), res);
}

export interface RelayServer extends http.Server {
  pgTunnel: PgTunnelController;
}

export function createRelayServer(options: {
  vaultUrl: string;
  relayToken: string;
  port: number;
  host?: string;
  tunnel?: Omit<Partial<PgTunnelOptions>, "vault">;
}): RelayServer {
  const vault = new HttpVaultRpc(options.vaultUrl, options.relayToken);
  const env = {
    VAULT_ROLE: "proxy",
    VAULT_PUBLIC_URL: options.vaultUrl,
    VAULT: vault,
  } as unknown as Env;
  const fallbackHost = `127.0.0.1:${options.port}`;
  const pgTunnel = createPgTunnelController({ ...options.tunnel, vault });

  const server = http.createServer((req, res) => {
    void (async () => {
      try {
        const url = requestUrl(req, fallbackHost);
        const request = toRequest(req, url);
        const response = await handleProxyRequest(request, env);
        await sendResponse(res, response);
      } catch (error) {
        console.error("[relay] request failed", { error: sanitizeErrorMessage(error) });
        if (!res.headersSent) {
          res.statusCode = 502;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.setHeader("Cache-Control", "no-store");
          res.end(JSON.stringify({ error: "relay_error" }));
        } else {
          res.destroy();
        }
      }
    })();
  });

  server.on("upgrade", (req, socket, head) => {
    pgTunnel.handleUpgrade(req, socket, head);
  });

  return Object.assign(server, { pgTunnel });
}

function main(): void {
  const vaultUrl = envString("VAULT_URL").replace(/\/+$/, "");
  const relayToken = envString("VAULT_RELAY_TOKEN");
  const port = Number(envString("PORT") || "8080");
  const host = envString("HOST") || "0.0.0.0";
  if (!vaultUrl) {
    console.error("VAULT_URL is required (for example https://grant.example.com)");
    process.exit(1);
  }
  if (!relayToken) {
    console.error("VAULT_RELAY_TOKEN is required");
    process.exit(1);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error("PORT must be an integer between 1 and 65535");
    process.exit(1);
  }

  const server = createRelayServer({
    vaultUrl,
    relayToken,
    port,
    host,
    tunnel: {
      recheckIntervalMs: envInt("PG_TUNNEL_RECHECK_MS"),
      idleTimeoutMs: envInt("PG_TUNNEL_IDLE_MS"),
      pingIntervalMs: envInt("PG_TUNNEL_PING_MS"),
      pongTimeoutMs: envInt("PG_TUNNEL_PONG_MS"),
      handshakeTimeoutMs: envInt("PG_TUNNEL_HANDSHAKE_MS"),
    },
  });
  server.listen(port, host, () => {
    console.log(`[relay] listening on ${host}:${port}; vault=${vaultUrl}`);
  });
  const shutdown = () => {
    server.pgTunnel.closeAll();
    server.close(() => process.exit(0));
    const fallback = setTimeout(() => process.exit(0), 2000);
    fallback.unref();
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}

main();
