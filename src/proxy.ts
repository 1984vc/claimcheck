import type { Env } from "./env";
import type { AuthorizeResult, ExecutePlan, SqlPlan } from "./shared/types";
import { jsonResponse } from "./http";
import { HOP_BY_HOP_RESPONSE_HEADERS, SECURITY_RESPONSE_HEADERS, sanitizeErrorMessage } from "./shared/headers";
import { CONNECTION_ID_RE, isSafeRequestHeaderForForwarding } from "./shared/validation";
import { splitRawRequestUrl } from "./shared/path";
import { parseProxyTarget, authorizeRequest } from "./vault/service";
import {
  executeSqlQueries,
  SqlExecutionError,
  SqlRequestError,
  SqlUpstreamError,
} from "./sql";

const SESSION_HEADER = "X-Vault-Session";

function extractSessionToken(request: Request): string {
  const direct = request.headers.get(SESSION_HEADER)?.trim();
  if (direct) return direct;
  const auth = request.headers.get("authorization")?.trim() ?? "";
  const match = /^Bearer\s+(vs_[^\s]+)$/i.exec(auth);
  return match?.[1] ?? "";
}

function cloudflareAssetUploadJwt(request: Request, plan: ExecutePlan): string | null {
  try {
    const target = new URL(plan.url);
    if (target.hostname !== "api.cloudflare.com") return null;
    if (!/^\/client\/v4\/accounts\/[^/]+\/workers\/assets\/upload$/.test(target.pathname)) return null;
  } catch {
    return null;
  }
  const auth = request.headers.get("authorization")?.trim() ?? "";
  const match = /^Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(auth);
  return match ? `Bearer ${match[1]}` : null;
}

function proxyDenied(reason: string, status = 403): Response {
  return jsonResponse({ error: "denied", reason }, status, SECURITY_RESPONSE_HEADERS);
}

async function obtainPlan(env: Env, input: {
  sessionToken: string;
  connection: string;
  method: string;
  rawPath: string;
  rawQuery: string;
  mode?: "http" | "sql";
}): Promise<AuthorizeResult> {
  const role = env.VAULT_ROLE ?? "combined";
  if (role === "proxy") {
    if (!env.VAULT) return { allow: false, reason: "vault_unavailable" };
    try {
      return await env.VAULT.authorize(input);
    } catch {
      return { allow: false, reason: "vault_unavailable" };
    }
  }
  return authorizeRequest(env, input);
}

function filterResponseHeaders(upstream: Response): Headers {
  const headers = new Headers();
  for (const [name, value] of upstream.headers) {
    const lower = name.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(lower)) continue;
    if (lower.startsWith("access-control-")) continue;
    if (lower === "content-encoding" || lower === "content-length") continue;
    if (lower === "strict-transport-security") continue;
    headers.append(name, value);
  }
  for (const [name, value] of Object.entries(SECURITY_RESPONSE_HEADERS)) headers.set(name, value);
  return headers;
}

async function readBoundedBody(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("request body too large");
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function executePlan(request: Request, plan: ExecutePlan): Promise<Response> {
  const headers = new Headers();
  const injectedNames = new Set<string>();
  const uploadJwt = cloudflareAssetUploadJwt(request, plan);
  for (const [name, value] of Object.entries(plan.headers)) {
    if (uploadJwt && name.toLowerCase() === "authorization") {
      headers.set("Authorization", uploadJwt);
      injectedNames.add("authorization");
      continue;
    }
    headers.set(name, value);
    injectedNames.add(name.toLowerCase());
  }
  const allowed = new Set(plan.allowedRequestHeaders.map((name) => name.toLowerCase()));
  for (const [name, value] of request.headers) {
    const lower = name.toLowerCase();
    if (lower === "authorization" || lower === "cookie" || lower.startsWith("x-vault-")) continue;
    if (injectedNames.has(lower)) continue;
    if (!isSafeRequestHeaderForForwarding(name)) continue;
    if (!allowed.has(lower)) continue;
    headers.append(name, value);
  }

  let body: Uint8Array | undefined;
  const methodAllowsBody = !["GET", "HEAD"].includes(plan.method);
  if (methodAllowsBody) {
    const declared = Number(request.headers.get("content-length") ?? "0");
    if (declared > plan.maxBodyBytes) return proxyDenied("request_body_too_large", 413);
    const buffer = await readBoundedBody(request, plan.maxBodyBytes);
    if (buffer === null) return proxyDenied("request_body_too_large", 413);
    if (buffer.byteLength > 0) body = buffer;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), plan.timeoutMs);
  let upstream: Response;
  try {
    upstream = await fetch(plan.url, {
      method: plan.method,
      headers,
      body: body && plan.method !== "GET" && plan.method !== "HEAD" ? (body.buffer as ArrayBuffer) : undefined,
      redirect: "manual",
      signal: controller.signal,
    });
  } catch (error) {
    clearTimeout(timer);
    throw error;
  }

  if (!upstream.body) {
    clearTimeout(timer);
    return new Response(null, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: filterResponseHeaders(upstream),
    });
  }

  // Keep the timeout armed while the response body streams. On abort the
  // upstream reader rejects and the caller sees a truncated/error response.
  const reader = upstream.body.getReader();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          clearTimeout(timer);
          controller.close();
          return;
        }
        controller.enqueue(value);
      } catch (error) {
        clearTimeout(timer);
        controller.error(error);
      }
    },
    async cancel(reason) {
      clearTimeout(timer);
      await reader.cancel(reason);
    },
  });
  return new Response(stream, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: filterResponseHeaders(upstream),
  });
}

function parseSqlTarget(requestUrl: string): { connection: string } | null {
  let split: { rawPath: string; rawQuery: string };
  try {
    split = splitRawRequestUrl(requestUrl);
  } catch {
    return null;
  }
  if (split.rawQuery !== "") return null;
  const prefix = "/v1/sql/";
  if (!split.rawPath.startsWith(prefix)) return null;
  const rest = split.rawPath.slice(prefix.length);
  const slash = rest.indexOf("/");
  const connection = slash < 0 ? rest : rest.slice(0, slash);
  if (!CONNECTION_ID_RE.test(connection)) return null;
  if (slash >= 0) {
    const suffix = rest.slice(slash);
    if (suffix !== "/query" && suffix !== "/query/") return null;
  }
  return { connection };
}

async function handleSqlRequest(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  if (method !== "POST") {
    console.log("[sql] denied", { method, path: url.pathname, reason: "method_not_allowed" });
    return proxyDenied("method_not_allowed", 405);
  }
  const sessionToken = extractSessionToken(request);
  if (!sessionToken) {
    console.log("[sql] denied", { path: url.pathname, reason: "missing_session" });
    return proxyDenied("missing_session", 401);
  }
  if (sessionToken.length > 256) {
    console.log("[sql] denied", { path: url.pathname, reason: "invalid_session" });
    return proxyDenied("invalid_session", 401);
  }
  const target = parseSqlTarget(request.url);
  if (!target) {
    console.log("[sql] denied", { method, path: url.pathname, reason: "invalid_target" });
    return proxyDenied("invalid_target", 400);
  }

  const result = await obtainPlan(env, {
    sessionToken,
    connection: target.connection,
    method: "POST",
    rawPath: "/query",
    rawQuery: "",
    mode: "sql",
  });
  if (!result.allow) {
    console.log("[sql] denied", { connection: target.connection, reason: result.reason });
    return proxyDenied(result.reason);
  }
  if (result.plan.kind !== "postgres") {
    console.log("[sql] denied", { connection: target.connection, reason: "kind_mismatch" });
    return proxyDenied("kind_mismatch");
  }
  const plan: SqlPlan = result.plan;
  const bodyBuffer = await readBoundedBody(request, plan.maxBodyBytes);
  if (bodyBuffer === null) {
    console.log("[sql] denied", { connection: target.connection, reason: "request_body_too_large" });
    return proxyDenied("request_body_too_large", 413);
  }
  let bodyText: string;
  try {
    bodyText = new TextDecoder("utf-8", { fatal: true }).decode(bodyBuffer);
  } catch {
    return jsonResponse({ error: "invalid_json" }, 400, SECURITY_RESPONSE_HEADERS);
  }

  const started = Date.now();
  try {
    const response = await executeSqlQueries(plan, bodyText);
    console.log("[sql] executed", {
      connection: target.connection,
      statements: response.results.length,
      durationMs: Date.now() - started,
    });
    return jsonResponse(response, 200, SECURITY_RESPONSE_HEADERS);
  } catch (error) {
    if (error instanceof SqlRequestError) {
      console.log("[sql] rejected", {
        connection: target.connection,
        reason: error.code,
        durationMs: Date.now() - started,
      });
      return jsonResponse({ error: error.code, message: error.message }, error.status, SECURITY_RESPONSE_HEADERS);
    }
    if (error instanceof SqlExecutionError) {
      console.log("[sql] sql_error", {
        connection: target.connection,
        code: error.pgCode ?? "unknown",
        durationMs: Date.now() - started,
      });
      return jsonResponse(
        { error: "sql_error", message: error.message, code: error.pgCode },
        400,
        SECURITY_RESPONSE_HEADERS,
      );
    }
    if (error instanceof SqlUpstreamError) {
      console.log("[sql] upstream_unavailable", {
        connection: target.connection,
        durationMs: Date.now() - started,
        host: plan.host,
        port: plan.port,
        sslMode: plan.sslMode,
        error: error.message,
      });
      return jsonResponse({ error: "upstream_unavailable" }, 502, SECURITY_RESPONSE_HEADERS);
    }
    throw error;
  }
}

/**
 * The data-plane handler. It has no decryption key and no database access on
 * its own; it asks the vault for one execution plan per request, executes it,
 * and discards it. No redirects are followed and no retries are performed.
 */
export async function handleProxyRequest(request: Request, env: Env): Promise<Response> {
  try {
    const url = new URL(request.url);
    const guideUrl = (env.VAULT_PUBLIC_URL?.trim() || url.origin).replace(/\/+$/, "");
    if (url.pathname === "/health" && request.method === "GET") {
      return jsonResponse(
        {
          ok: true,
          service: "claimcheck",
          role: env.VAULT_ROLE ?? "combined",
          agentGuide: `${guideUrl}/`,
          llmsTxt: `${guideUrl}/llms.txt`,
        },
        200,
        SECURITY_RESPONSE_HEADERS,
      );
    }
    if ((url.pathname === "/" || url.pathname === "/llms.txt") && request.method === "GET") {
      return new Response(
        `CLAIMCHECK RELAY — DATA PLANE FOR CLAIMCHECK

This relay injects a credential into upstream requests. It does NOT issue credentials.
First read the full agent guide at:
  ${guideUrl}/
  ${guideUrl}/llms.txt

Then get a short-lived session token from the approval flow and call:
  curl -sS -H "X-Vault-Session: <SESSION_TOKEN>" ${url.origin}/v1/http/<CONNECTION_ID>/<path>

Never print or log the session token.
`,
        {
          status: 200,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
            "Referrer-Policy": "no-referrer",
          },
        },
      );
    }

    if (url.pathname.startsWith("/v1/sql/")) {
      return await handleSqlRequest(request, env);
    }

    if (url.pathname.startsWith("/v1/pg/")) {
      return jsonResponse(
        {
          error: "tunnel_unsupported_on_worker",
          message: "Postgres wire tunnels require the standalone Node relay",
        },
        501,
        SECURITY_RESPONSE_HEADERS,
      );
    }

    const sessionToken = extractSessionToken(request);
    if (!sessionToken) {
      console.log("[proxy] denied", { method: request.method, path: url.pathname, reason: "missing_session" });
      return proxyDenied("missing_session", 401);
    }
    if (sessionToken.length > 256) {
      console.log("[proxy] denied", { method: request.method, path: url.pathname, reason: "invalid_session" });
      return proxyDenied("invalid_session", 401);
    }

    const target = parseProxyTarget(request.url);
    if (!target) {
      console.log("[proxy] denied", { method: request.method, path: url.pathname, reason: "invalid_target" });
      return proxyDenied("invalid_target", 400);
    }
    const method = request.method.toUpperCase();
    if (method === "CONNECT" || method === "TRACE") {
      console.log("[proxy] denied", {
        method,
        connection: target.connection,
        path: target.rawPath,
        reason: "method_not_allowed",
      });
      return proxyDenied("method_not_allowed", 405);
    }

    const result = await obtainPlan(env, {
      sessionToken,
      connection: target.connection,
      method,
      rawPath: target.rawPath,
      rawQuery: target.rawQuery,
    });
    if (!result.allow) {
      console.log("[proxy] denied", {
        method,
        connection: target.connection,
        path: target.rawPath,
        reason: result.reason,
      });
      return proxyDenied(result.reason);
    }
    if (result.plan.kind !== "http") {
      console.log("[proxy] denied", {
        method,
        connection: target.connection,
        path: target.rawPath,
        reason: "kind_mismatch",
      });
      return proxyDenied("kind_mismatch");
    }

    console.log("[proxy] allowed", {
      method,
      connection: target.connection,
      path: target.rawPath,
    });
    return await executePlan(request, result.plan);
  } catch (error) {
    console.error("[proxy] request failed", {
      error: sanitizeErrorMessage(error),
    });
    return jsonResponse({ error: "upstream_unavailable" }, 502, SECURITY_RESPONSE_HEADERS);
  }
}
