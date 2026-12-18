import { constantTimeEqualStrings, randomToken } from "./shared/encoding";
import type { Identity } from "./shared/types";

export const HTML_HEADERS: Record<string, string> = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  // `same-origin` (not `no-referrer`): Chromium turns form POST Origin into
  // `null` under no-referrer, which would defeat the Origin check that backs
  // CSRF protection. Cross-origin destinations still receive no referrer.
  "Referrer-Policy": "same-origin",
  "X-Frame-Options": "DENY",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

export const JSON_HEADERS: Record<string, string> = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
};

/**
 * Reads a request body as UTF-8 text without buffering more than `maxBytes`
 * in Worker memory. Returns null when the declared or actual body is too large.
 */
export async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const declaredHeader = request.headers.get("content-length");
  if (declaredHeader !== null) {
    const declared = Number(declaredHeader);
    if (Number.isFinite(declared) && declared > maxBytes) return null;
  }
  if (!request.body) return "";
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
  return new TextDecoder().decode(out);
}

export function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders },
  });
}

export function htmlResponse(body: string, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { ...HTML_HEADERS, ...extraHeaders } });
}

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function parseCookies(request: Request): Map<string, string> {
  const out = new Map<string, string>();
  const header = request.headers.get("cookie");
  if (!header) return out;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) out.set(name, value);
  }
  return out;
}

function csrfCookieName(url: URL): string {
  return url.protocol === "https:" ? "__Host-vault_csrf" : "vault_csrf";
}

function csrfCookie(name: string, value: string, secure: boolean, maxAge = 43200): string {
  return [
    `${name}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAge}`,
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}

export function ensureCsrf(request: Request, url: URL): { token: string; setCookie: string | null } {
  const name = csrfCookieName(url);
  const existing = parseCookies(request).get(name);
  if (existing && /^[A-Za-z0-9_-]{43}$/.test(existing)) {
    return { token: existing, setCookie: null };
  }
  const token = randomToken(32);
  return { token, setCookie: csrfCookie(name, token, url.protocol === "https:") };
}

export class CsrfError extends Error {}

export function verifyCsrf(
  request: Request,
  url: URL,
  submittedToken: string | null,
): void {
  const origin = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  if (origin !== url.origin) throw new CsrfError("origin mismatch");
  // Fetch Metadata is defense-in-depth. Some real browser form submissions
  // omit it; when present it must agree. It is never used as a substitute for
  // the Origin check or the CSRF token.
  if (fetchSite !== null && fetchSite !== "same-origin") throw new CsrfError("fetch-site mismatch");
  const cookieToken = parseCookies(request).get(csrfCookieName(url));
  const headerToken = request.headers.get("x-csrf-token");
  const token = submittedToken ?? headerToken;
  if (!cookieToken || !token) throw new CsrfError("missing csrf token");
  if (!constantTimeEqualStrings(cookieToken, token)) throw new CsrfError("csrf token mismatch");
}

export function requireOriginForApi(request: Request, url: URL): boolean {
  return request.headers.get("origin") === url.origin;
}

export function clientIp(request: Request): string {
  return (
    request.headers.get("cf-connecting-ip")?.trim() ||
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown"
  );
}

export { constantTimeEqualStrings, randomToken };
export type { Identity };
