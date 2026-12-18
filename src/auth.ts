import type { Env } from "./env";
import type { Identity } from "./shared/types";

interface AccessJwtPayload {
  sub?: string;
  email?: string;
  name?: string;
  aud?: string | string[];
  iss?: string;
  iat?: number;
  nbf?: number;
  exp?: number;
}

interface Jwk extends JsonWebKey {
  kid?: string;
}

const jwksCache = new Map<string, { fetchedAt: number; keys: Jwk[] }>();
const jwksForcedRefreshAt = new Map<string, number>();
const JWKS_TTL_MS = 5 * 60 * 1000;
const JWKS_FORCE_COOLDOWN_MS = 15 * 1000;

function accessIssuer(teamDomain: string): string {
  const trimmed = teamDomain.trim().replace(/\/+$/, "");
  if (!trimmed) throw new Error("ACCESS_TEAM_DOMAIN is empty");
  if (/^https?:\/\//.test(trimmed)) {
    const url = new URL(trimmed);
    if (url.protocol !== "https:") throw new Error("ACCESS_TEAM_DOMAIN must use https");
    return url.origin;
  }
  return `https://${trimmed}.cloudflareaccess.com`;
}

async function fetchJwks(issuer: string, force = false): Promise<Jwk[]> {
  const cached = jwksCache.get(issuer);
  if (!force && cached && Date.now() - cached.fetchedAt < JWKS_TTL_MS) return cached.keys;
  const response = await fetch(`${issuer}/cdn-cgi/access/certs`, {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw new Error("could not fetch Access signing keys");
  const data = (await response.json()) as { keys?: unknown };
  if (!Array.isArray(data.keys)) throw new Error("Access signing keys response is malformed");
  const keys = data.keys.filter(
    (key): key is Jwk =>
      Boolean(key) && typeof key === "object" && (key as Jwk).kty === "RSA" && typeof (key as Jwk).kid === "string",
  );
  jwksCache.set(issuer, { fetchedAt: Date.now(), keys });
  return keys;
}

export async function verifyAccessJwt(
  token: string,
  env: Pick<Env, "ACCESS_TEAM_DOMAIN" | "ACCESS_AUD">,
  nowMs = Date.now(),
): Promise<Identity | null> {
  if (!token || !env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];
  let header: { alg?: string; kid?: string };
  let payload: AccessJwtPayload;
  let signature: Uint8Array;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(encodedHeader)));
    payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(encodedPayload))) as AccessJwtPayload;
    signature = base64UrlToBytes(encodedSignature);
  } catch {
    return null;
  }
  if (header.alg !== "RS256" || typeof header.kid !== "string") return null;

  let issuer: string;
  try {
    issuer = accessIssuer(env.ACCESS_TEAM_DOMAIN);
  } catch {
    return null;
  }
  let keys: Jwk[];
  try {
    keys = await fetchJwks(issuer);
  } catch {
    return null;
  }
  let jwk = keys.find((key) => key.kid === header.kid);
  if (!jwk) {
    // Access rotated signing keys: refresh once on an unknown kid instead of
    // failing until the cache TTL expires, throttled to prevent outbound
    // fetch amplification from forged unknown kids.
    const lastForced = jwksForcedRefreshAt.get(issuer) ?? 0;
    if (nowMs - lastForced >= JWKS_FORCE_COOLDOWN_MS) {
      jwksForcedRefreshAt.set(issuer, nowMs);
      try {
        keys = await fetchJwks(issuer, true);
      } catch {
        return null;
      }
      jwk = keys.find((key) => key.kid === header.kid);
    }
  }
  if (!jwk) return null;

  let valid = false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      signature.buffer as ArrayBuffer,
      new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
    );
  } catch {
    return null;
  }
  if (!valid) return null;

  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  const nowSec = Math.floor(nowMs / 1000);
  if (payload.iss !== issuer) return null;
  if (!aud.includes(env.ACCESS_AUD)) return null;
  if (typeof payload.exp !== "number" || payload.exp <= nowSec - 5) return null;
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 5) return null;
  if (typeof payload.iat !== "number" || payload.iat > nowSec + 60) return null;
  if (typeof payload.sub !== "string" || typeof payload.email !== "string" || !payload.email.includes("@")) {
    return null;
  }
  return {
    sub: payload.sub,
    email: payload.email.trim().toLowerCase(),
    name: typeof payload.name === "string" ? payload.name : "",
    iat: payload.iat * 1000,
    source: "access",
  };
}

function base64UrlToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("invalid base64url");
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Resolves the signed-in person.
 *
 * - Production: requires a Cloudflare Access JWT (the Access policy limits who
 *   can obtain one; the Worker still verifies signature, audience, issuer, and
 *   expiry). Without Access configuration this fails closed.
 * - Development only: falls back to DEV_AUTH_EMAIL / X-Dev-Email so the app can
 *   be exercised locally without a Zero Trust account. Never honored in prod.
 */
export async function authenticate(request: Request, env: Env): Promise<Identity | null> {
  const accessConfigured = Boolean(env.ACCESS_TEAM_DOMAIN?.trim() && env.ACCESS_AUD?.trim());
  if (accessConfigured) {
    const assertion = request.headers.get("Cf-Access-Jwt-Assertion");
    if (!assertion) return null;
    return verifyAccessJwt(assertion, env);
  }
  if (env.ENVIRONMENT !== "development" && env.ENVIRONMENT !== "test") return null;

  const devEmail = (
    request.headers.get("X-Dev-Email")?.trim() ||
    env.DEV_AUTH_EMAIL?.trim() ||
    ""
  ).toLowerCase();
  if (!devEmail || !devEmail.includes("@")) return null;
  return {
    sub: `dev:${devEmail}`,
    email: devEmail,
    name: "Local development user",
    iat: Date.now(),
    source: "dev",
  };
}

export function isAdmin(identity: Identity, env: Pick<Env, "ADMIN_EMAILS" | "ADMIN_SUBS">): boolean {
  const emails = (env.ADMIN_EMAILS ?? "")
    .split(",")
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);
  const subs = (env.ADMIN_SUBS ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  return emails.includes(identity.email) || subs.includes(identity.sub);
}

export function isAccessConfigured(env: Pick<Env, "ACCESS_TEAM_DOMAIN" | "ACCESS_AUD">): boolean {
  return Boolean(env.ACCESS_TEAM_DOMAIN?.trim() && env.ACCESS_AUD?.trim());
}

/** Enrollment and passkey removal require a recent authentication assertion. */
export function isFreshIdentity(identity: Identity, maxAgeMs = 15 * 60 * 1000): boolean {
  if (identity.source === "dev") return true;
  return Date.now() - identity.iat <= maxAgeMs && identity.iat <= Date.now() + 60_000;
}
