import type {
  CapabilityInfo,
  CapabilityMap,
  PostgresSslMode,
  Risk,
  SealedHttpBody,
  SealedPostgresBody,
} from "./types";

export const CONNECTION_ID_RE = /^[a-z0-9][a-z0-9-]{1,62}$/;
export const SERVICE_RE = /^[a-z0-9][a-z0-9-]{1,62}$/;
export const CAPABILITY_RE = /^[a-z0-9][a-z0-9-]{0,30}$/;
export const HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const SESSION_TOKEN_RE = /^vs_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/;

export const SAFE_REQUEST_HEADERS = [
  "Accept",
  "Content-Type",
  "If-Match",
  "If-None-Match",
  "User-Agent",
  "Prefer",
] as const;

export const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
export const ALLOWED_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] as const;

const FORBIDDEN_INJECTION_HEADERS = new Set([
  "host",
  "cookie",
  "origin",
  "referer",
  "connection",
  "content-length",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "true-client-ip",
  "x-http-method-override",
  "x-method-override",
  "x-vault-session",
]);

export function canonicalService(value: string): string {
  return value.trim().toLowerCase();
}

export function isForbiddenInjectionHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    FORBIDDEN_INJECTION_HEADERS.has(lower) ||
    lower.startsWith("proxy-") ||
    lower.startsWith("x-vault-") ||
    lower.startsWith("cf-")
  );
}

export function riskForCapability(name: string, methods: string[]): Risk {
  if (name.includes("admin")) return "admin";
  if (methods.some((method) => !READ_METHODS.has(method))) return "write";
  return "read";
}

export function isHighRisk(risk: Risk): boolean {
  return risk === "write" || risk === "admin" || risk === "sql";
}

export interface NormalizedHttpBody extends SealedHttpBody {
  capabilities: CapabilityMap;
}

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export function validateOrigin(rawOrigin: string, blockedHosts: Set<string>): string {
  let url: URL;
  try {
    url = new URL(rawOrigin);
  } catch {
    throw new ValidationError("origin must be a valid URL");
  }
  if (url.protocol !== "https:") throw new ValidationError("upstream origin must use https");
  if (url.username || url.password) throw new ValidationError("upstream origin must not contain credentials");
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new ValidationError("upstream origin must be just scheme://host[:port]");
  }
  const host = url.hostname.toLowerCase();
  if (!host || host.endsWith(".")) {
    throw new ValidationError("upstream host is not allowed");
  }
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new ValidationError("upstream host is not allowed");
  }
  if (host.startsWith("[") || host.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    throw new ValidationError("upstream host must be a DNS name, not an IP literal");
  }
  if (url.port && url.port !== "443") {
    throw new ValidationError("upstream origin must use port 443");
  }
  if (blockedHosts.has(host)) throw new ValidationError("upstream host is blocked");
  return url.origin;
}

export function normalizeBasePath(raw: string): string {
  let value = raw.trim();
  if (!value.startsWith("/")) throw new ValidationError("basePath must start with /");
  if (value.includes("?") || value.includes("#") || value.includes("\\") || value.includes("%")) {
    throw new ValidationError("basePath contains disallowed characters");
  }
  if (/[\u0000-\u001f\u007f]/.test(value) || value.includes("..")) {
    throw new ValidationError("basePath contains disallowed characters");
  }
  if (!value.endsWith("/")) value += "/";
  if (value.includes("//")) throw new ValidationError("basePath must not contain empty segments");
  return value;
}

function normalizeMethods(methods: unknown): string[] {
  if (!Array.isArray(methods)) throw new ValidationError("capability methods must be an array");
  const out: string[] = [];
  for (const raw of methods) {
    if (typeof raw !== "string") throw new ValidationError("method must be a string");
    const method = raw.trim().toUpperCase();
    if (!(ALLOWED_METHODS as readonly string[]).includes(method)) {
      throw new ValidationError(`method ${method || "(empty)"} is not allowed`);
    }
    if (!out.includes(method)) out.push(method);
  }
  if (out.length === 0) throw new ValidationError("capability must allow at least one method");
  return out;
}

export function normalizeCapabilities(raw: unknown): CapabilityMap {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ValidationError("capabilities must be an object");
  }
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length === 0 || entries.length > 12) {
    throw new ValidationError("a connection needs between 1 and 12 capabilities");
  }
  const out: CapabilityMap = {};
  for (const [rawName, rawCap] of entries) {
    const name = rawName.trim().toLowerCase();
    if (!CAPABILITY_RE.test(name)) throw new ValidationError(`invalid capability name: ${rawName}`);
    if (Object.prototype.hasOwnProperty.call(out, name)) throw new ValidationError(`duplicate capability: ${name}`);
    if (!rawCap || typeof rawCap !== "object" || Array.isArray(rawCap)) {
      throw new ValidationError(`capability ${name} must be an object with methods`);
    }
    const methods = normalizeMethods((rawCap as Record<string, unknown>).methods);
    if (name === "read" && methods.some((method) => !READ_METHODS.has(method))) {
      throw new ValidationError("the read capability may only permit GET, HEAD, and OPTIONS");
    }
    const info: CapabilityInfo = { methods, risk: riskForCapability(name, methods) };
    out[name] = info;
  }
  return out;
}

export interface NormalizedPostgresBody extends SealedPostgresBody {
  capabilities: CapabilityMap;
}

function normalizeSqlCapabilities(raw: unknown): CapabilityMap {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ValidationError("capabilities must be an object");
  }
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length === 0 || entries.length > 12) {
    throw new ValidationError("a SQL connection needs between 1 and 12 capabilities");
  }
  const out: CapabilityMap = {};
  for (const [rawName, rawCap] of entries) {
    const name = rawName.trim().toLowerCase();
    if (!CAPABILITY_RE.test(name)) throw new ValidationError(`invalid capability name: ${rawName}`);
    if (Object.prototype.hasOwnProperty.call(out, name)) throw new ValidationError(`duplicate capability: ${name}`);
    if (!rawCap || typeof rawCap !== "object" || Array.isArray(rawCap)) {
      throw new ValidationError(`capability ${name} must be an object with methods`);
    }
    const methodsRaw = (rawCap as Record<string, unknown>).methods;
    if (!Array.isArray(methodsRaw) || methodsRaw.length === 0) {
      throw new ValidationError(`capability ${name} must allow the POST method`);
    }
    const methods = normalizeMethods(methodsRaw);
    if (methods.length !== 1 || methods[0] !== "POST") {
      throw new ValidationError(`SQL capability ${name} must use method POST`);
    }
    // SQL capabilities are always high-risk: SQL can read or modify arbitrary data.
    out[name] = { methods: ["POST"], risk: "sql" };
  }
  return out;
}

export function normalizePostgresBody(raw: unknown, blockedHosts: Set<string>): NormalizedPostgresBody {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ValidationError("sealed body must be an object");
  }
  const input = raw as Record<string, unknown>;
  if (input.v !== 1) throw new ValidationError("unsupported sealed record version");
  if (input.kind !== "postgres") throw new ValidationError("expected a postgres sealed record");
  const service = canonicalService(String(input.service ?? ""));
  if (!SERVICE_RE.test(service)) throw new ValidationError("invalid service key");

  const rawHost = String(input.host ?? "").trim().toLowerCase();
  if (!rawHost || rawHost.endsWith(".") || rawHost.length > 253) {
    throw new ValidationError("database host is not allowed");
  }
  if (rawHost === "localhost" || rawHost.endsWith(".localhost") || rawHost.endsWith(".local") || rawHost.endsWith(".internal")) {
    throw new ValidationError("database host is not allowed");
  }
  if (rawHost.startsWith("[") || rawHost.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(rawHost)) {
    throw new ValidationError("database host must be a DNS name, not an IP literal");
  }
  if (blockedHosts.has(rawHost)) throw new ValidationError("database host is blocked");

  const portRaw = input.port === undefined ? 5432 : Number(input.port);
  if (!Number.isInteger(portRaw) || portRaw < 1 || portRaw > 65535) {
    throw new ValidationError("database port must be between 1 and 65535");
  }
  const database = String(input.database ?? "").trim();
  const user = String(input.user ?? "").trim();
  const password = String(input.password ?? "");
  if (!database || database.length > 128 || /[\r\n\u0000-\u001f\u007f]/.test(database)) {
    throw new ValidationError("database name is missing or invalid");
  }
  if (!user || user.length > 128 || /[\r\n\u0000-\u001f\u007f]/.test(user)) {
    throw new ValidationError("database user is missing or invalid");
  }
  if (!password || password.length > 8192 || /[\r\n\u0000-\u001f\u007f]/.test(password)) {
    throw new ValidationError("database password is missing or invalid");
  }
  const sslModeRaw = String(input.sslMode ?? "verify-full").trim().toLowerCase();
  if (sslModeRaw !== "require" && sslModeRaw !== "verify-full" && sslModeRaw !== "disable") {
    throw new ValidationError("sslMode must be require, verify-full, or disable");
  }
  const sslMode = sslModeRaw as PostgresSslMode;

  const capabilities = normalizeSqlCapabilities(input.capabilities);

  const maxTtlSeconds = Number(input.maxTtlSeconds);
  if (!Number.isInteger(maxTtlSeconds) || maxTtlSeconds < 60 || maxTtlSeconds > 3600) {
    throw new ValidationError("maxTtlSeconds must be between 60 and 3600");
  }
  const defaultTtlSecondsRaw = input.defaultTtlSeconds === undefined ? 300 : Number(input.defaultTtlSeconds);
  if (!Number.isInteger(defaultTtlSecondsRaw) || defaultTtlSecondsRaw < 60) {
    throw new ValidationError("defaultTtlSeconds must be at least 60");
  }
  const defaultTtlSeconds = Math.min(defaultTtlSecondsRaw, maxTtlSeconds);

  const maxBodyBytes = input.maxBodyBytes === undefined ? 65_536 : Number(input.maxBodyBytes);
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1024 || maxBodyBytes > 5_242_880) {
    throw new ValidationError("maxBodyBytes must be between 1024 and 5 MiB");
  }
  const timeoutMsRaw = input.timeoutMs === undefined ? 15_000 : Number(input.timeoutMs);
  if (!Number.isInteger(timeoutMsRaw) || timeoutMsRaw < 1000 || timeoutMsRaw > 60_000) {
    throw new ValidationError("timeoutMs must be between 1000 and 60000");
  }

  if (input.requirePasskey !== undefined && typeof input.requirePasskey !== "boolean") {
    throw new ValidationError("requirePasskey must be a boolean");
  }
  const requirePasskey = input.requirePasskey === true;

  return {
    v: 1,
    kind: "postgres",
    service,
    host: rawHost,
    port: portRaw,
    database,
    user,
    password,
    sslMode,
    capabilities,
    maxTtlSeconds,
    defaultTtlSeconds,
    maxBodyBytes,
    timeoutMs: timeoutMsRaw,
    requirePasskey,
  };
}

export function normalizeHttpBody(raw: unknown, blockedHosts: Set<string>): NormalizedHttpBody {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ValidationError("sealed body must be an object");
  }
  const input = raw as Record<string, unknown>;
  if (input.v !== 1) throw new ValidationError("unsupported sealed record version");
  if (input.kind !== "http") throw new ValidationError("only http connections are supported in v1");
  const service = canonicalService(String(input.service ?? ""));
  if (!SERVICE_RE.test(service)) throw new ValidationError("invalid service key");
  const origin = validateOrigin(String(input.origin ?? ""), blockedHosts);
  const basePath = normalizeBasePath(String(input.basePath ?? ""));

  const injectionRaw = input.injection;
  if (!injectionRaw || typeof injectionRaw !== "object" || Array.isArray(injectionRaw)) {
    throw new ValidationError("injection rule is required");
  }
  const injection = injectionRaw as Record<string, unknown>;
  const header = String(injection.header ?? "").trim();
  if (!HEADER_NAME_RE.test(header) || header.length > 64 || isForbiddenInjectionHeader(header)) {
    throw new ValidationError("injection header is not allowed");
  }
  const scheme = String(injection.scheme ?? "").trim();
  if (scheme && !/^[A-Za-z][A-Za-z0-9-]{0,30}$/.test(scheme)) {
    throw new ValidationError("injection scheme is invalid");
  }
  const secret = String(injection.secret ?? "");
  if (!secret || secret.length > 8192) throw new ValidationError("credential secret is missing or too large");
  if (/[\r\n\u0000-\u001f\u007f]/.test(secret) || /[\r\n\u0000-\u001f\u007f]/.test(scheme)) {
    throw new ValidationError("credential contains control characters");
  }

  const capabilities = normalizeCapabilities(input.capabilities);

  const maxTtlSeconds = Number(input.maxTtlSeconds);
  if (!Number.isInteger(maxTtlSeconds) || maxTtlSeconds < 60 || maxTtlSeconds > 3600) {
    throw new ValidationError("maxTtlSeconds must be between 60 and 3600");
  }
  const defaultTtlSecondsRaw = input.defaultTtlSeconds === undefined ? 300 : Number(input.defaultTtlSeconds);
  if (!Number.isInteger(defaultTtlSecondsRaw) || defaultTtlSecondsRaw < 60) {
    throw new ValidationError("defaultTtlSeconds must be at least 60");
  }
  const defaultTtlSeconds = Math.min(defaultTtlSecondsRaw, maxTtlSeconds);

  const headersRaw = input.allowedRequestHeaders;
  const allowedRequestHeaders: string[] = [];
  if (headersRaw !== undefined) {
    if (!Array.isArray(headersRaw)) throw new ValidationError("allowedRequestHeaders must be an array");
    for (const rawHeader of headersRaw) {
      if (typeof rawHeader !== "string") throw new ValidationError("allowed header must be a string");
      const match = SAFE_REQUEST_HEADERS.find(
        (safe) => safe.toLowerCase() === rawHeader.trim().toLowerCase(),
      );
      if (!match) throw new ValidationError(`request header is not allowed: ${rawHeader}`);
      if (!allowedRequestHeaders.includes(match)) allowedRequestHeaders.push(match);
    }
  }
  if (allowedRequestHeaders.length === 0) allowedRequestHeaders.push("Accept", "Content-Type", "User-Agent");

  const maxBodyBytes = input.maxBodyBytes === undefined ? 5_242_880 : Number(input.maxBodyBytes);
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 0 || maxBodyBytes > 10_485_760) {
    throw new ValidationError("maxBodyBytes must be between 0 and 10 MiB");
  }

  if (input.requirePasskey !== undefined && typeof input.requirePasskey !== "boolean") {
    throw new ValidationError("requirePasskey must be a boolean");
  }
  const requirePasskey = input.requirePasskey === true;

  return {
    v: 1,
    kind: "http",
    service,
    origin,
    basePath,
    injection: { header, scheme, secret },
    capabilities,
    maxTtlSeconds,
    defaultTtlSeconds,
    allowedRequestHeaders,
    maxBodyBytes,
    requirePasskey,
  };
}

export function injectionHeaderValue(body: Pick<SealedHttpBody, "injection">): string {
  return body.injection.scheme ? `${body.injection.scheme} ${body.injection.secret}` : body.injection.secret;
}

export function isSafeRequestHeaderForForwarding(name: string): boolean {
  const lower = name.toLowerCase();
  if (
    lower === "host" ||
    lower === "authorization" ||
    lower === "cookie" ||
    lower === "origin" ||
    lower === "referer" ||
    lower === "forwarded" ||
    lower === "true-client-ip" ||
    lower === "x-real-ip" ||
    lower === "x-http-method-override" ||
    lower === "x-method-override" ||
    lower.startsWith("proxy-") ||
    lower.startsWith("x-vault-") ||
    lower.startsWith("cf-") ||
    lower.startsWith("x-forwarded-") ||
    lower === "connection" ||
    lower === "keep-alive" ||
    lower === "transfer-encoding" ||
    lower === "upgrade" ||
    lower === "te" ||
    lower === "trailer"
  ) {
    return false;
  }
  return (SAFE_REQUEST_HEADERS as readonly string[]).some((safe) => safe.toLowerCase() === lower);
}
