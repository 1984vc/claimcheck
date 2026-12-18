export const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "set-cookie",
  "set-cookie2",
]);

export const SECURITY_RESPONSE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; sandbox",
  "Referrer-Policy": "no-referrer",
};

export function redactSecrets(value: string, activeSecrets: string[] = []): string {
  let out = value
    .replace(/vs_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}/gi, "vs_<redacted>")
    .replace(/va_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}/gi, "va_<redacted>")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer <redacted>")
    .replace(/agv_[A-Za-z0-9._~+/=-]{8,}/gi, "agv_<redacted>");
  for (const secret of activeSecrets) {
    if (secret && secret.length >= 6) out = out.split(secret).join("<redacted>");
  }
  return out;
}

export function sanitizeErrorMessage(error: unknown, activeSecrets: string[] = []): string {
  const raw = error instanceof Error ? error.message : String(error);
  return redactSecrets(raw, activeSecrets).slice(0, 500);
}
