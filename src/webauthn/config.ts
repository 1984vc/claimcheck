import type { Env } from "../env";

export interface WebAuthnConfig {
  rpId: string;
  origin: string;
  rpName: string;
}

export function webauthnConfig(env: Pick<Env, "VAULT_PUBLIC_URL" | "WEBAUTHN_RP_ID" | "WEBAUTHN_ORIGIN">): WebAuthnConfig {
  const publicUrl = env.VAULT_PUBLIC_URL?.trim();
  let origin = env.WEBAUTHN_ORIGIN?.trim().replace(/\/+$/, "") ?? "";
  let derivedHost = "";
  if (publicUrl) {
    const parsed = new URL(publicUrl);
    if (!origin) origin = parsed.origin;
    derivedHost = parsed.hostname.toLowerCase();
  }
  if (!origin) throw new Error("WebAuthn origin is not configured");
  const parsedOrigin = new URL(origin);
  if (parsedOrigin.protocol !== "https:" && parsedOrigin.hostname !== "localhost" && parsedOrigin.hostname !== "127.0.0.1") {
    throw new Error("WebAuthn origin must use https");
  }
  const rpId = (env.WEBAUTHN_RP_ID?.trim() || derivedHost || parsedOrigin.hostname).toLowerCase();
  return { rpId, origin: parsedOrigin.origin, rpName: "Secret Vault" };
}

/** Deterministic non-empty WebAuthn user handle derived from the Access sub. */
export async function webauthnUserId(userId: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`secret-vault:user:${userId}`));
  let binary = "";
  for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
