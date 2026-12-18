import type { Env } from "./env";
import type { Identity } from "./shared/types";
import { randomToken } from "./shared/encoding";
import { legacyWebauthnUserId, webauthnConfig, webauthnUserId } from "./webauthn/config";
import type { AssertionResponseJSON, RegistrationResponseJSON } from "./webauthn/verify";
import { WebAuthnError, verifyAssertion, verifyRegistration } from "./webauthn/verify";

export const PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1000;

export interface PasskeyRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key_jwk: string;
  alg: number;
  sign_count: number;
  transports: string;
  name: string;
  aaguid: string;
  backed_up: number;
  created_at: number;
  last_used_at: number | null;
}

export interface PasskeyChallengeRow {
  id: string;
  user_id: string;
  purpose: "register" | "approve" | "manage";
  request_id: string | null;
  connection_id: string | null;
  challenge: string;
  expires_at: number;
  used_at: number | null;
  created_at: number;
}

export async function listPasskeys(db: D1Database, userId: string): Promise<PasskeyRow[]> {
  const result = await db
    .prepare("SELECT * FROM user_passkeys WHERE user_id = ? ORDER BY created_at DESC")
    .bind(userId)
    .all<PasskeyRow>();
  return result.results ?? [];
}

export async function passkeyCountsByUser(db: D1Database): Promise<Map<string, number>> {
  const result = await db
    .prepare("SELECT user_id, COUNT(*) AS count FROM user_passkeys GROUP BY user_id")
    .all<{ user_id: string; count: number }>();
  return new Map((result.results ?? []).map((row) => [row.user_id, row.count]));
}

export async function createPasskeyChallenge(
  db: D1Database,
  input: {
    userId: string;
    purpose: "register" | "approve" | "manage";
    requestId?: string | null;
    connectionId?: string | null;
  },
): Promise<{ id: string; challenge: string; expiresAt: number }> {
  const now = Date.now();
  // Opportunistic cleanup of stale challenges.
  await db.prepare("DELETE FROM passkey_challenges WHERE expires_at < ?").bind(now - 3_600_000).run().catch(() => {});
  const id = crypto.randomUUID();
  const challenge = randomToken(32);
  const expiresAt = now + PASSKEY_CHALLENGE_TTL_MS;
  await db
    .prepare(
      `INSERT INTO passkey_challenges (id, user_id, purpose, request_id, connection_id, challenge, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(id, input.userId, input.purpose, input.requestId ?? null, input.connectionId ?? null, challenge, expiresAt, now)
    .run();
  return { id, challenge, expiresAt };
}

export async function getPasskeyChallenge(db: D1Database, id: string): Promise<PasskeyChallengeRow | null> {
  return (
    (await db.prepare("SELECT * FROM passkey_challenges WHERE id = ?").bind(id).first<PasskeyChallengeRow>()) ?? null
  );
}

export async function consumePasskeyChallenge(db: D1Database, id: string): Promise<boolean> {
  const result = await db
    .prepare("UPDATE passkey_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL")
    .bind(Date.now(), id)
    .run();
  return Number(result.meta?.changes ?? 0) === 1;
}

function transportsOf(row: PasskeyRow): string[] {
  try {
    const parsed = JSON.parse(row.transports) as unknown;
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
  } catch {
    return [];
  }
}

export async function registrationOptions(
  env: Env,
  user: { id: string; email: string; name: string },
  existing: PasskeyRow[],
): Promise<Record<string, unknown>> {
  const config = webauthnConfig(env);
  const challenge = randomToken(32);
  return {
    rp: { id: config.rpId, name: config.rpName },
    user: {
      id: await webauthnUserId(user.id),
      name: user.email,
      displayName: user.name || user.email,
    },
    challenge,
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    timeout: 60_000,
    attestation: "none",
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required",
    },
    excludeCredentials: existing.map((passkey) => ({
      type: "public-key",
      id: passkey.credential_id,
      transports: transportsOf(passkey),
    })),
  };
}

export async function assertionOptions(
  env: Env,
  passkeys: PasskeyRow[],
  challenge: string,
): Promise<Record<string, unknown>> {
  const config = webauthnConfig(env);
  return {
    challenge,
    rpId: config.rpId,
    timeout: 60_000,
    userVerification: "required",
    allowCredentials: passkeys.map((passkey) => ({
      type: "public-key",
      id: passkey.credential_id,
      transports: transportsOf(passkey),
    })),
  };
}

function parseRegistrationResponse(raw: unknown): RegistrationResponseJSON {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new WebAuthnError("registration response is missing");
  const value = raw as Record<string, unknown>;
  if (!value.response || typeof value.response !== "object" || Array.isArray(value.response)) {
    throw new WebAuthnError("registration response is missing");
  }
  return value as RegistrationResponseJSON;
}

function parseAssertionResponse(raw: unknown): AssertionResponseJSON {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new WebAuthnError("assertion response is missing");
  const value = raw as Record<string, unknown>;
  if (!value.response || typeof value.response !== "object" || Array.isArray(value.response)) {
    throw new WebAuthnError("assertion response is missing");
  }
  return value as AssertionResponseJSON;
}

export async function registerPasskey(input: {
  db: D1Database;
  env: Env;
  identity: Identity;
  challengeId: string;
  credential: unknown;
  name?: string;
}): Promise<PasskeyRow> {
  const challenge = await getPasskeyChallenge(input.db, input.challengeId);
  if (
    !challenge ||
    challenge.purpose !== "register" ||
    challenge.user_id !== input.identity.sub ||
    challenge.used_at !== null ||
    challenge.expires_at <= Date.now()
  ) {
    throw new WebAuthnError("passkey registration challenge is invalid or expired");
  }
  const config = webauthnConfig(input.env);
  const verified = await verifyRegistration({
    response: parseRegistrationResponse(input.credential),
    expectedChallenge: challenge.challenge,
    expectedOrigin: config.origin,
    expectedRpId: config.rpId,
  });
  const existing = await input.db
    .prepare("SELECT id FROM user_passkeys WHERE credential_id = ?")
    .bind(verified.credentialId)
    .first<{ id: string }>();
  if (existing) throw new WebAuthnError("that passkey is already registered");
  const consumed = await consumePasskeyChallenge(input.db, challenge.id);
  if (!consumed) throw new WebAuthnError("passkey registration challenge was already used");

  const id = crypto.randomUUID();
  const name =
    String(input.name ?? "")
      .replace(/[\u0000-\u001f\u007f]/g, " ")
      .trim()
      .slice(0, 60) || "Passkey";
  const now = Date.now();
  await input.db
    .prepare(
      `INSERT INTO user_passkeys
       (id, user_id, credential_id, public_key_jwk, alg, sign_count, transports, name, aaguid, backed_up, created_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
    )
    .bind(
      id,
      input.identity.sub,
      verified.credentialId,
      JSON.stringify(verified.publicKeyJwk),
      verified.alg,
      verified.signCount,
      JSON.stringify(verified.transports),
      name,
      verified.aaguid,
      verified.backedUp ? 1 : 0,
      now,
    )
    .run();
  return (await input.db.prepare("SELECT * FROM user_passkeys WHERE id = ?").bind(id).first<PasskeyRow>())!;
}

export async function verifyManagePasskey(input: {
  db: D1Database;
  env: Env;
  identity: Identity;
  challengeId: string;
  credentialId: string;
  credential: {
    id: string;
    rawId?: string;
    type?: string;
    response: {
      clientDataJSON: string;
      authenticatorData: string;
      signature: string;
      userHandle?: string | null;
    };
  };
}): Promise<{ passkeyId: string }> {
  const challenge = await getPasskeyChallenge(input.db, input.challengeId);
  if (
    !challenge ||
    challenge.purpose !== "manage" ||
    challenge.user_id !== input.identity.sub ||
    challenge.used_at !== null ||
    challenge.expires_at <= Date.now()
  ) {
    throw new WebAuthnError("passkey verification challenge is invalid or expired");
  }
  const passkey = await input.db
    .prepare("SELECT * FROM user_passkeys WHERE credential_id = ? AND user_id = ?")
    .bind(input.credentialId, input.identity.sub)
    .first<PasskeyRow>();
  if (!passkey) throw new WebAuthnError("that passkey is not registered to your account");

  let publicKeyJwk: JsonWebKey;
  try {
    publicKeyJwk = JSON.parse(passkey.public_key_jwk) as JsonWebKey;
  } catch {
    throw new WebAuthnError("stored passkey public key is invalid");
  }
  const config = webauthnConfig(input.env);
  const verified = await verifyAssertion({
    response: parseAssertionResponse(input.credential),
    expectedChallenge: challenge.challenge,
    expectedOrigin: config.origin,
    expectedRpId: config.rpId,
    credentialId: passkey.credential_id,
    publicKeyJwk,
    alg: passkey.alg,
    storedSignCount: passkey.sign_count,
    expectedUserHandle: [
      await webauthnUserId(input.identity.sub),
      await legacyWebauthnUserId(input.identity.sub),
    ],
  });
  const consumed = await consumePasskeyChallenge(input.db, challenge.id);
  if (!consumed) throw new WebAuthnError("passkey verification challenge was already used");
  await input.db
    .prepare("UPDATE user_passkeys SET sign_count = ?, last_used_at = ?, backed_up = ? WHERE id = ?")
    .bind(verified.newSignCount, Date.now(), verified.backedUp ? 1 : 0, passkey.id)
    .run();
  return { passkeyId: passkey.id };
}

export async function verifyApprovalPasskey(input: {
  db: D1Database;
  env: Env;
  identity: Identity;
  requestId: string;
  challengeId: string;
  credentialId: string;
  credential: {
    id: string;
    rawId?: string;
    type?: string;
    response: {
      clientDataJSON: string;
      authenticatorData: string;
      signature: string;
      userHandle?: string | null;
    };
  };
}): Promise<{ passkeyId: string }> {
  const challenge = await getPasskeyChallenge(input.db, input.challengeId);
  if (
    !challenge ||
    challenge.purpose !== "approve" ||
    challenge.request_id !== input.requestId ||
    challenge.user_id !== input.identity.sub ||
    challenge.used_at !== null ||
    challenge.expires_at <= Date.now()
  ) {
    throw new WebAuthnError("passkey verification challenge is invalid or expired");
  }
  const passkey = await input.db
    .prepare("SELECT * FROM user_passkeys WHERE credential_id = ? AND user_id = ?")
    .bind(input.credentialId, input.identity.sub)
    .first<PasskeyRow>();
  if (!passkey) throw new WebAuthnError("that passkey is not registered to your account");

  let publicKeyJwk: JsonWebKey;
  try {
    publicKeyJwk = JSON.parse(passkey.public_key_jwk) as JsonWebKey;
  } catch {
    throw new WebAuthnError("stored passkey public key is invalid");
  }
  const config = webauthnConfig(input.env);
  const verified = await verifyAssertion({
    response: parseAssertionResponse(input.credential),
    expectedChallenge: challenge.challenge,
    expectedOrigin: config.origin,
    expectedRpId: config.rpId,
    credentialId: passkey.credential_id,
    publicKeyJwk,
    alg: passkey.alg,
    storedSignCount: passkey.sign_count,
    expectedUserHandle: [
      await webauthnUserId(input.identity.sub),
      await legacyWebauthnUserId(input.identity.sub),
    ],
  });
  const consumed = await consumePasskeyChallenge(input.db, challenge.id);
  if (!consumed) throw new WebAuthnError("passkey verification challenge was already used");
  await input.db
    .prepare("UPDATE user_passkeys SET sign_count = ?, last_used_at = ?, backed_up = ? WHERE id = ?")
    .bind(verified.newSignCount, Date.now(), verified.backedUp ? 1 : 0, passkey.id)
    .run();
  return { passkeyId: passkey.id };
}
