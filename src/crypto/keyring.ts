import { base64UrlDecode, base64UrlEncode } from "../shared/encoding";
import type { SecretBinding } from "../env";
import type { SealedHttpBody, SealedEnvelope } from "../shared/types";
import { recordAad, legacyRecordAad, type RecordAadInput } from "../shared/aad";
import { createHpkeSuite, EnvelopeError, openWithPrivateKey, parseEnvelope } from "./hpke";
import {
  normalizeHttpBody,
  normalizePostgresBody,
  ValidationError,
  type NormalizedPostgresBody,
} from "../shared/validation";

export interface VaultKeyConfig {
  id: string;
  publicKey: string;
  privateKey: string;
}

export interface VaultKey {
  id: string;
  publicKey: string;
  privateKey: string;
}

export class KeyringError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyringError";
  }
}

export function parseKeyConfig(raw: string): VaultKey {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new KeyringError("vault key binding is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new KeyringError("vault key binding must be a JSON object");
  }
  const value = parsed as Record<string, unknown>;
  if (typeof value.id !== "string" || !/^[A-Za-z0-9_-]{1,40}$/.test(value.id)) {
    throw new KeyringError("vault key id is invalid");
  }
  if (typeof value.publicKey !== "string" || typeof value.privateKey !== "string") {
    throw new KeyringError("vault key needs publicKey and privateKey");
  }
  let pub: Uint8Array;
  let priv: Uint8Array;
  try {
    pub = base64UrlDecode(value.publicKey);
    priv = base64UrlDecode(value.privateKey);
  } catch {
    throw new KeyringError("vault key is not valid base64url");
  }
  if (pub.length !== 32 || priv.length !== 32) {
    throw new KeyringError("X25519 keys must be 32 bytes");
  }
  return { id: value.id, publicKey: value.publicKey, privateKey: value.privateKey };
}

async function readSecret(binding: SecretBinding): Promise<string | null> {
  if (!binding) return null;
  if (typeof binding === "string") return binding.trim() ? binding.trim() : null;
  if (typeof binding.get === "function") {
    const value = await binding.get();
    return value.trim() ? value.trim() : null;
  }
  return null;
}

const keyCache = new Map<string, VaultKey>();

function cachedKey(raw: string): VaultKey {
  const existing = keyCache.get(raw);
  if (existing) return existing;
  const key = parseKeyConfig(raw);
  keyCache.set(raw, key);
  return key;
}

export async function loadKeyring(env: {
  VAULT_KEY_CURRENT?: SecretBinding;
  VAULT_KEY_PREVIOUS?: SecretBinding;
}): Promise<Map<string, VaultKey>> {
  const currentRaw = await readSecret(env.VAULT_KEY_CURRENT);
  if (!currentRaw) throw new KeyringError("VAULT_KEY_CURRENT is not configured");
  const current = cachedKey(currentRaw);
  const keys = new Map<string, VaultKey>([[current.id, current]]);
  const previousRaw = await readSecret(env.VAULT_KEY_PREVIOUS);
  if (previousRaw) {
    const previous = cachedKey(previousRaw);
    if (!keys.has(previous.id)) keys.set(previous.id, previous);
  }
  return keys;
}

async function openRecord(input: {
  envelope: SealedEnvelope;
  key: VaultKey;
  aadInput: RecordAadInput;
}): Promise<Uint8Array> {
  try {
    return await openWithPrivateKey({
      envelope: input.envelope,
      recipientPrivateKey: input.key.privateKey,
      aad: recordAad(input.aadInput),
    });
  } catch (error) {
    if (!(error instanceof EnvelopeError)) throw error;
    // Accept records sealed before the Claimcheck rename so existing
    // connections stay usable until they are rotated.
    return openWithPrivateKey({
      envelope: input.envelope,
      recipientPrivateKey: input.key.privateKey,
      aad: legacyRecordAad(input.aadInput),
    });
  }
}

export async function currentPublicKey(env: {
  VAULT_KEY_CURRENT?: SecretBinding;
}): Promise<{ kid: string; publicKey: string }> {
  const raw = await readSecret(env.VAULT_KEY_CURRENT);
  if (!raw) throw new KeyringError("VAULT_KEY_CURRENT is not configured");
  const key = cachedKey(raw);
  return { kid: key.id, publicKey: key.publicKey };
}

export async function testDecryptHttpRecord(input: {
  env: { VAULT_KEY_CURRENT?: SecretBinding; VAULT_KEY_PREVIOUS?: SecretBinding };
  envelope: unknown;
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  blockedHosts: Set<string>;
}): Promise<{ body: SealedHttpBody; envelope: SealedEnvelope }> {
  const envelope = parseEnvelope(input.envelope);
  const keys = await loadKeyring(input.env);
  const key = keys.get(envelope.kid);
  if (!key) throw new EnvelopeError("unknown vault key id");
  const plaintext = await openRecord({
    envelope,
    key,
    aadInput: {
      connectionId: input.connectionId,
      version: input.version,
      service: input.service,
      kind: input.kind,
      kid: key.id,
    },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new EnvelopeError("sealed record is not valid JSON");
  }
  let body: SealedHttpBody;
  try {
    body = normalizeHttpBody(parsed, input.blockedHosts);
  } catch (error) {
    if (error instanceof ValidationError) throw error;
    throw new EnvelopeError("sealed record failed validation");
  }
  if (body.service !== input.service || body.kind !== input.kind) {
    throw new EnvelopeError("sealed record does not match declared metadata");
  }
  return { body, envelope };
}

export async function decryptHttpVersion(input: {
  keys: Map<string, VaultKey>;
  envelope: unknown;
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  blockedHosts: Set<string>;
}): Promise<SealedHttpBody> {
  const envelope = parseEnvelope(input.envelope);
  const key = input.keys.get(envelope.kid);
  if (!key) throw new EnvelopeError("unknown vault key id");
  const pt = await openRecord({
    envelope,
    key,
    aadInput: {
      connectionId: input.connectionId,
      version: input.version,
      service: input.service,
      kind: input.kind,
      kid: key.id,
    },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    throw new EnvelopeError("sealed record is not valid JSON");
  }
  const body = normalizeHttpBody(parsed, input.blockedHosts);
  if (body.service !== input.service || body.kind !== input.kind) {
    throw new EnvelopeError("sealed record does not match metadata");
  }
  return body;
}

export async function testDecryptPostgresRecord(input: {
  env: { VAULT_KEY_CURRENT?: SecretBinding; VAULT_KEY_PREVIOUS?: SecretBinding };
  envelope: unknown;
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  blockedHosts: Set<string>;
}): Promise<{ body: NormalizedPostgresBody; envelope: SealedEnvelope }> {
  const envelope = parseEnvelope(input.envelope);
  const keys = await loadKeyring(input.env);
  const key = keys.get(envelope.kid);
  if (!key) throw new EnvelopeError("unknown vault key id");
  const plaintext = await openRecord({
    envelope,
    key,
    aadInput: {
      connectionId: input.connectionId,
      version: input.version,
      service: input.service,
      kind: input.kind,
      kid: key.id,
    },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new EnvelopeError("sealed record is not valid JSON");
  }
  let body: NormalizedPostgresBody;
  try {
    body = normalizePostgresBody(parsed, input.blockedHosts);
  } catch (error) {
    if (error instanceof ValidationError) throw error;
    throw new EnvelopeError("sealed record failed validation");
  }
  if (body.service !== input.service || body.kind !== input.kind) {
    throw new EnvelopeError("sealed record does not match declared metadata");
  }
  return { body, envelope };
}

export async function decryptPostgresVersion(input: {
  keys: Map<string, VaultKey>;
  envelope: unknown;
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  blockedHosts: Set<string>;
}): Promise<NormalizedPostgresBody> {
  const envelope = parseEnvelope(input.envelope);
  const key = input.keys.get(envelope.kid);
  if (!key) throw new EnvelopeError("unknown vault key id");
  const pt = await openRecord({
    envelope,
    key,
    aadInput: {
      connectionId: input.connectionId,
      version: input.version,
      service: input.service,
      kind: input.kind,
      kid: key.id,
    },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    throw new EnvelopeError("sealed record is not valid JSON");
  }
  const body = normalizePostgresBody(parsed, input.blockedHosts);
  if (body.service !== input.service || body.kind !== input.kind) {
    throw new EnvelopeError("sealed record does not match metadata");
  }
  return body;
}

/** Generate a fresh X25519 key pair in @hpke's raw 32-byte format. */
export async function generateKeyConfig(id: string): Promise<VaultKeyConfig> {
  const suite = createHpkeSuite();
  const pair = await suite.kem.generateKeyPair();
  const publicKey = base64UrlEncode(await suite.kem.serializePublicKey(pair.publicKey));
  const privateKey = base64UrlEncode(await suite.kem.serializePrivateKey(pair.privateKey));
  return { id, publicKey, privateKey };
}
