import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { base64UrlDecode, base64UrlEncode } from "../shared/encoding";
import type { SealedEnvelope } from "../shared/types";

export const MAX_ENVELOPE_CHARS = 65_536;

export function createHpkeSuite(): CipherSuite {
  return new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
}

export class EnvelopeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EnvelopeError";
  }
}

export function parseEnvelope(raw: unknown): SealedEnvelope {
  if (typeof raw === "string") {
    if (raw.length > MAX_ENVELOPE_CHARS) throw new EnvelopeError("sealed envelope is too large");
    try {
      raw = JSON.parse(raw);
    } catch {
      throw new EnvelopeError("sealed envelope is not valid JSON");
    }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new EnvelopeError("sealed envelope must be an object");
  }
  const value = raw as Record<string, unknown>;
  if (value.v !== 1) throw new EnvelopeError("unsupported envelope version");
  const kid = value.kid;
  const enc = value.enc;
  const ct = value.ct;
  if (typeof kid !== "string" || !/^[A-Za-z0-9_-]{1,40}$/.test(kid)) {
    throw new EnvelopeError("invalid envelope key id");
  }
  if (typeof enc !== "string" || typeof ct !== "string") {
    throw new EnvelopeError("invalid envelope fields");
  }
  let encBytes: Uint8Array;
  let ctBytes: Uint8Array;
  try {
    encBytes = base64UrlDecode(enc);
    ctBytes = base64UrlDecode(ct);
  } catch {
    throw new EnvelopeError("invalid envelope encoding");
  }
  if (encBytes.length !== 32) throw new EnvelopeError("invalid encapsulated key length");
  if (ctBytes.length < 17 || ctBytes.length > MAX_ENVELOPE_CHARS) {
    throw new EnvelopeError("invalid ciphertext length");
  }
  return { v: 1, kid, enc, ct };
}

export function serializeEnvelope(envelope: SealedEnvelope): string {
  return JSON.stringify(envelope);
}

/** Seal plaintext JSON to a raw 32-byte X25519 public key. */
export async function sealToPublicKey(input: {
  plaintext: Uint8Array;
  recipientPublicKey: string;
  kid: string;
  aad: Uint8Array;
}): Promise<SealedEnvelope> {
  const suite = createHpkeSuite();
  const publicKey = await suite.kem.deserializePublicKey(base64UrlDecode(input.recipientPublicKey));
  const sender = await suite.createSenderContext({ recipientPublicKey: publicKey });
  const ct = await sender.seal(input.plaintext, input.aad);
  return {
    v: 1,
    kid: input.kid,
    enc: base64UrlEncode(sender.enc),
    ct: base64UrlEncode(ct),
  };
}

/** Open an envelope with a raw 32-byte X25519 private key. Throws EnvelopeError on any failure. */
export async function openWithPrivateKey(input: {
  envelope: SealedEnvelope;
  recipientPrivateKey: string;
  aad: Uint8Array;
}): Promise<Uint8Array> {
  const suite = createHpkeSuite();
  try {
    const privateKey = await suite.kem.deserializePrivateKey(base64UrlDecode(input.recipientPrivateKey));
    const recipient = await suite.createRecipientContext({
      recipientKey: privateKey,
      enc: base64UrlDecode(input.envelope.enc),
    });
    const pt = await recipient.open(base64UrlDecode(input.envelope.ct), input.aad);
    return new Uint8Array(pt);
  } catch {
    throw new EnvelopeError("failed to decrypt sealed record");
  }
}
