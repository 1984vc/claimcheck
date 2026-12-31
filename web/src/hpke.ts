import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";

interface SealedEnvelope {
  v: 1;
  kid: string;
  enc: string;
  ct: string;
}

function base64UrlDecode(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("invalid base64url");
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createHpkeSuite(): CipherSuite {
  return new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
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
  const ct = new Uint8Array(await sender.seal(input.plaintext, input.aad));
  return {
    v: 1,
    kid: input.kid,
    enc: base64UrlEncode(new Uint8Array(sender.enc)),
    ct: base64UrlEncode(ct),
  };
}
