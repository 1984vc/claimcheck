import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";

function b64url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

const id = process.argv[2] || `k${new Date().toISOString().slice(0, 10).replace(/-/g, "")}`;
if (!/^[A-Za-z0-9_-]{1,40}$/.test(id)) {
  console.error("key id must match ^[A-Za-z0-9_-]{1,40}$");
  process.exit(1);
}
const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});
const pair = await suite.kem.generateKeyPair();
const key = {
  id,
  publicKey: b64url(await suite.kem.serializePublicKey(pair.publicKey)),
  privateKey: b64url(await suite.kem.serializePrivateKey(pair.privateKey)),
};
console.log(`VAULT_KEY_CURRENT='${JSON.stringify(key)}'`);
console.log("");
console.log("Store this as VAULT_KEY_CURRENT (Fly secret for the Go vault, or a local development secret).");
console.log("Never commit, paste into chat, or pass a key on the command line.");
console.log("Rotation runbook: docs/KEY_MANAGEMENT.md (keep the old key as VAULT_KEY_PREVIOUS during rotation).");
