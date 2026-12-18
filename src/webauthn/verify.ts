import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  constantTimeEqualStrings,
  sha256Base64Url,
} from "../shared/encoding";
import { cborBytes, cborMap, cborText, decodeCbor, decodeCborExact, type CborValue } from "./cbor";

export class WebAuthnError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WebAuthnError";
  }
}

export interface RegistrationResponseJSON {
  id?: unknown;
  rawId?: unknown;
  type?: unknown;
  response?: {
    clientDataJSON?: unknown;
    attestationObject?: unknown;
    transports?: unknown;
  };
}

export interface AssertionResponseJSON {
  id?: unknown;
  rawId?: unknown;
  type?: unknown;
  response?: {
    clientDataJSON?: unknown;
    authenticatorData?: unknown;
    signature?: unknown;
    userHandle?: unknown;
  };
}

export interface RegistrationResult {
  credentialId: string;
  publicKeyJwk: JsonWebKey;
  alg: number;
  signCount: number;
  aaguid: string;
  backedUp: boolean;
  transports: string[];
}

export interface AssertionResult {
  newSignCount: number;
  backedUp: boolean;
}

interface ClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}

function asString(value: unknown, label: string): string {
  if (typeof value !== "string" || !value) throw new WebAuthnError(`${label} is missing`);
  return value;
}

function decodeB64(value: unknown, label: string): Uint8Array {
  try {
    return base64UrlDecode(asString(value, label));
  } catch {
    throw new WebAuthnError(`${label} is not valid base64url`);
  }
}

function parseClientData(bytes: Uint8Array, expectedType: string, expectedChallenge: string, expectedOrigin: string): ClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new WebAuthnError("clientDataJSON is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new WebAuthnError("clientDataJSON is malformed");
  }
  const data = parsed as Record<string, unknown>;
  if (data.type !== expectedType) throw new WebAuthnError("unexpected WebAuthn ceremony type");
  if (typeof data.challenge !== "string" || !constantTimeEqualStrings(data.challenge, expectedChallenge)) {
    throw new WebAuthnError("WebAuthn challenge did not match");
  }
  if (data.origin !== expectedOrigin) throw new WebAuthnError("WebAuthn origin did not match");
  if (data.crossOrigin === true) throw new WebAuthnError("cross-origin WebAuthn is not allowed");
  return {
    type: data.type,
    challenge: data.challenge,
    origin: data.origin,
    crossOrigin: data.crossOrigin === true,
  };
}

async function assertRpIdHash(authData: Uint8Array, rpId: string): Promise<void> {
  const expected = base64UrlEncode(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  const actual = base64UrlEncode(authData.slice(0, 32));
  if (!constantTimeEqualStrings(expected, actual)) throw new WebAuthnError("WebAuthn relying party did not match");
}

function readU32(bytes: Uint8Array, offset: number): number {
  return bytes[offset]! * 0x1000000 + (bytes[offset + 1]! << 16) + (bytes[offset + 2]! << 8) + bytes[offset + 3]!;
}

function parseCoseKey(value: CborValue): { publicKeyJwk: JsonWebKey; alg: number } {
  const map = cborMap(value, "credential public key");
  const kty = map.get(1);
  const alg = map.get(3);
  const crv = map.get(-1);
  const x = map.get(-2);
  const y = map.get(-3);
  if (kty !== 2 || alg !== -7 || crv !== 1) {
    throw new WebAuthnError("only ES256 (P-256) passkeys are supported");
  }
  if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
    throw new WebAuthnError("passkey public key is malformed");
  }
  return {
    alg: -7,
    publicKeyJwk: {
      kty: "EC",
      crv: "P-256",
      x: base64UrlEncode(x),
      y: base64UrlEncode(y),
      ext: true,
    },
  };
}

export async function verifyRegistration(input: {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}): Promise<RegistrationResult> {
  const response = input.response;
  if (!response || typeof response !== "object" || !response.response || typeof response.response !== "object") {
    throw new WebAuthnError("registration response is malformed");
  }
  if (response.type !== undefined && response.type !== "public-key") {
    throw new WebAuthnError("unexpected credential type");
  }
  const clientDataBytes = decodeB64(response.response.clientDataJSON, "clientDataJSON");
  parseClientData(clientDataBytes, "webauthn.create", input.expectedChallenge, input.expectedOrigin);
  const attestationBytes = decodeB64(response.response.attestationObject, "attestationObject");

  let attestation: Map<CborValue, CborValue>;
  try {
    attestation = cborMap(decodeCborExact(attestationBytes), "attestationObject");
  } catch {
    throw new WebAuthnError("attestationObject is malformed");
  }
  cborText(attestation.get("fmt"), "attestation format");
  // Attestation trust is not relied on: registration happens only after an
  // authenticated user session and the key is proven by later assertions.
  cborMap(attestation.get("attStmt"), "attestation statement");
  let authData: Uint8Array;
  try {
    authData = cborBytes(attestation.get("authData"), "authenticator data");
  } catch {
    throw new WebAuthnError("authenticator data is malformed");
  }
  if (authData.length < 55) throw new WebAuthnError("authenticator data is too short");
  await assertRpIdHash(authData, input.expectedRpId);

  const flags = authData[32]!;
  if ((flags & 0x01) === 0) throw new WebAuthnError("passkey user presence was not asserted");
  if ((flags & 0x04) === 0) throw new WebAuthnError("passkey user verification (biometric/PIN) is required");
  if ((flags & 0x40) === 0) throw new WebAuthnError("attested credential data is missing");
  const signCount = readU32(authData, 33);
  const backedUp = (flags & 0x10) !== 0;

  const aaguid = bytesToHex(authData.slice(37, 53));
  const credentialIdLength = (authData[53]! << 8) | authData[54]!;
  if (credentialIdLength < 16 || credentialIdLength > 1023) {
    throw new WebAuthnError("credential id length is invalid");
  }
  const credentialIdStart = 55;
  const credentialIdEnd = credentialIdStart + credentialIdLength;
  if (credentialIdEnd >= authData.length) throw new WebAuthnError("credential id is truncated");
  const credentialIdBytes = authData.slice(credentialIdStart, credentialIdEnd);
  const credentialId = base64UrlEncode(credentialIdBytes);

  let coseKey: CborValue;
  try {
    coseKey = decodeCbor(authData, credentialIdEnd).value;
  } catch {
    throw new WebAuthnError("credential public key is malformed");
  }
  const { publicKeyJwk, alg } = parseCoseKey(coseKey);

  const responseId = asString(response.id, "credential id");
  if (!constantTimeEqualStrings(responseId, credentialId)) {
    throw new WebAuthnError("credential id does not match authenticated data");
  }
  if (response.rawId !== undefined) {
    const rawId = asString(response.rawId, "rawId");
    if (!constantTimeEqualStrings(rawId, credentialId)) throw new WebAuthnError("rawId does not match credential id");
  }

  const transportsRaw = response.response.transports;
  const allowedTransports = new Set(["usb", "nfc", "ble", "internal", "hybrid"]);
  const transports: string[] = [];
  if (Array.isArray(transportsRaw)) {
    for (const transport of transportsRaw) {
      if (typeof transport === "string" && allowedTransports.has(transport) && !transports.includes(transport)) {
        transports.push(transport);
      }
    }
  }

  return { credentialId, publicKeyJwk, alg, signCount, aaguid, backedUp, transports };
}

function derLength(bytes: Uint8Array, offset: number): { length: number; offset: number } {
  if (offset >= bytes.length) throw new WebAuthnError("signature DER is truncated");
  const first = bytes[offset]!;
  if (first < 0x80) return { length: first, offset: offset + 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 2 || offset + 1 + count > bytes.length) {
    throw new WebAuthnError("signature DER length is invalid");
  }
  let length = 0;
  for (let i = 0; i < count; i += 1) length = length * 256 + bytes[offset + 1 + i]!;
  return { length, offset: offset + 1 + count };
}

function derIntegerToFixed(bytes: Uint8Array, offset: number, size: number): { value: Uint8Array; offset: number } {
  if (offset >= bytes.length || bytes[offset] !== 0x02) throw new WebAuthnError("signature DER integer is missing");
  const len = derLength(bytes, offset + 1);
  let start = len.offset;
  const end = start + len.length;
  if (end > bytes.length || len.length === 0) throw new WebAuthnError("signature DER integer is truncated");
  while (start < end - 1 && bytes[start] === 0) start += 1;
  const value = bytes.slice(start, end);
  if (value.length > size) throw new WebAuthnError("signature DER integer is too large");
  const fixed = new Uint8Array(size);
  fixed.set(value, size - value.length);
  return { value: fixed, offset: end };
}

/** WebAuthn ECDSA signatures are ASN.1 DER; WebCrypto expects raw r || s. */
export function ecdsaDerToRaw(signature: Uint8Array): Uint8Array {
  if (signature.length === 64) return signature;
  if (signature[0] !== 0x30) throw new WebAuthnError("signature is not a DER sequence");
  const body = derLength(signature, 1);
  if (body.offset + body.length !== signature.length) throw new WebAuthnError("signature DER length mismatch");
  const r = derIntegerToFixed(signature, body.offset, 32);
  const s = derIntegerToFixed(signature, r.offset, 32);
  if (s.offset !== signature.length) throw new WebAuthnError("signature DER has trailing data");
  const raw = new Uint8Array(64);
  raw.set(r.value, 0);
  raw.set(s.value, 32);
  return raw;
}

export async function verifyAssertion(input: {
  response: AssertionResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  credentialId: string;
  publicKeyJwk: JsonWebKey;
  alg: number;
  storedSignCount: number;
  expectedUserHandle?: string | string[];
}): Promise<AssertionResult> {
  const response = input.response;
  if (!response || typeof response !== "object" || !response.response || typeof response.response !== "object") {
    throw new WebAuthnError("assertion response is malformed");
  }
  if (response.type !== undefined && response.type !== "public-key") {
    throw new WebAuthnError("unexpected credential type");
  }
  if (input.alg !== -7 || input.publicKeyJwk.kty !== "EC" || input.publicKeyJwk.crv !== "P-256") {
    throw new WebAuthnError("unsupported passkey algorithm");
  }
  const responseId = asString(response.id, "credential id");
  if (!constantTimeEqualStrings(responseId, input.credentialId)) {
    throw new WebAuthnError("unknown passkey credential");
  }
  if (response.rawId !== undefined && !constantTimeEqualStrings(asString(response.rawId, "rawId"), input.credentialId)) {
    throw new WebAuthnError("rawId does not match credential");
  }

  const clientDataBytes = decodeB64(response.response.clientDataJSON, "clientDataJSON");
  parseClientData(clientDataBytes, "webauthn.get", input.expectedChallenge, input.expectedOrigin);
  const authData = decodeB64(response.response.authenticatorData, "authenticatorData");
  if (authData.length < 37) throw new WebAuthnError("authenticator data is too short");
  await assertRpIdHash(authData, input.expectedRpId);
  const flags = authData[32]!;
  if ((flags & 0x01) === 0) throw new WebAuthnError("passkey user presence was not asserted");
  if ((flags & 0x04) === 0) throw new WebAuthnError("passkey user verification (biometric/PIN) is required");
  const signCount = readU32(authData, 33);
  const backedUp = (flags & 0x10) !== 0;

  if (input.expectedUserHandle) {
    const expectedUserHandles = Array.isArray(input.expectedUserHandle)
      ? input.expectedUserHandle
      : [input.expectedUserHandle];
    const userHandle = response.response.userHandle;
    if (typeof userHandle === "string" && userHandle.length > 0) {
      let actual: string;
      try {
        actual = base64UrlEncode(decodeB64(userHandle, "userHandle"));
      } catch {
        throw new WebAuthnError("userHandle is malformed");
      }
      if (!expectedUserHandles.some((expected) => constantTimeEqualStrings(actual, expected))) {
        throw new WebAuthnError("passkey user handle did not match");
      }
    }
  }

  const signature = decodeB64(response.response.signature, "signature");
  let rawSignature: Uint8Array;
  try {
    rawSignature = ecdsaDerToRaw(signature);
  } catch (error) {
    if (error instanceof WebAuthnError) throw error;
    throw new WebAuthnError("signature encoding is invalid");
  }

  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "jwk",
      { kty: input.publicKeyJwk.kty, crv: input.publicKeyJwk.crv, x: input.publicKeyJwk.x, y: input.publicKeyJwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    throw new WebAuthnError("stored passkey public key is invalid");
  }
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes.buffer as ArrayBuffer));
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);
  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      rawSignature.buffer as ArrayBuffer,
      signedData,
    );
  } catch {
    valid = false;
  }
  if (!valid) throw new WebAuthnError("passkey signature verification failed");

  if ((input.storedSignCount > 0 || signCount > 0) && signCount <= input.storedSignCount) {
    throw new WebAuthnError("passkey signature counter did not increase");
  }
  return { newSignCount: Math.max(input.storedSignCount, signCount), backedUp };
}

export { sha256Base64Url };
