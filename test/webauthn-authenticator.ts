import type { AssertionResponseJSON, RegistrationResponseJSON } from "../src/webauthn/verify";

type CborEncodable = number | string | Uint8Array | boolean | null | CborEncodable[] | Map<CborEncodable, CborEncodable>;

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function b64url(bytes: Uint8Array | ArrayBuffer): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function cborHead(major: number, value: number): Uint8Array {
  if (value < 24) return new Uint8Array([(major << 5) | value]);
  if (value < 256) return new Uint8Array([(major << 5) | 24, value]);
  if (value < 65536) return new Uint8Array([(major << 5) | 25, value >> 8, value & 0xff]);
  return new Uint8Array([(major << 5) | 26, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
}

export function encodeCbor(value: CborEncodable): Uint8Array {
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error("only integer CBOR values are supported");
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    return concat(cborHead(3, bytes.length), bytes);
  }
  if (value instanceof Uint8Array) return concat(cborHead(2, value.length), value);
  if (value === false) return new Uint8Array([0xf4]);
  if (value === true) return new Uint8Array([0xf5]);
  if (value === null) return new Uint8Array([0xf6]);
  if (Array.isArray(value)) return concat(cborHead(4, value.length), ...value.map(encodeCbor));
  if (value instanceof Map) {
    const entries: Uint8Array[] = [];
    for (const [key, item] of value) entries.push(encodeCbor(key), encodeCbor(item));
    return concat(cborHead(5, value.size), ...entries);
  }
  throw new Error("unsupported CBOR value");
}

function derInteger(bytes: Uint8Array): Uint8Array {
  let index = 0;
  while (index < bytes.length - 1 && bytes[index] === 0) index += 1;
  let value: Uint8Array = bytes.slice(index);
  if (value[0]! & 0x80) value = concat(new Uint8Array([0]), value);
  return concat(new Uint8Array([0x02, value.length]), value);
}

function derSequence(parts: Uint8Array[]): Uint8Array {
  const body = concat(...parts);
  if (body.length >= 0x80) {
    return concat(new Uint8Array([0x30, 0x81, body.length]), body);
  }
  return concat(new Uint8Array([0x30, body.length]), body);
}

export function rawEcdsaToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) throw new Error("expected raw P-256 signature");
  return derSequence([derInteger(raw.slice(0, 32)), derInteger(raw.slice(32))]);
}

function u32(value: number): Uint8Array {
  return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
}

/** Software authenticator used only in tests. */
export class SoftAuthenticator {
  private constructor(
    private readonly keyPair: CryptoKeyPair,
    readonly credentialId: Uint8Array,
    private readonly x: Uint8Array,
    private readonly y: Uint8Array,
  ) {}

  static async create(): Promise<SoftAuthenticator> {
    const keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    if (!jwk.x || !jwk.y) throw new Error("missing P-256 coordinates");
    const credentialId = new Uint8Array(16);
    crypto.getRandomValues(credentialId);
    const decode = (value: string) => {
      const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      return bytes;
    };
    return new SoftAuthenticator(keyPair, credentialId, decode(jwk.x), decode(jwk.y));
  }

  get credentialIdBase64Url(): string {
    return b64url(this.credentialId);
  }

  async makeRegistration(input: {
    challenge: string;
    rpId: string;
    origin: string;
    userVerified?: boolean;
  }): Promise<RegistrationResponseJSON> {
    const clientDataBytes = new TextEncoder().encode(
      JSON.stringify({
        type: "webauthn.create",
        challenge: input.challenge,
        origin: input.origin,
        crossOrigin: false,
      }),
    );
    const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.rpId)));
    const flags = 0x01 | 0x40 | (input.userVerified === false ? 0 : 0x04);
    const aaguid = new Uint8Array(16);
    const credIdLength = new Uint8Array([(this.credentialId.length >> 8) & 0xff, this.credentialId.length & 0xff]);
    const coseKey = encodeCbor(
      new Map<CborEncodable, CborEncodable>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, this.x],
        [-3, this.y],
      ]),
    );
    const authData = concat(rpIdHash, new Uint8Array([flags]), u32(0), aaguid, credIdLength, this.credentialId, coseKey);
    const attestationObject = encodeCbor(
      new Map<CborEncodable, CborEncodable>([
        ["fmt", "none"],
        ["attStmt", new Map()],
        ["authData", authData],
      ]),
    );
    const id = this.credentialIdBase64Url;
    return {
      id,
      rawId: id,
      type: "public-key",
      response: {
        clientDataJSON: b64url(clientDataBytes),
        attestationObject: b64url(attestationObject),
        transports: ["internal"],
      },
    };
  }

  async makeAssertion(input: {
    challenge: string;
    rpId: string;
    origin: string;
    signCount?: number;
    userVerified?: boolean;
    userHandle?: string;
    tamperSignature?: boolean;
  }): Promise<AssertionResponseJSON> {
    const clientDataBytes = new TextEncoder().encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: input.challenge,
        origin: input.origin,
        crossOrigin: false,
      }),
    );
    const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.rpId)));
    const flags = 0x01 | (input.userVerified === false ? 0 : 0x04);
    const authData = concat(rpIdHash, new Uint8Array([flags]), u32(input.signCount ?? 1));
    const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
    const signatureRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        this.keyPair.privateKey,
        concat(authData, clientDataHash).buffer as ArrayBuffer,
      ),
    );
    let signature = rawEcdsaToDer(signatureRaw);
    if (input.tamperSignature) {
      signature = signature.slice();
      signature[signature.length - 1] = signature[signature.length - 1]! ^ 0x01;
    }
    const id = this.credentialIdBase64Url;
    return {
      id,
      rawId: id,
      type: "public-key",
      response: {
        clientDataJSON: b64url(clientDataBytes),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
        userHandle: input.userHandle ?? null,
      },
    };
  }
}

export { concat };
