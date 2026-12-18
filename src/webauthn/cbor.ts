export class CborError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CborError";
  }
}

export type CborValue = number | string | Uint8Array | boolean | null | CborValue[] | Map<CborValue, CborValue>;

const MAX_DEPTH = 16;

/**
 * Minimal definite-length CBOR decoder for WebAuthn attestation objects and
 * COSE keys. Indefinite lengths and floating point values are rejected.
 */
export function decodeCbor(bytes: Uint8Array, start = 0, depth = 0): { value: CborValue; offset: number } {
  if (depth > MAX_DEPTH) throw new CborError("CBOR nesting is too deep");
  if (start >= bytes.length) throw new CborError("unexpected end of CBOR");

  const initial = bytes[start]!;
  const major = initial >> 5;
  const additional = initial & 0x1f;
  let offset = start + 1;

  let argument: number;
  if (additional < 24) {
    argument = additional;
  } else if (additional === 24) {
    if (offset + 1 > bytes.length) throw new CborError("truncated CBOR length");
    argument = bytes[offset]!;
    offset += 1;
  } else if (additional === 25) {
    if (offset + 2 > bytes.length) throw new CborError("truncated CBOR length");
    argument = (bytes[offset]! << 8) | bytes[offset + 1]!;
    offset += 2;
  } else if (additional === 26) {
    if (offset + 4 > bytes.length) throw new CborError("truncated CBOR length");
    argument =
      bytes[offset]! * 0x1000000 + (bytes[offset + 1]! << 16) + (bytes[offset + 2]! << 8) + bytes[offset + 3]!;
    offset += 4;
  } else if (additional === 27) {
    if (offset + 8 > bytes.length) throw new CborError("truncated CBOR length");
    const high = bytes[offset]! * 0x1000000 + (bytes[offset + 1]! << 16) + (bytes[offset + 2]! << 8) + bytes[offset + 3]!;
    const low = bytes[offset + 4]! * 0x1000000 + (bytes[offset + 5]! << 16) + (bytes[offset + 6]! << 8) + bytes[offset + 7]!;
    argument = high * 0x100000000 + low;
    offset += 8;
    if (!Number.isSafeInteger(argument)) throw new CborError("CBOR integer is too large");
  } else {
    throw new CborError("indefinite or reserved CBOR length");
  }

  switch (major) {
    case 0:
      return { value: argument, offset };
    case 1:
      return { value: -1 - argument, offset };
    case 2: {
      if (offset + argument > bytes.length) throw new CborError("truncated CBOR byte string");
      const value = bytes.slice(offset, offset + argument);
      return { value, offset: offset + argument };
    }
    case 3: {
      if (offset + argument > bytes.length) throw new CborError("truncated CBOR text string");
      let value: string;
      try {
        value = new TextDecoder("utf-8", { fatal: true }).decode(bytes.slice(offset, offset + argument));
      } catch {
        throw new CborError("CBOR text is not UTF-8");
      }
      return { value, offset: offset + argument };
    }
    case 4: {
      if (argument > 4096) throw new CborError("CBOR array is too large");
      const value: CborValue[] = [];
      for (let i = 0; i < argument; i += 1) {
        const item = decodeCbor(bytes, offset, depth + 1);
        value.push(item.value);
        offset = item.offset;
      }
      return { value, offset };
    }
    case 5: {
      if (argument > 4096) throw new CborError("CBOR map is too large");
      const value = new Map<CborValue, CborValue>();
      for (let i = 0; i < argument; i += 1) {
        const key = decodeCbor(bytes, offset, depth + 1);
        offset = key.offset;
        const item = decodeCbor(bytes, offset, depth + 1);
        offset = item.offset;
        value.set(key.value, item.value);
      }
      return { value, offset };
    }
    case 6: {
      const tagged = decodeCbor(bytes, offset, depth + 1);
      return { value: tagged.value, offset: tagged.offset };
    }
    case 7: {
      switch (additional) {
        case 20:
          return { value: false, offset };
        case 21:
          return { value: true, offset };
        case 22:
          return { value: null, offset };
        default:
          throw new CborError("unsupported CBOR simple value");
      }
    }
    default:
      throw new CborError("unsupported CBOR type");
  }
}

export function decodeCborExact(bytes: Uint8Array): CborValue {
  const decoded = decodeCbor(bytes, 0);
  if (decoded.offset !== bytes.length) throw new CborError("trailing bytes after CBOR value");
  return decoded.value;
}

export function cborBytes(value: CborValue | undefined, label: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new CborError(`${label} must be a byte string`);
  return value;
}

export function cborText(value: CborValue | undefined, label: string): string {
  if (typeof value !== "string") throw new CborError(`${label} must be a text string`);
  return value;
}

export function cborMap(value: CborValue | undefined, label: string): Map<CborValue, CborValue> {
  if (!(value instanceof Map)) throw new CborError(`${label} must be a map`);
  return value;
}
