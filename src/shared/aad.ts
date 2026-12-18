/**
 * Associated data binding a sealed record to its exact identity. The browser
 * and the Worker both call this with the same values before HPKE seal/open.
 */
export interface RecordAadInput {
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  kid: string;
}

function recordAadForDomain(domain: string, input: RecordAadInput): Uint8Array {
  const text = [
    domain,
    input.connectionId,
    String(input.version),
    input.service,
    input.kind,
    input.kid,
  ].join("\n");
  return new TextEncoder().encode(text);
}

export function recordAad(input: RecordAadInput): Uint8Array {
  return recordAadForDomain("claimcheck:record:v1", input);
}

/**
 * Domain separator used before the Claimcheck rename. Existing sealed records
 * remain readable until they are rotated; new records always use recordAad().
 */
export function legacyRecordAad(input: RecordAadInput): Uint8Array {
  return recordAadForDomain("secret-vault:record:v1", input);
}
