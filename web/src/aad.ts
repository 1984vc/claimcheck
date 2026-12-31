/**
 * Associated data binding a sealed record to its exact identity. The browser
 * seals with the same values the Go vault uses when decrypting.
 */
export interface RecordAadInput {
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  kid: string;
}

export function recordAad(input: RecordAadInput): Uint8Array {
  const text = [
    "claimcheck:record:v1",
    input.connectionId,
    String(input.version),
    input.service,
    input.kind,
    input.kid,
  ].join("\n");
  return new TextEncoder().encode(text);
}
