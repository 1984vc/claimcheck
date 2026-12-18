/**
 * Associated data binding a sealed record to its exact identity. The browser
 * and the Worker both call this with the same values before HPKE seal/open.
 */
export function recordAad(input: {
  connectionId: string;
  version: number;
  service: string;
  kind: string;
  kid: string;
}): Uint8Array {
  const text = [
    "secret-vault:record:v1",
    input.connectionId,
    String(input.version),
    input.service,
    input.kind,
    input.kid,
  ].join("\n");
  return new TextEncoder().encode(text);
}
