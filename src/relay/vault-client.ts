import type { VaultRpcBinding } from "../env";
import type { AuthorizeInput, AuthorizeResult } from "../shared/types";

/**
 * Relay-side client for the vault's authenticated HTTP authorization endpoint.
 * The relay never holds the record key or reads the connection registry.
 */
export class HttpVaultRpc implements VaultRpcBinding {
  private readonly endpoint: string;

  constructor(
    vaultUrl: string,
    private readonly relayToken: string,
    private readonly timeoutMs = 10_000,
  ) {
    this.endpoint = `${vaultUrl.replace(/\/+$/, "")}/v1/relay/authorize`;
  }

  async authorize(input: AuthorizeInput): Promise<AuthorizeResult> {
    const response = await fetch(this.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Vault-Relay-Token": this.relayToken,
      },
      body: JSON.stringify(input),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!response.ok) {
      throw new Error(`vault authorize failed with HTTP ${response.status}`);
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      throw new Error("vault authorize returned invalid JSON");
    }
    if (!body || typeof body !== "object" || typeof (body as { allow?: unknown }).allow !== "boolean") {
      throw new Error("vault authorize returned an invalid response");
    }
    return body as AuthorizeResult;
  }
}
