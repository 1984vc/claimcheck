import type { AuthorizeInput, AuthorizeResult, VaultRole } from "./shared/types";

export interface SecretsStoreSecretLike {
  get(): Promise<string>;
}

export type SecretBinding = string | SecretsStoreSecretLike | undefined;

export interface VaultRpcBinding {
  authorize(input: AuthorizeInput): Promise<AuthorizeResult>;
}

export interface Env {
  DB: D1Database;
  SESSIONS: DurableObjectNamespace;
  /** Present only in a proxy-only deployment; a private service binding to the vault Worker. */
  VAULT?: VaultRpcBinding;

  VAULT_ROLE?: VaultRole;
  ENVIRONMENT?: string;

  VAULT_KEY_CURRENT: SecretBinding;
  VAULT_KEY_PREVIOUS?: SecretBinding;

  VAULT_PUBLIC_URL?: string;
  PROXY_PUBLIC_URL?: string;
  VAULT_PUBLIC_HOST?: string;
  PROXY_PUBLIC_HOST?: string;
  BLOCKED_UPSTREAM_HOSTS?: string;
  /** Shared secret used by standalone relays to call /v1/relay/authorize. */
  VAULT_RELAY_TOKEN?: string;

  ACCESS_TEAM_DOMAIN?: string;
  ACCESS_AUD?: string;
  ADMIN_EMAILS?: string;
  ADMIN_SUBS?: string;

  /** WebAuthn relying party; derived from VAULT_PUBLIC_URL when omitted. */
  WEBAUTHN_RP_ID?: string;
  WEBAUTHN_ORIGIN?: string;

  PENDING_TTL_SECONDS?: string;
  DELIVERY_TTL_SECONDS?: string;
  DEFAULT_TTL_SECONDS?: string;

  /** Local development only; ignored in production. */
  DEV_AUTH_EMAIL?: string;
}
