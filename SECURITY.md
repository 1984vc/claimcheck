# Security policy

## Reporting a vulnerability

Please report security issues privately using GitHub's Security Advisory feature
for this repository ("Report a vulnerability"). Do not open a public issue or
include exploit details, credentials, or session tokens in a public discussion.

Include a minimal description, affected version/commit, and reproduction steps
or a proof of concept where possible. Please avoid accessing or modifying data
that does not belong to you.

## Scope and design notes

Secret Vault is a credential broker. The vault is the trust anchor for stored
credentials; the browser seals each connection locally with HPKE, D1 stores
ciphertext plus public metadata, and there is no credential reveal endpoint.
The relay injects an upstream credential only after the vault authorizes a
live, granted session.

- **Human access:** Cloudflare Access is the human identity gate. The Worker
  independently verifies the Access JWT (signature, issuer, audience, expiry,
  and `iat`) and fails closed in production when Access is not configured.
  `/admin` also requires the separate `ADMIN_EMAILS` / `ADMIN_SUBS` allowlist.
- **Split-role isolation:** in a split deployment the proxy-only Worker holds
  no decryption key, D1 binding, or Durable Object binding; it calls the
  vault's private `VaultRpc` service binding for one request at a time. In the
  default combined deployment the same Worker serves both hostnames, with the
  relay limited to the relay hostname.
- **Agent tokens:** `va_...` tokens are long-lived (30 days by default) catalog
  tokens that can only read permitted catalog entries and create requests;
  `vs_...` tokens are short-lived, item-scoped session tokens that are
  delivered once and checked against ACLs on every call.
- **Limitations:** upstreams that echo request headers can reflect their own
  injected credential to the caller, so only bind credentials to trusted
  origins. Session tokens are bearer tokens (no proof-of-possession yet), so
  keep TTLs short and avoid logging tokens. For Postgres, use a least-privilege
  database role as the real permission boundary. Queues-based audit shipping is
  not built yet.
- **Operations:** the record key lives in Worker secrets or Secrets Store and
  is write-only from the application. Back it up securely; see
  [docs/KEY_MANAGEMENT.md](./docs/KEY_MANAGEMENT.md) for rotation and recovery.

Never include real Cloudflare account IDs, zone IDs, Access audience tags, API
tokens, vault key JSON, or upstream credentials in reports, test fixtures, or
commits.
