# Security policy

## Reporting a vulnerability

Please report security issues privately using GitHub's Security Advisory feature
for this repository ("Report a vulnerability"). Do not open a public issue or
include exploit details, credentials, or session tokens in a public discussion.

Include a minimal description, affected version/commit, and reproduction steps
or a proof of concept where possible. Please avoid accessing or modifying data
that does not belong to you.

## Supported versions

Security fixes are provided for the latest released minor version (currently
the `0.1.x` line). Pre-release tags and unreleased commits are not supported for
production use. See [CHANGELOG.md](./CHANGELOG.md) for release history.

## Scope and design notes

Claimcheck is a credential broker. The vault is the trust anchor for stored
credentials; the browser seals each connection locally with HPKE, Postgres stores
ciphertext plus public metadata, and there is no credential reveal endpoint. The
relay injects an upstream credential only after the vault authorizes a live,
granted session.

- **Human access:** Cloudflare Access is the human identity gate. The Go vault
  independently verifies the Access JWT (signature, issuer, audience, expiry,
  and `iat`) and fails closed in production when Access is not configured.
  `/admin` also requires the separate `ADMIN_EMAILS` / `ADMIN_SUBS` allowlist.
- **Role isolation:** the Go binary runs as `vault`, `relay`, or `combined`.
  The `relay` role holds no record key, no database credentials, and no admin
  surface; it calls the vault's authenticated `POST /v1/relay/authorize` with a
  per-relay token plus the active agent session token. On Fly, the grant vault
  has no public IPs and is reachable only through Cloudflare Tunnel + Access;
  the public relay app has its own hostname.
- **Minimal relay surface:** the relay's unauthenticated `/health`, `/`, and
  `/llms.txt` responses are deliberately minimal and neutral. They do not
  publish the vault URL, serve an agent guide, or redirect visitors to another
  system.
- **Agent tokens:** `va_...` tokens are long-lived (30 days by default) catalog
  tokens that can only read permitted catalog entries and create requests;
  `vs_...` tokens are short-lived, item-scoped session tokens that are
  delivered once and checked against ACLs on every call. Session delivery uses
  Postgres row locks; waiters wake through `LISTEN`/`NOTIFY`.
- **Limitations:** upstreams that echo request headers can reflect their own
  injected credential to the caller, so only bind credentials to trusted
  origins. Session tokens are bearer tokens (no proof-of-possession yet), so
  keep TTLs short and avoid logging tokens. For Postgres, use a least-privilege
  database role as the real permission boundary. Queues-based audit shipping is
  not built yet.
- **Operations:** the record key lives in Fly secrets on the vault app only and
  is write-only from the application. Back it up securely; see
  [docs/KEY_MANAGEMENT.md](./docs/KEY_MANAGEMENT.md) for rotation and recovery.
  Never place `VAULT_KEY_CURRENT`, `VAULT_KEY_PREVIOUS`, or `DATABASE_URL` on the
  relay app.

Never include real Cloudflare account IDs, zone IDs, Access audience tags, API
tokens, vault key JSON, or upstream credentials in reports, test fixtures, or
commits.
