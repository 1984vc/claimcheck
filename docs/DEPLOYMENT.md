# Self-hosting Claimcheck

Claimcheck is a single Go binary with three roles:

- `vault` — control plane. Needs Postgres and the record key; serves `/v1/*`,
  approvals, the admin UI, and relay authorization.
- `relay` — data plane. Needs only `VAULT_URL` and `VAULT_RELAY_TOKEN`; proxies
  authenticated requests to upstream APIs/Postgres.
- `combined` — both roles in one process for local development and testing.

Official release images are published to GHCR:

- `ghcr.io/1984vc/claimcheck:<version>` — relay/combined (distroless, non-root)
- `ghcr.io/1984vc/claimcheck-vault:<version>` — vault with `cloudflared` bundled

Binaries for Linux and macOS (amd64/arm64) are attached to GitHub Releases. See
[RELEASING.md](./RELEASING.md) for artifact verification.

## Requirements

- PostgreSQL 16+ (Fly Managed Postgres or any managed/self-hosted Postgres).
- A public HTTPS endpoint for the vault, normally behind Cloudflare Tunnel and
  Cloudflare Access (or another authenticated reverse proxy that sets a
  verifiable identity header; Cloudflare Access is the supported path).
- A public HTTPS endpoint for each relay.
- A record key generated locally:

  ```sh
  claimcheck keygen --id kYYYYMMDD
  ```

  Store the JSON output as `VAULT_KEY_CURRENT` in your secret manager. Back it up
  securely; see [KEY_MANAGEMENT.md](./KEY_MANAGEMENT.md).

## Vault configuration

Minimum production configuration:

| Setting | Example / notes |
|---|---|
| `CLAIMCHECK_ROLE` | `vault` |
| `DATABASE_URL` | `postgres://user:pass@db:5432/claimcheck?sslmode=require` |
| `VAULT_KEY_CURRENT` | key JSON from `claimcheck keygen` (secret) |
| `VAULT_PUBLIC_URL` / `VAULT_PUBLIC_HOST` | `https://vault.example.com` / `vault.example.com` |
| `PROXY_PUBLIC_URL` / `PROXY_PUBLIC_HOST` | `https://relay.example.com` / `relay.example.com` |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` | `vault.example.com` / `https://vault.example.com` |
| `ACCESS_TEAM_DOMAIN` | `https://<team>.cloudflareaccess.com` |
| `ACCESS_AUD` | Access application audience tag (secret) |
| `ADMIN_EMAILS` | comma-separated bootstrap admin emails |
| `BLOCKED_UPSTREAM_HOSTS` | internal hostnames the relay must never reach |
| `ENVIRONMENT` | `production` |
| `HOST` / `PORT` | `127.0.0.1` / `8080` behind a local tunnel, or `0.0.0.0` in a container network |
| `TRUSTED_PROXIES` | proxy CIDRs trusted for client IP/forwarded headers (for example `127.0.0.1/32,::1/128` for a local cloudflared) |
| `CLOUDFLARE_TUNNEL_TOKEN` | optional; starts and supervises bundled `cloudflared` when present |

Protect human routes with Cloudflare Access: `/admin*`, `/account*`, `/approve*`,
`/api/admin*`, `/api/account*`, `/api/approve*`. Keep public docs and agent
routes reachable without login: `/`, `/guide`, `/guide/`, `/llms.txt`, `/docs`,
`/docs/`, `/health`, `/cli.mjs`, `/v1`, `/v1/*`, and `/assets/*`. Public docs
describe the project and API; authentication is for listing credentials and
requesting or using scoped access.

The vault verifies `Cf-Access-Jwt-Assertion` itself in addition to the edge
policy. In production, missing Access configuration fails closed. Bootstrap
admins are created on first login; invite other people from the admin UI (no
invite email is sent). Invited users add passkeys during onboarding.

## Relay configuration

| Setting | Example / notes |
|---|---|
| `CLAIMCHECK_ROLE` | `relay` |
| `VAULT_URL` | public vault origin, e.g. `https://vault.example.com` |
| `VAULT_RELAY_TOKEN` | per-relay token from Admin → Relays (secret) |
| `HOST` / `PORT` | `0.0.0.0` / `8080` |
| `TRUSTED_PROXIES` | edge/proxy CIDRs if behind a trusted proxy |

Do **not** put `DATABASE_URL`, `VAULT_KEY_CURRENT`, or `VAULT_KEY_PREVIOUS` on
the relay. The relay has a minimal public surface by design: `/health`, `/`, and
`/llms.txt` do not reveal the vault URL or serve an agent guide.

The vault's `PROXY_PUBLIC_URL` / `PROXY_PUBLIC_HOST` and the relay's public URL
should match; agents discover allowed relay URLs from the vault catalog.

## Docker Compose example

The repository includes a starting point in
[`docker-compose.example.yml`](../docker-compose.example.yml). It runs Postgres,
the vault, and the relay on one network. A production deployment still needs
TLS, Cloudflare Tunnel/Access, strong secrets, and durable backups; do not expose
the vault port directly to the internet.

## Health and verification

- Vault: `GET https://vault.example.com/health` — expect `ok:true`,
  `keyLoaded:true`, `accessConfigured:true`, and the expected `version`.
- Relay: `GET https://relay.example.com/health` — expect only
  `{"ok":true,"service":"claimcheck","role":"proxy"}`.
- Hosted CLI: `curl -fsSL https://vault.example.com/v1/cli.mjs -o grant.mjs`.

## Upgrades and backups

See [UPGRADING.md](./UPGRADING.md) for backup, migration, and rollback steps.
For the specific Fly grant deployment used by 1984, see
[FLY_GRANT.md](./FLY_GRANT.md).
