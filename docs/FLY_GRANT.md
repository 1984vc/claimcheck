# Claimcheck grant vault on Fly + Cloudflare Tunnel

The Go binary in `cmd/claimcheck` is one codebase with separate runtime roles:

- `CLAIMCHECK_ROLE=vault` — the grant vault: holds `VAULT_KEY_CURRENT` / `VAULT_KEY_PREVIOUS`, reads/writes Fly Managed Postgres, serves the `/v1/*` agent API and the embedded TypeScript UI, and serves `/v1/relay/authorize` to relays. It has **no public Fly IP**.
- `CLAIMCHECK_ROLE=relay` — the public data-plane relay: holds only its `VAULT_URL` and `VAULT_RELAY_TOKEN`, no vault keys and no database access.
- `CLAIMCHECK_ROLE=combined` — both roles in one process (local development/testing).

## Fly deployment (`claimcheck-grant`)

`fly.grant.toml` and `Dockerfile.grant` build the vault role together with `cloudflared`. The app is created in the `1984` Fly organization, region `sjc`, with no `[http_service]` and no Fly public IPs. The vault listens on `127.0.0.1:8080` only (never on Fly's 6PN interface); `cloudflared` makes an outbound-only tunnel to Cloudflare for `claimcheck.1984vc.com` and forwards to `127.0.0.1:8080`.

Required Fly secrets on `claimcheck-grant`:

- `DATABASE_URL` — attached from Fly Managed Postgres (`fly mpg attach`)
- `VAULT_KEY_CURRENT` — JSON `{"id":"...","publicKey":"...","privateKey":"..."}` (generate with `go run ./cmd/claimcheck keygen --id <kid>`)
- `VAULT_KEY_PREVIOUS` — optional previous key during rotation
- `CLOUDFLARE_TUNNEL_TOKEN` — token for the named Cloudflare Tunnel
- `ACCESS_AUD` — Cloudflare Access application audience tag

Do not put `VAULT_KEY_*` or `DATABASE_URL` on the relay app.

Non-secret vars live in `fly.grant.toml`: `VAULT_PUBLIC_URL`, `PROXY_PUBLIC_URL`, `VAULT_PUBLIC_HOST`, `PROXY_PUBLIC_HOST`, `BLOCKED_UPSTREAM_HOSTS`, WebAuthn RP ID/origin, Access team domain, admin allowlist, TTLs, and `ENVIRONMENT=production`.

The vault applies Postgres migrations embedded in `internal/store/migrations/` on startup.

## Cloudflare Tunnel + Access

- Named tunnel `claimcheck-grant` with ingress `claimcheck.1984vc.com -> http://127.0.0.1:8080`.
- DNS CNAME `claimcheck.1984vc.com -> <tunnel-id>.cfargotunnel.com` (proxied).
- Access applications protect human routes and their API calls:
  - `/admin*`, `/account*`, `/approve*`
  - `/api/admin*`, `/api/account*`, `/api/approve*`
  - `/v1/catalog` and the rest of `/v1/*` remain public at the edge so agents can authenticate with `va_...` / `vs_...` / `vr_...`; the Go vault enforces its own auth/CSRF on protected routes.
- Public agent routes stay reachable for agents (no Access login):
  - `/`, `/guide`, `/guide/`, `/llms.txt`, `/docs`, `/docs/`, `/health`, `/cli.mjs`, `/v1`, `/v1/*`, `/assets/*`
  - Public docs explain the project and API contract; auth is required only for listing credentials (`/v1/catalog` with a `va_...` token), approvals, and using relay session tokens.
- The Go vault verifies `Cf-Access-Jwt-Assertion` (RS256, issuer, audience, expiry, and `iat`) on every human route as defense-in-depth. `mdp@1984.vc` is the first admin user and is auto-provisioned on first login.

## Relay deployment (`claimcheck-relay`)

`fly.toml` and `Dockerfile` package the `relay` role. The relay reaches the loopback-only vault through Cloudflare Tunnel at the public vault URL; `VAULT_URL` is a non-secret env var in `fly.toml` (do not use the vault's Fly-internal/6PN address). Required Fly secret:

- `VAULT_RELAY_TOKEN` — per-relay token provisioned under `Admin → Relays`

The relay's public surface is intentionally minimal:

- `GET /health` returns `{"ok":true,"service":"claimcheck","role":"proxy"}` only.
- `GET /` and `GET /llms.txt` return a short neutral plain-text message, with no vault URL, no agent guide, and no redirect.
- Authenticated data-plane routes are `/v1/http/*`, `/v1/sql/*`, and `/v1/pg/*` (WebSocket); they require a valid `vs_...` session token and call the vault for authorization on each request.

The relay app is public on its own hostname and has no vault keys or Postgres credentials.

## Local test

```sh
npm run build:web
go test -mod=vendor ./...
TEST_DATABASE_URL='postgres://...' go test -mod=vendor ./internal/vault -run TestEndToEnd -v
npm run test:relay
```

## Releases, upgrades, and rollback

Tagged releases publish static binaries and GHCR images; see
[docs/RELEASING.md](./RELEASING.md) and [docs/UPGRADING.md](./UPGRADING.md).
The Fly configs in this repository describe the 1984 grant deployment and can be
adapted to deploy a pinned GHCR image or a local build. Keep the vault on
loopback (`HOST=127.0.0.1`) with `TRUSTED_PROXIES=127.0.0.1/32,::1/128` when
cloudflared runs in the vault container. `/health` reports the running `version`,
`commit`, and `buildDate` for release verification.
