# Claimcheck grant vault on Fly + Cloudflare Tunnel

The Go binary in `cmd/claimcheck` is one codebase with separate runtime roles:

- `CLAIMCHECK_ROLE=vault` — the grant vault: holds `VAULT_KEY_CURRENT` / `VAULT_KEY_PREVIOUS`, reads/writes Fly Managed Postgres, serves the `/v1/*` agent API and the embedded TypeScript UI, and serves `/v1/relay/authorize` to relays. It has **no public Fly IP**.
- `CLAIMCHECK_ROLE=relay` — the public data-plane relay: holds only its `VAULT_RELAY_TOKEN`, no vault keys and no database access.
- `CLAIMCHECK_ROLE=combined` — both roles in one process (local development/testing).

## Fly deployment (`claimcheck-grant`)

`fly.grant.toml` and `Dockerfile.grant` build the vault role together with `cloudflared`.
The app is created in the `1984` Fly organization, region `sjc`, with no `[http_service]` and no Fly public IPs. `cloudflared` makes an outbound-only tunnel to Cloudflare for `claimcheck.1984vc.com` and forwards to `127.0.0.1:8080`.

Required Fly secrets on `claimcheck-grant`:

- `DATABASE_URL` — attached from Fly Managed Postgres (`fly mpg attach`)
- `VAULT_KEY_CURRENT` — JSON `{"id":"...","publicKey":"...","privateKey":"..."}` (generate with `claimcheck keygen --id <kid>`)
- `VAULT_KEY_PREVIOUS` — optional previous key during rotation
- `CLOUDFLARE_TUNNEL_TOKEN` — token for the named Cloudflare Tunnel
- `ACCESS_TEAM_DOMAIN` — e.g. `https://<team>.cloudflareaccess.com`
- `ACCESS_AUD` — Access application AUD for `claimcheck.1984vc.com`
- `ADMIN_EMAILS` — comma-separated admin emails (`mdp@1984.vc`)

Non-secret vars live in `fly.grant.toml` (`VAULT_PUBLIC_URL`, `PROXY_PUBLIC_URL`, WebAuthn RP ID/origin, TTLs, blocked hosts).

## Cloudflare Tunnel + Access

- Named tunnel `claimcheck-grant` with ingress `claimcheck.1984vc.com -> http://127.0.0.1:8080`.
- DNS CNAME `claimcheck.1984vc.com -> <tunnel-id>.cfargotunnel.com` (proxied).
- Access applications protect human routes and their API calls:
  - `/admin*`, `/account*`, `/approve*`
  - `/api/admin*`, `/api/account*`, `/api/approve*`
- Public agent routes stay reachable for agents (still authenticated by `va_...`, `vs_...`, `vr_...`):
  - `/`, `/health`, `/llms.txt`, `/cli.mjs`, `/v1/*`, `/assets/*`
- Go verifies `Cf-Access-Jwt-Assertion` (RS256, issuer/audience/expiry) on every human route as defense-in-depth. `mdp@1984.vc` is the first admin user and is auto-provisioned on first login.

## Local test

```sh
npm run build:web
go test ./...
TEST_DATABASE_URL='postgres://...' go test ./internal/vault -run TestEndToEnd -v
npm run test:relay
```
