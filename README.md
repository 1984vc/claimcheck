> [!NOTE]
> **Pre-1.0 (0.1.x).** Claimcheck is under active development. Minor releases
> may still include breaking changes; see [CHANGELOG.md](./CHANGELOG.md) and
> [docs/UPGRADING.md](./docs/UPGRADING.md). Back up Postgres and your vault key
> before upgrading.

<p align="center">
  <img src="assets/icon.svg" width="96" height="96" alt="Claimcheck logo: a shield with a keyhole">
</p>

<h1 align="center">Claimcheck</h1>

<p align="center"><strong>Human-approved credential broker and egress proxy for agents.</strong></p>

<p align="center">
  <sub>Give agents short-lived, item-scoped access to APIs and Postgres<br>without ever handing them the raw credential.</sub>
</p>

<p align="center">
  <img alt="CI" src="https://github.com/1984vc/claimcheck/actions/workflows/ci.yml/badge.svg">
  <img alt="Release" src="https://img.shields.io/github/v/release/1984vc/claimcheck">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.27.5%2B-00ADD8">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-16%2B-4169E1">
  <img alt="Cloudflare Access" src="https://img.shields.io/badge/Cloudflare-Access-F38020">
  <img alt="Node.js 22.12 or newer" src="https://img.shields.io/badge/Node.js-22.12%2B-5FA04E">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-2ea043">
  <img alt="Status: pre-1.0" src="https://img.shields.io/badge/status-pre--1.0-ffb000">
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#releases-and-installation">Releases</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#cli-and-api">CLI and API</a> •
  <a href="#deploying">Deploy</a> •
  <a href="#project-layout">Layout</a> •
  <a href="#development">Development</a>
</p>

Claimcheck is a credential broker and egress proxy for agents. Instead of handing
an agent a long-lived API key or database password, a human approves an explicit
request in a browser, and the agent receives a short-lived session token that can
call upstream services only through a relay. The relay injects the stored
credential; the agent never sees the raw secret.

The active implementation is one Go codebase (`cmd/claimcheck`) with three
runtime roles: `vault`, `relay`, and `combined`. The vault holds the record key
and Postgres access, serves the embedded TypeScript UI and agent API, and is
reached through Cloudflare Tunnel + Access on Fly.io. The relay holds no keys and
no database credentials, asks the vault to authorize each request, and exposes
only a minimal public surface.

<details>
<summary>Contents</summary>

- [Screenshots](#screenshots)
- [Use it when, and when not to](#use-it-when-and-when-not-to)
- [Quick start](#quick-start)
- [Releases and installation](#releases-and-installation)
- [How it works](#how-it-works)
- [CLI and API](#cli-and-api)
- [Deploying](#deploying)
- [Configuration reference](#configuration-reference)
- [Security notes and design decisions](#security-notes-and-design-decisions)
- [Project layout](#project-layout)
- [Development](#development)
- [Releases and changelog](#releases-and-changelog)
- [License](#license)

</details>

## Screenshots

<p align="center">
  <img src="https://github.com/user-attachments/assets/b21fdd66-baca-45ad-9c23-557fb457881a" width="820" alt="Claimcheck approval page for a passkey-protected Cloudflare write request, showing the requester, reason, selected item, TTL, and approve and deny buttons.">
  <br>
  <sub>Approval page: review the exact items, capability, TTL, and passkey requirement before approving.</sub>
</p>

<p align="center"><sub>More screenshots (admin overview, connection form, mobile approval) coming soon.</sub></p>

## Use it when, and when not to

Use it when you want:

- **An agent to use a credential without ever seeing it.** The agent gets a
  short-lived `vs_...` session token; the relay injects the stored credential
  upstream and returns only the upstream response.
- **A human approval step for every session.** Requests are explicit item lists,
  the approval page shows exactly what is being requested, and items can require
  a fresh passkey assertion.
- **To add or rotate credentials without redeploying the relay.** The sealed
  connection lives in Postgres; the vault reads it at request time and existing
  sessions stay pinned to the version they were approved against.
- **A small, auditable deployment.** One Go codebase serves vault, relay, or both;
  the UI is TypeScript embedded in the binary; Postgres is the only datastore;
  Cloudflare Access provides the human identity gate.

Do not use it when you need:

- **A raw key or password for a client that cannot call a proxy.** Claimcheck is
  a relay, not a secret dispenser, and there is no reveal endpoint.
- **Proof-of-possession tokens.** `vs_...` session tokens are bearer tokens
  today. Keep TTLs short and revoke them when done.
- **A compliance-certified audit pipeline.** Audit events are stored in Postgres;
  queues-based audit shipping and external SIEM export are not built yet.

## Quick start

Requires Node.js 22.12+, Go 1.27.5+, and a PostgreSQL database. Everything below
runs locally and never touches production.

```sh
npm ci
npm run build:web

# Point this at a local Postgres database.
export DATABASE_URL="postgres://localhost/claimcheck?sslmode=disable"

# Generate a local record key, then export the JSON value.
export VAULT_KEY_CURRENT="$(go run ./cmd/claimcheck keygen --id kYYYYMMDD)"

# Local development auth (ignored outside development/test; requires the
# explicit opt-in flag so it is never enabled by accident).
export ENVIRONMENT=development
export ALLOW_INSECURE_DEV_AUTH=1
export DEV_AUTH_EMAIL=admin@example.com
export ADMIN_EMAILS=admin@example.com
export VAULT_PUBLIC_URL=http://localhost:8080
export VAULT_PUBLIC_HOST=localhost
export PROXY_PUBLIC_URL=http://localhost:8080
export PROXY_PUBLIC_HOST=localhost

go run ./cmd/claimcheck
```

Open <http://localhost:8080/admin>. The Go vault applies its embedded Postgres
migrations on startup. The default role is `vault`; use `CLAIMCHECK_ROLE=combined`
to serve a local relay in the same process.

For checks:

```sh
npm run typecheck
npm test          # builds web, runs Go unit tests and relay tests
npm run build     # build embedded web assets + dist/claimcheck binary
```

> [!NOTE]
> Local development and tests accept `DEV_AUTH_EMAIL` or the `X-Dev-Email`
> request header instead of a Cloudflare Access JWT, but only when
> `ENVIRONMENT=development` (or `test`) **and** `ALLOW_INSECURE_DEV_AUTH=1` are
> both set. That fallback is rejected when `ENVIRONMENT=production`.

## Releases and installation

Releases follow [Semantic Versioning](https://semver.org/) and are published on
[GitHub Releases](https://github.com/1984vc/claimcheck/releases) with:

- static binaries for Linux and macOS (`amd64`/`arm64`) with README and LICENSE
- a versioned standalone `grant.mjs` CLI artifact
- `SHA256SUMS`, an SPDX SBOM, and GitHub build-provenance attestations
- multi-arch container images in GHCR:
  - `ghcr.io/1984vc/claimcheck:<version>` (relay/combined)
  - `ghcr.io/1984vc/claimcheck-vault:<version>` (vault + `cloudflared`)

```sh
# Install the release CLI (verifies SHA256SUMS):
scripts/install-cli.sh 0.1.0

# Or install the CLI hosted by your own vault (preconfigured with its URLs):
curl -fsSL https://claimcheck.example.com/v1/cli.mjs -o ~/.local/bin/grant
chmod +x ~/.local/bin/grant
```

`claimcheck --version`, `grant --version`, the vault `/health` endpoint, the
admin sidebar, and image labels all report the build version. See
[docs/RELEASING.md](./docs/RELEASING.md) for the release process and
[CHANGELOG.md](./CHANGELOG.md) for notable changes.

## How it works

```mermaid
flowchart LR
  Admin["Admin browser"] -->|"HPKE sealed upload"| Vault["Vault (Go)<br/>/admin, /approve, /v1"]
  Agent["Agent"] -->|"va_... catalog token"| Vault
  Human["Human"] -->|"Cloudflare Access"| Tunnel["Cloudflare Tunnel"]
  Tunnel --> Vault
  Vault --> DB[("Postgres<br/>connections, ACLs, tokens, sessions, audit")]
  Agent -->|"vs_... session token"| Relay["Relay (Go)<br/>/v1/http, /v1/sql, /v1/pg"]
  Relay -->|"authorize"| Vault
  Relay -->|"injected credential"| Upstream["Upstream API or Postgres"]
```

- **Vault (`CLAIMCHECK_ROLE=vault`).** Serves the embedded TypeScript UI,
  approval pages, account pages, `/v1/*` agent API, and
  `POST /v1/relay/authorize`. It owns the record key, Postgres connection, Access
  verification, WebAuthn state, and session state. On Fly it has no public IP;
  traffic arrives through Cloudflare Tunnel.
- **Relay (`CLAIMCHECK_ROLE=relay`).** Handles `/v1/http/*`, `/v1/sql/*`, and
  `/v1/pg/*`. It forwards an HTTP request or runs a Postgres query only after the
  vault returns an allow plan, then injects the sealed upstream credential. It
  has no database connection, no record key, and no admin surface.
- **Postgres.** Stores the sealed connection registry, public metadata, users,
  ACLs, groups, audit events, agent tokens, relays, rate limits, and session
  rows. The vault applies migrations embedded in the binary at startup.
- **Sessions.** A session row is locked in Postgres for atomic one-time token
  delivery. Long-poll waiters and WebSocket clients wake through Postgres
  `LISTEN`/`NOTIFY`.
- **Combined (`CLAIMCHECK_ROLE=combined`).** Runs both roles in one process for
  local development and testing.

### Agent lifecycle

```mermaid
sequenceDiagram
    participant A as Agent
    participant H as Human
    participant V as Vault (Go)
    participant R as Relay (Go)
    participant U as Upstream

    A->>V: POST /v1/login {label}
    V-->>A: loginUrl + pollToken
    H->>V: Cloudflare Access sign-in and authorize
    A->>V: GET /v1/login/:id (Bearer pollToken)
    V-->>A: one-time va_... catalog token
    A->>V: GET /v1/catalog
    V-->>A: permitted connections and capabilities
    A->>V: POST /v1/requests {items, reason}
    V-->>A: approveUrl + pollToken
    H->>V: GET /approve/:id, then POST to approve
    A->>V: GET /v1/requests/:id?wait=55
    V-->>A: one-time vs_... session token
    A->>R: /v1/http or /v1/sql + X-Vault-Session
    R->>V: authorize(session, connection, method, path)
    V-->>R: allow + sealed plan
    R->>U: request with injected credential
    U-->>R: response
    R-->>A: response
```

The short version:

```text
1. POST /v1/login             { label, ttlDays? } -> loginUrl, pollUrl, pollToken
2. Human opens loginUrl, signs in through Cloudflare Access, and authorizes
3. GET /v1/login/:id          Bearer <pollToken> -> one-time va_... catalog token
4. GET /v1/whoami             Bearer <va_...> -> account, token label/expiry
5. GET /v1/catalog            Bearer <va_...> -> permitted connections, basePath hints, allowed relays + URLs
6. POST /v1/requests          Bearer <va_...> + explicit items, reason, label?
7. Show approveUrl; human approves in a browser (passkey if required)
8. GET /v1/requests/:id       Bearer <pollToken> (or ?wait=55, or wsUrl) -> one-time vs_...
9. Call the relay with X-Vault-Session: vs_... (or Authorization: Bearer vs_...)
10. POST /v1/revoke           { token: "vs_..." }
```

A `va_...` catalog token is valid for 30 days by default (1–90 days) and starts
when a human approves the login request. `/v1/catalog` is never available
without a token and returns only connections and capabilities permitted for
that user. A `vs_...` session token is scoped to the approved connections,
capabilities, and TTL; its TTL starts at approval, not at request creation.

Requests are explicit item lists, never bundles: approval grants only the
selected items. A request, approval, or session cannot contain two connections
with the same `service`. ACLs (direct user permissions and flat groups,
allow-only union) are checked at approval and again on every credential
release. Removing a permission or group membership, or suspending a user, stops
existing sessions on the next call. An admin kill switch halts proxy
authorization immediately.

The vault's session manager delivers the one-time `vs_...` token once, storing
only its SHA-256 hash, then enforces expiry and revocation. Token holders can
revoke their own session, and admins can revoke sessions from the admin UI.

### Write-only connections

An admin adds or rotates a connection in `/admin`. The browser gets only the
current public key from `/api/admin/seal-key`, then seals the connection JSON
with HPKE (RFC 9180: X25519 / HKDF-SHA256 / AES-256-GCM) before uploading it.
AAD binds the ciphertext to `(connection id, version, service, kind, key id)`.

Postgres stores the sealed version and public metadata: name, service,
capabilities, TTL limits, `requirePasskey`, and timestamps. Existing sessions
stay pinned to the version they were approved against until expiry or
revocation. There is no endpoint that reveals a stored credential. See
[Encryption key management](./docs/KEY_MANAGEMENT.md) for key setup, rotation,
rollback, and recovery.

### Human gate: Cloudflare Access

The vault host is an Access-protected application. Configure an Access policy
for the people who may use the vault (for example, a Google Workspace email
domain policy). The Go vault verifies the `Cf-Access-Jwt-Assertion` header on
every human route (signature, issuer, audience, expiry, and `iat`) and fails
closed when Access is not configured.

Configured admins (`ADMIN_EMAILS` / `ADMIN_SUBS`) are bootstrapped on first
login; everyone else must be invited by an admin from People & Access (no invite
email is sent). An invited user's first Access login starts onboarding, where
they can add one or more passkeys without an existing-passkey check. Finishing
onboarding requires at least one passkey and activates the account; only active
users can be added to groups or granted connection access.

Sensitive admin writes require a recent Access sign-in (within 15 minutes), with
styled reauth and logout pages. Once a user is active, adding or removing a
passkey requires authenticating with an existing passkey first; that step-up
verification is valid for 5 minutes. A connection can optionally require a fresh
passkey assertion at approval time.

### HTTP and SQL relay

For HTTP connections, the relay accepts `X-Vault-Session: vs_...` or
`Authorization: Bearer vs_...` and forwards the request to the connection's
sealed upstream origin. `<path>` is appended to the connection's `basePath` from
the catalog; a path that already includes `basePath` is also accepted without
double-prefixing.

The relay filters caller headers, refuses redirects, strips
`Set-Cookie`/CORS/hop-by-hop headers, caps body size and time, returns
`no-store` responses, and requires HTTPS DNS names checked against SSRF and
path-traversal rules.

The admin UI includes quick presets for **Fly Machines** (`https://api.machines.dev/v1/`, Bearer auth) and **Fly Registry** (`https://registry.fly.io/v2/`, Basic auth). The Fly Registry preset injects `Authorization: Basic <secret>` verbatim, so the connection secret must be `base64("x:<fly-token>")`, not the raw Fly token:

```bash
# macOS: copy base64("x:<fly-token>") to the clipboard
{ printf 'x:'; pbpaste | tr -d '\r\n'; } | base64 | tr -d '\r\n' | pbcopy
```

The admin UI rejects a Basic secret that does not decode to `username:password`.

For `kind: "postgres"` connections, use the SQL endpoint:

```http
POST https://relay.claimcheck.example.com/v1/sql/{connection}/query
X-Vault-Session: vs_<sessionId>.<secret>
Content-Type: application/json

{"sql": "select now() as now", "params": []}
```

The body also accepts `statements` (up to 20 statements) and optional `maxRows`
(default 1000, max 5000). The response is
`{"results":[{"columns":[...],"rows":[...],"rowCount":...,"truncated":...,"command":"..."}]}`.
SQL connections are sealed in the same write-only registry with host, port,
database, user, password, TLS mode (`verify-full` default), TTL limits, and
`requirePasskey`. Every Postgres connection exposes a single `write` capability
(`POST` / `sql` risk) and requires human browser approval. There is no
read-only SQL mode; use a least-privilege database role as the permission
boundary.

For full PostgreSQL sessions (`psql`, ORMs, `pg_dump`, transactions, extended
query protocol, `COPY`), the Go relay also exposes a WebSocket wire tunnel at
`GET /v1/pg/{connection}` (WebSocket upgrade). The hosted CLI wraps it in a
loopback-only local listener:

```sh
# after approving a Postgres write grant:
grant connect my-postgres --port 5433            # local self-signed TLS by default
psql "postgresql://claimcheck@127.0.0.1:5433/postgres?sslmode=require"

# or plain local TCP:
grant connect my-postgres --port 5433 --no-tls
psql "postgresql://claimcheck@127.0.0.1:5433/postgres?sslmode=disable"
```

Each local client connection gets its own WSS tunnel authenticated with the
active `vs_...` session token (sent in the first WebSocket text frame, or via
`X-Vault-Session`). The relay authorizes the connection with the vault in
`mode: "tunnel"` using the same Postgres `write` capability, connects to
Postgres with the sealed credentials and TLS mode, performs the upstream
PostgreSQL authentication handshake (`SCRAM-SHA-256`, MD5, or cleartext), and
then forwards raw protocol bytes. The database password never reaches the dev
box. Tunnels are bound by the grant expiry, re-checked for revocation/kill
switch every 30 seconds, and close cleanly on client disconnect or idle
timeout.

### Roles and host separation

`CLAIMCHECK_ROLE` selects one of three runtime roles:

- **`vault`**: control plane only. Owns Postgres, the record key, approvals,
  session state, the UI, and `/v1/*` including relay authorization. It has no
  public Fly IP in the grant deployment; external traffic arrives through
  Cloudflare Tunnel.
- **`relay`**: data plane only. Holds `VAULT_URL` and `VAULT_RELAY_TOKEN`, calls
  `POST /v1/relay/authorize`, and otherwise has no database or key access.
- **`combined`**: both roles in one process, intended for local development and
  testing.

A relay is provisioned in the vault admin UI (`Admin → Relays`) with its public
name and base URL, an explicit connection allowlist, and a one-time token. The
vault stores only the token's SHA-256 hash. Agents discover each connection's
allowed relays (name and URL) from `/v1/catalog`. The vault refuses to authorize
a connection unless the relay presents both its own token and an active
`vs_...` session token and the requested connection is assigned to that relay.

The relay's public roots are deliberately minimal: `GET /health` returns only
`{ok, service, role}`, and `GET /` and `GET /llms.txt` return a short neutral
message. The relay never publishes the vault URL or redirects unauthenticated
visitors to another system.

## CLI and API

Self-description is public on the **vault** and needs no login:

```text
GET  /  and  /guide           plain-text guide for curl; HTML for browsers
GET  /llms.txt                plain-text agent guide
GET  /docs                    public project + API docs (text/HTML/JSON)
GET  /v1, /v1/guide, /v1/docs structured JSON guide/docs
GET  /v1/cli.mjs              hosted zero-dependency CLI
GET  /health                  health + version/guide/docs/catalog URLs
```

Public docs and the guide require no login so agents can understand the project
and API before authenticating; authentication is required to list available
credentials and request scoped access.

Catalog responses include `authenticated`, `account`, `catalogScope`, `relays`
(active relays referenced by the permitted connections, each `{id,name,url}`),
`connections[].relays` (the relays allowed for that credential), `empty`,
`emptyReason`, and safe `basePath` hints, with `howTo` instructions.
`POST /v1/requests` requires a valid `va_...` token and only permits items the
user is permitted to approve; unauthorized and nonexistent items return the
same `400 unavailable_item` response.

| Agent endpoint | Auth | Purpose |
|---|---|---|
| `POST /v1/login` | public | Start a 30-day agent login flow |
| `GET /v1/login/:id` | `pollToken` | Poll login approval and receive `va_...` |
| `GET /v1/whoami` | `va_...` | Validate the catalog token and show expiry |
| `GET /v1/catalog` | `va_...` | List permitted connections, capabilities, and allowed relays (name + URL) |
| `POST /v1/requests` | `va_...` | Request explicit `(connection, capability)` items |
| `GET /v1/requests/:id` / `GET /v1/requests/:id/ws` | `pollToken` | Long-poll (`?wait=55`) or WebSocket delivery |
| `POST /v1/revoke` | session token | Revoke a `vs_...` session |
| `GET /v1/http/:connection/*` | `vs_...` | HTTP relay with injected credential |
| `POST /v1/sql/:connection/query` | `vs_...` | Postgres query relay |
| `GET /v1/pg/:connection` (WebSocket) | `vs_...` | Postgres wire tunnel (Go relay only) |

### Hosted and released CLI

```sh
# Hosted by your vault (preconfigured defaults):
curl -fsSL https://claimcheck.example.com/v1/cli.mjs \
  -o ~/.local/bin/grant && chmod +x ~/.local/bin/grant

# Or install a pinned GitHub release (set GRANT_URL / GRANT_RELAY_URL):
scripts/install-cli.sh 0.1.0
```

```sh
grant --version
grant login
grant whoami
grant catalog --service cloudflare
grant grant cloudflare-read:read --reason "inspect zones" --timeout 300
grant proxy cloudflare-read /client/v4/zones
grant sql my-postgres "select now()"
grant connect my-postgres --port 5433
grant wrangler cloudflare-deploy -- deploy
grant run cloudflare-read -- env
grant status
grant revoke
```

For non-interactive agent harnesses, create without blocking and run a waiter
in the background, so the agent resumes automatically when the human approves:

```sh
grant grant cloudflare-read:read --reason "inspect zones" --no-wait
grant wait grant --timeout 300
```

The CLI supports `--no-wait`, `--timeout <10-3600>` (default 300 seconds), and
`wait [grant|login]`, so an agent can show the human the approval link and
background a waiter instead of making the human reply "approved".

The CLI stores the 30-day `va_...` token and active session state under
`~/.config/claimcheck/<vault-host>.json` with mode `0600` and never prints
tokens in `status`. Prefer environment variables over CLI flags for tokens:
`GRANT_CATALOG_TOKEN`, `GRANT_SESSION_TOKEN`.

<details>
<summary>Raw HTTP examples</summary>

```http
GET https://relay.claimcheck.example.com/v1/http/{connection}/{path...}
X-Vault-Session: vs_<sessionId>.<secret>
```

For example, with a GitHub connection whose `basePath` is `/`:

```sh
curl -sS -H "X-Vault-Session: $TOKEN" \
  https://relay.claimcheck.example.com/v1/http/github-read/user
```

See the plain-text guide at `/` or `/llms.txt` on the vault for the full
sequence, worked examples, WebSocket push details, and SQL examples.

</details>

## Deploying

### Self-hosting (Docker / binaries / Fly)

See [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md) for generic deployment on any
host or Docker Compose, including required production configuration and the
release images in GHCR (`ghcr.io/1984vc/claimcheck:<version>` and
`ghcr.io/1984vc/claimcheck-vault:<version>`). Upgrade, backup, and rollback
procedures are in [docs/UPGRADING.md](./docs/UPGRADING.md).

### Fly grant vault (`claimcheck-grant`)

The grant vault is the Go `vault` role packaged with `cloudflared` by
`Dockerfile.grant` and configured by `fly.grant.toml`. It has no public Fly IPs;
Cloudflare Tunnel forwards `claimcheck.1984vc.com` to `127.0.0.1:8080`, and
Cloudflare Access protects human routes. See [docs/FLY_GRANT.md](./docs/FLY_GRANT.md)
for the full deployment record and Access path list.

Required Fly secrets on `claimcheck-grant`:

- `DATABASE_URL` — attached from Fly Managed Postgres
- `VAULT_KEY_CURRENT` — record key JSON (generate with
  `go run ./cmd/claimcheck keygen --id <kid>`)
- `CLOUDFLARE_TUNNEL_TOKEN` — token for the named Cloudflare Tunnel

Non-secret vars live in `fly.grant.toml`:

- `VAULT_PUBLIC_URL`, `PROXY_PUBLIC_URL`, `VAULT_PUBLIC_HOST`, `PROXY_PUBLIC_HOST`
- `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `ADMIN_EMAILS`, `ADMIN_SUBS`
- `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN`
- `BLOCKED_UPSTREAM_HOSTS`
- TTLs (`PENDING_TTL_SECONDS`, `DELIVERY_TTL_SECONDS`, `DEFAULT_TTL_SECONDS`)

The vault applies its embedded Postgres migrations on startup. `/health` should
report `"ok":true`, `"keyLoaded":true`, `"accessConfigured":true`,
`"role":"vault"`, and the expected `version`. Open
`https://claimcheck.1984vc.com/admin` to sign in through Cloudflare Access; the
first matching admin is provisioned automatically.

### Fly relay (`claimcheck-relay`)

The relay is the Go `relay` role packaged by `Dockerfile` and configured by
`fly.toml`. `VAULT_URL` is a non-secret env var in `fly.toml`; the only required
secret is the per-relay token:

```sh
fly secrets set -a claimcheck-relay \
  VAULT_RELAY_TOKEN="<relay token from Admin → Relays>"
fly deploy -c fly.toml -a claimcheck-relay
```

Release images are also published to GHCR; pin a version or digest when
deploying a release image, for example
`ghcr.io/1984vc/claimcheck:<version>` and
`ghcr.io/1984vc/claimcheck-vault:<version>`.

The relay's `/health` reports `{"ok":true,"service":"claimcheck","role":"proxy"}`.
Its `/` and `/llms.txt` return a minimal neutral message; never expose the vault
URL or add a guide link to the relay's unauthenticated responses.

## Configuration reference

| Variable / binding | Purpose |
|---|---|
| `CLAIMCHECK_ROLE` | Go runtime role: `vault`, `relay`, or `combined`. Defaults to `vault` unless relay credentials are present. |
| `DATABASE_URL` | Postgres URL required by the `vault` role. |
| `VAULT_KEY_CURRENT` | Required record key JSON: `{"id":"...","publicKey":"...","privateKey":"..."}`. |
| `VAULT_KEY_PREVIOUS` | Optional old record key during rotation. |
| `VAULT_PUBLIC_URL` / `VAULT_PUBLIC_HOST` | Public vault origin and host. |
| `PROXY_PUBLIC_URL` / `PROXY_PUBLIC_HOST` | Default public relay origin and host; published in catalog metadata. |
| `BLOCKED_UPSTREAM_HOSTS` | Additional upstream hosts refused by SSRF checks. |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | Cloudflare Access team domain and application AUD tag. Required in production. |
| `ADMIN_EMAILS` / `ADMIN_SUBS` | Admin allowlist for `/admin`; separate from ACLs. |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` | WebAuthn relying party; derived from `VAULT_PUBLIC_URL` when omitted. |
| `CLOUDFLARE_TUNNEL_TOKEN` | When set on the `vault` role, starts and supervises `cloudflared` in the container. |
| `CLOUDFLARED_PATH` / `DISABLE_TUNNEL` | Optional tunnel binary override / local disable flag. |
| `PENDING_TTL_SECONDS` / `DELIVERY_TTL_SECONDS` / `DEFAULT_TTL_SECONDS` | Approval, one-time delivery, and default grant TTLs. |
| `ALLOW_INSECURE_DEV_AUTH` | Required opt-in (`1`) for local development/test auth; ignored in production. |
| `DEV_AUTH_EMAIL` | Default development/test identity; requires `ALLOW_INSECURE_DEV_AUTH=1`; ignored in production. |
| `TRUSTED_PROXIES` | Comma-separated IPs/CIDRs whose `Fly-Client-IP`, `Cf-Connecting-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto` headers are trusted. Empty by default (use the transport peer address). |
| `VAULT_URL` / `VAULT_RELAY_TOKEN` | Relay-only settings for the vault authorize backend and per-relay secret. |
| `PORT` / `HOST` | Listen address; defaults to `8080` / `127.0.0.1` for the vault role and `0.0.0.0` for relay/combined. |
| `PG_TUNNEL_*` | Relay Postgres tunnel intervals (`RECHECK_MS`, `IDLE_MS`, `PING_MS`, `PONG_MS`, `HANDSHAKE_MS`, `AUTH_MS`). |

## Security notes and design decisions

- **Cloudflare Access replaces bespoke OAuth sign-in.** No browser OAuth code
  lives in the Go vault; Access provides the human identity gate and the vault
  verifies its JWT independently.
- **Referrer-Policy on HTML is `same-origin`** instead of `no-referrer`:
  Chromium turns form POST `Origin` into `null` under `no-referrer`, which
  would break the required Origin check. Cross-origin destinations still receive
  no referrer. JSON/API responses remain `no-referrer`. CSRF requires both the
  double-submit token and exact `Origin`; `Sec-Fetch-Site`, when present, must
  be `same-origin`.
- **Relay public surface is minimal.** The relay never advertises the vault URL,
  serves no agent guide, and never redirects unauthenticated visitors to another
  system. Only `/health` and a short neutral root/`llms.txt` message are public.
- **Upstream echo risk:** a connection bound to an upstream that echoes request
  headers can return its own injected credential to the caller. Only bind
  credentials to trusted origins; response-body redaction is not possible
  without breaking upstream payloads.
- **Cloudflare WAF `1010`:** a 403 HTML Cloudflare error `1010` on relay calls
  is an edge WAF/bot rejection, not a vault denial; set a `User-Agent` or use
  curl.
- **Audit logs and redaction:** never log `pollToken` or `vs_...` session
  tokens. The relay and vault log decision metadata without credentials or
  session tokens.
- **Bearer sessions are not proof-of-possession tokens.** Treat `vs_...` tokens
  as secrets, keep TTLs short, and revoke when done.

> [!WARNING]
> An upstream that echoes request headers can reflect its own injected
> credential to the caller. Only bind credentials to trusted origins.

Not yet built: queues-based audit shipping and proof-of-possession tokens.

See [SECURITY.md](./SECURITY.md) for reporting and security scope.

## Project layout

```text
cmd/claimcheck/             Go entrypoint: version, keygen, roles, cloudflared supervisor
internal/
  auth/                     Cloudflare Access JWT verification, admin checks, CSRF
  crypto/                   HPKE open/seal, keyring, previous-key rotation
  relay/                    HTTP/SQL relay, Postgres wire tunnel, vault authorize client
  session/                  Postgres session manager with LISTEN/NOTIFY wakeups
  shared/                   types, validation, SSRF/path/header policy, encoding
  store/                    Postgres store and embedded migrations
  vault/                    HTTP API, admin/account/approve routes, UI assets, WebAuthn
  version/                  build-time version/commit/build-date metadata
  webauthn/                 CBOR/COSE/ES256 verification and WebAuthn config
internal/store/migrations/  Postgres schema (embedded and auto-applied)
web/
  src/main.ts               TypeScript SPA for admin, account, approval, and agent guide
  src/aad.ts, src/hpke.ts   browser-side record AAD and HPKE sealing
  index.html, embed.go      shell and Go embed wrapper
  dist/                     generated embedded assets (app.js/css, guide.*, cli.mjs)
agent/
  cli.ts                    hosted/released zero-dependency CLI source
  guide.ts                  agent guide source (text, JSON, HTML)
scripts/
  build-web.mjs             build SPA and export guide/CLI placeholder assets
  build-go.mjs              build versioned dist/claimcheck binary
  build-relay.mjs           build versioned dist/relay binary for tests
  build-info.mjs            read VERSION / git metadata and Go ldflags
  export-static.ts          generate embedded guide and CLI assets
  check-version.mjs         verify VERSION, package.json, package-lock.json sync
  bump-version.mjs          bump version files before tagging
  release-notes.mjs         extract CHANGELOG section for a release tag
  install-cli.sh            checksum-verified CLI installer from GitHub Releases
test/relay/                 Go relay HTTP, SQL, and Postgres wire tunnel tests
docs/                       deployment, releasing, upgrading, Fly, key management
.github/workflows/          CI and tag-driven release workflows
VERSION, CHANGELOG.md       release version source and curated changelog
Dockerfile / fly.toml        relay image and Fly config
Dockerfile.grant / fly.grant.toml  grant vault image (with cloudflared) and Fly config
docker-compose.example.yml  self-hosting starting point
assets/                     Claimcheck icon
```

`web/dist` is embedded in the Go binary. After editing `agent/guide.ts`,
`agent/cli.ts`, `web/src/main.ts`, or CSS/assets, run `npm run build:web` so the
Go vault serves the updated files. Release builds inject version metadata from
`VERSION` via `scripts/build-go.mjs` or the release workflow.

To read the current Go code, start with these files in order:

1. `cmd/claimcheck/main.go` — role dispatch, listener, and tunnel supervisor.
2. `internal/vault/app.go` — vault routes, guide/CLI serving, and access checks.
3. `internal/session/session.go` — Postgres session lifecycle, one-time delivery,
   long-poll/WebSocket wakeups, and revocation.
4. `internal/relay/proxy.go` — public relay surface, HTTP execution, and SQL
   endpoint.
5. `internal/vault/service.go` — catalog, token parsing, authorization, and SSRF
   policy.

## Development

```sh
npm ci                    # install build/test dependencies (Node 22.12+; 24 recommended)
npm run build:web         # bundle the SPA and regenerate embedded guide/CLI assets
npm run typecheck         # TypeScript checks
go test -mod=vendor ./... # Go unit and vault tests
npm run test:relay        # Go relay + HTTP + SQL + Postgres wire tunnel tests
npm run build:go          # build dist/claimcheck with version metadata
npm run check:version     # verify VERSION/package files are in sync
```

For the Postgres end-to-end vault test:

```sh
TEST_DATABASE_URL='postgres://...' go test -mod=vendor ./internal/vault -run TestEndToEnd -v
```

> [!TIP]
> Local development uses a local Postgres database and the Go vault's development
> auth mode; no production bindings or real credentials are needed.

To add a new connection kind or capability rule, start in
`internal/shared/validation.go`; the browser form presets live in
`web/src/main.ts`.

## Releases and changelog

- Notable changes are recorded manually in [CHANGELOG.md](./CHANGELOG.md).
- Release/versioning policy and the tagging runbook are in
  [docs/RELEASING.md](./docs/RELEASING.md).
- Upgrade, backup, and rollback steps are in
  [docs/UPGRADING.md](./docs/UPGRADING.md).
- Contributing guidelines are in [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

MIT — see [LICENSE](./LICENSE).
