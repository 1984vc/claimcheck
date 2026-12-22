> [!WARNING]
> **Alpha software.** Claimcheck is early-stage and not ready for serious
> production use. Don't trust it with credentials you can't afford to lose.
> The API, data model, and deployment details may change.

<p align="center">
  <img src="assets/icon.svg" width="96" height="96" alt="Claimcheck logo: a shield with a keyhole">
</p>

<h1 align="center">Claimcheck</h1>

<p align="center"><strong>Human-approved credential broker and egress proxy for agents.</strong></p>

<p align="center">
  <sub>Give agents short-lived, item-scoped access to APIs and Postgres<br>without ever handing them the raw credential.</sub>
</p>

<p align="center">
  <img alt="Cloudflare Workers" src="https://img.shields.io/badge/Cloudflare-Workers-F38020">
  <img alt="Node.js 22.12 or newer" src="https://img.shields.io/badge/Node.js-22.12%2B-5FA04E">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-2ea043">
  <img alt="Status: alpha" src="https://img.shields.io/badge/status-alpha-ffb000">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> •
  <a href="#screenshots">Screenshots</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#cli-and-api">CLI and API</a> •
  <a href="#deploying-to-cloudflare">Deploy</a> •
  <a href="#project-layout">Layout</a> •
  <a href="#development">Development</a>
</p>

Claimcheck is a Cloudflare-native credential broker and egress proxy for agents.
Instead of giving an agent a long-lived API key, a human approves an explicit
request in a browser, and the agent receives a short-lived session token that
can call upstream services only through the relay. The relay injects the stored
credential; the agent never sees the raw secret.

It is a replacement for a self-hosted agent vault (inspired by Infisical Agent
Vault) built on Cloudflare Workers, D1, Durable Objects, and Cloudflare Access.
The vault, UI, approvals, and sealed credentials live on Cloudflare; the
stateless relay can run as a Worker or as a standalone Go service, for example
on Fly.io.

<details>
<summary>Contents</summary>

- [Screenshots](#screenshots)
- [Use it when, and when not to](#use-it-when-and-when-not-to)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Why Cloudflare-native](#why-cloudflare-native)
- [CLI and API](#cli-and-api)
- [Deploying to Cloudflare](#deploying-to-cloudflare)
- [Configuration reference](#configuration-reference)
- [Security notes and design deviations](#security-notes-and-design-deviations)
- [Project layout](#project-layout)
- [Development](#development)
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
  connection lives in D1; the Worker reads it at request time and existing
  sessions stay pinned to the version they were approved against.
- **A Cloudflare-native deployment.** One Worker codebase serves the vault,
  relay, admin UI, and agent API using D1, Durable Objects, and Access.

Do not use it when you need:

- **A raw key or password for a client that cannot call a proxy.** Claimcheck is
  a relay, not a secret dispenser, and there is no reveal endpoint.
- **Proof-of-possession tokens.** `vs_...` session tokens are bearer tokens
  today. Keep TTLs short and revoke them when done.
- **A compliance-certified audit pipeline.** Audit events are stored in D1;
  queues-based audit shipping and external SIEM export are not built yet.

## Quick start

Requires Node.js 22.12 or newer. Everything below runs locally against a local
D1 database and never touches a production binding.

```sh
npm install
cp .dev.vars.example .dev.vars && npm run keygen
# paste the VAULT_KEY_CURRENT JSON value into .dev.vars
npx wrangler d1 migrations apply claimcheck --local -c wrangler.local.jsonc
npm run dev
```

Open <http://localhost:8787/admin>. Local development uses
`wrangler.local.jsonc` and listens on port 8787. The first page you see is the
admin UI signed in as the `DEV_AUTH_EMAIL` address from `.dev.vars`.

> [!NOTE]
> Local development and tests accept `DEV_AUTH_EMAIL` or the `X-Dev-Email`
> request header instead of a Cloudflare Access JWT. That fallback is rejected
> when `ENVIRONMENT=production`.

For checks:

```sh
npm test          # unit, WebAuthn, Access JWT, and end-to-end Worker tests
npm run typecheck
```

## How it works

In the default combined mode, one Worker serves both the Access-protected vault
hostname and the public relay hostname. Split mode separates the same code into
a vault Worker and a stateless proxy Worker.

```mermaid
flowchart LR
  Admin["Admin browser"] -->|"HPKE sealed upload"| Vault["Vault Worker<br/>/admin, /approve"]
  Agent["Agent"] -->|"va_... catalog token"| Vault
  Human["Human"] -->|"Cloudflare Access"| Vault
  Vault --> D1[("D1<br/>connections, ACLs, tokens, audit")]
  Vault --> Sessions[("VaultSession DO<br/>requests, grants, one-time tokens")]
  Agent -->|"vs_... session token"| Relay["Relay Worker or Go<br/>/v1/http, /v1/sql, /v1/pg"]
  Relay -->|"authorize"| Vault
  Relay -->|"injected credential"| Upstream["Upstream API or Postgres"]
```

- **Vault Worker.** Serves the admin UI, approval pages, account pages, and agent
  API. It verifies Cloudflare Access JWTs and coordinates requests through
  Durable Objects.
- **Relay.** Handles `/v1/http/*` and `/v1/sql/*`. It forwards an HTTP request or
  runs a Postgres query only after the vault returns an allow plan, then injects
  the sealed upstream credential. In split mode it exposes no admin surface and
  has no D1, Durable Object, or key binding.
- **D1.** Stores the sealed connection registry, public metadata, users, ACLs,
  groups, audit events, agent tokens, and rate limits.
- **Durable Object.** `VaultSession` owns each request's approval state,
  item-level grants, one-time token delivery, expiry, and revocation.

### Agent lifecycle

```mermaid
sequenceDiagram
    participant A as Agent
    participant H as Human
    participant V as Vault Worker
    participant R as Relay Worker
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

The request's Durable Object delivers the one-time `vs_...` token once, storing
only its SHA-256 hash, then enforces expiry and revocation. Token holders can
revoke their own session, and admins can revoke sessions from the admin UI.

### Write-only connections

An admin adds or rotates a connection in `/admin`. The browser gets only the
current public key from `/admin/api/seal-key`, then seals the connection JSON
with HPKE (RFC 9180: X25519 / HKDF-SHA256 / AES-256-GCM) before uploading it.
AAD binds the ciphertext to `(connection id, version, service, kind, key id)`.

D1 stores the sealed version and public metadata: name, service, capabilities,
TTL limits, `requirePasskey`, and timestamps. Existing sessions stay pinned to
the version they were approved against until expiry or revocation. There is no
endpoint that reveals a stored credential. See
[Encryption key management](./docs/KEY_MANAGEMENT.md) for key setup, rotation,
rollback, and recovery.

### Human gate: Cloudflare Access

The vault host is an Access-protected self-hosted application. Configure an
Access policy for the people who may use the vault (for example, a Google
Workspace email-domain policy). The Worker verifies the
`Cf-Access-Jwt-Assertion` header on every human route (signature, issuer,
audience, expiry, and `iat`) and fails closed when Access is not configured.

`/admin` also requires an identity on the separate `ADMIN_EMAILS` / `ADMIN_SUBS`
allowlist. Sensitive admin writes and passkey enrollment/removal require a
recent Access sign-in (within 15 minutes), with styled reauth and logout pages.
A connection can optionally require a fresh passkey assertion at approval time.

### HTTP and SQL relay

For HTTP connections, the relay accepts `X-Vault-Session: vs_...` or
`Authorization: Bearer vs_...` and forwards the request to the connection's
sealed upstream origin. `<path>` is appended to the connection's `basePath` from
the catalog; a path that already includes `basePath` is also accepted without
double-prefixing.

The relay filters caller headers, refuses redirects, strips
`Set-Cookie`/CORS/hop-by-hop headers, caps body size and time, returns
`no-store` responses, and requires HTTPS DNS names checked against SSRF and
path-traversal rules. In combined mode the data plane is served only on the
relay hostname.

The admin UI includes quick presets for **Fly Machines** (`https://api.machines.dev/v1/`, Bearer auth) and **Fly Registry** (`https://registry.fly.io/v2/`, Basic auth).

For `kind: "postgres"` connections, use the SQL endpoint:

```http
POST https://relay.example.com/v1/sql/{connection}/query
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
query protocol, `COPY`), the standalone Go relay also exposes a WebSocket
wire tunnel at `GET /v1/pg/{connection}` (WebSocket upgrade). The hosted CLI
wraps it in a loopback-only local listener:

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
`X-Vault-Session`). The Fly relay authorizes the connection with the vault in
`mode: "tunnel"` using the same Postgres `write` capability, connects to
Postgres with the sealed credentials and TLS mode, performs the upstream
PostgreSQL authentication handshake (`SCRAM-SHA-256`, MD5, or cleartext), and
then forwards raw protocol bytes. The database password never reaches the dev
box. Tunnels are bound by the grant expiry, re-checked for revocation/kill
switch every 30 seconds, and close cleanly on client disconnect or idle
timeout. This endpoint is relay-only; the Cloudflare Worker returns `501`
`tunnel_unsupported_on_worker`.

### Roles and host separation

`VAULT_ROLE` selects one of three runtime roles; production usually runs one
`combined` Worker:

- **`combined`** (default): one Worker serves the Access-protected vault
  hostname and the public relay hostname. Vault routes and `/v1/http/*` /
  `/v1/sql/*` are separated by hostname.
- **`vault`**: control plane and the private `VaultRpc` credential-release RPC
  only. Owns D1, Durable Objects, and the record key.
- **`proxy`**: data plane only, calling the vault over a private service
  binding. A proxy-only deployment needs no D1, Durable Object, or key binding.
- **Standalone Go relay**: a Go service in `relay/`, running in a container or
  VM. It implements the HTTP/SQL data plane and terminates Postgres wire
  tunnels. It calls the vault's HTTP relay endpoint
  (`POST /v1/relay/authorize`) with its own per-relay secret provisioned and
  revocable in the admin UI (`Admin → Relays`). Each relay also has a public
  name and base URL, and is explicitly assigned the connections it may relay
  (many-to-many: a connection can be served by multiple relays, and a relay can
  serve multiple connections). The vault stores only the secret's hash; the
  relay must present that secret together with the active agent/machine session
  token, and the requested connection must be assigned to that relay. It has no
  Cloudflare bindings and no decryption key.

Cloudflare Workers cannot complete TLS to a Postgres server whose certificate
chains to a private CA, such as Supabase's `Supabase Intermediate 2021 CA`:
the Workers runtime always validates against public roots and ignores
`pg`'s `rejectUnauthorized` setting. For those databases, run the standalone
Go relay (for example on Fly.io). It supports `sslMode: "require"` with
encryption and without certificate verification, and `verify-full` using the
system CA roots. On the Worker relay, use only Postgres servers with a
publicly trusted certificate.

## Why Cloudflare-native

Everything in Claimcheck maps to a Cloudflare primitive:

| Cloudflare building block | What it does here |
|---|---|
| **Workers** | Serves the vault UI/API and the relay from one codebase (combined by default, or split into vault and proxy Workers). |
| **D1** | Stores the sealed connection registry, public metadata, users, ACLs, groups, audit events, agent tokens, and rate limits. |
| **Durable Objects** | `VaultSession` owns request state: approval, item-level grants, one-time token delivery, expiry, and revocation. |
| **Cloudflare Access** | The human identity gate for `/admin`, `/approve/*`, `/account/*`, and agent login approvals. Use Google Workspace, another IdP, or an email policy; no OAuth broker to build. |
| **Workers secrets / Secrets Store** | Holds the single long-lived HPKE record key (`VAULT_KEY_CURRENT`, plus optional `VAULT_KEY_PREVIOUS` during rotation). No per-credential bindings. |
| **Cloudflare DNS, TLS, and custom domains** | Terminates public traffic for the vault and relay hostnames (`grant.example.com`, `relay.example.com`). |
| **D1-backed WebAuthn** | Optional passkeys for step-up approval; stored and verified by the Worker. |

That architecture buys the properties that matter for a credential broker:

- **No database server or custom login service.** The vault is serverless on
  Cloudflare; adding or rotating a connection is a D1 write, not a relay
  deployment. The stateless relay can run at the edge on Workers or in a
  container when you need a different network/TLS stack.
- **Credentials stay write-only.** The browser seals a connection body with HPKE
  to the vault public key before upload. D1 stores ciphertext and public
  metadata; there is no reveal endpoint.
- **Identity is delegated to Access.** The Worker verifies Cloudflare's signed
  JWT itself and fails closed. `/admin` has a second, narrower admin allowlist.
- **The relay is stateless.** In split mode a proxy-only Worker has no D1,
  Durable Object, or key binding. In combined mode the two hostnames keep the
  data plane off the admin origin.
- **Everything scales at the edge.** Requests, approvals, sessions, and relay
  calls are ordinary Cloudflare requests with D1/Durable Object coordination.

## CLI and API

Self-description is public and needs no login:

```text
GET  /                        plain-text guide for curl; HTML for browsers
GET  /llms.txt                plain-text agent guide
GET  /v1  and  /v1/guide      structured JSON guide
GET  /v1/cli.mjs              hosted zero-dependency CLI
GET  /health                  health + guide/catalog URLs
```

Catalog responses include `authenticated`, `account`, `catalogScope`, `relays` (active relays referenced by the permitted connections, each `{id,name,url}`), `connections[].relays` (the relays allowed for that credential), `empty`,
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

### Hosted CLI

```sh
curl -fsSL https://grant.example.com/v1/cli.mjs \
  -o ~/.local/bin/grant && chmod +x ~/.local/bin/grant
```

```sh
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
GET https://relay.example.com/v1/http/{connection}/{path...}
X-Vault-Session: vs_<sessionId>.<secret>
```

For example, with a GitHub connection whose `basePath` is `/`:

```sh
curl -sS -H "X-Vault-Session: $TOKEN" \
  https://relay.example.com/v1/http/github-read/user
```

See the plain-text guide at `/` or `/llms.txt` for the full sequence, worked
examples, WebSocket push details, and SQL examples.

</details>

## Deploying to Cloudflare

The repository does not include a real Cloudflare account, zone, D1 database,
Access application, or key configuration. Start from the template:

```sh
cp wrangler.example.jsonc wrangler.jsonc    # wrangler.jsonc is gitignored
```

### 1. Create the Cloudflare resources

1. Create the D1 database:

   ```sh
   npx wrangler d1 create claimcheck
   ```

   Put the returned `database_id` into `wrangler.jsonc` under
   `d1_databases[0].database_id`.

2. Configure two custom domains in `routes`: a vault hostname
   (e.g. `grant.example.com`) and a relay hostname (e.g. `relay.example.com`).

3. Update the vars in `wrangler.jsonc`:

   - `VAULT_PUBLIC_URL`, `PROXY_PUBLIC_URL`, `VAULT_PUBLIC_HOST`,
     `PROXY_PUBLIC_HOST`, `WEBAUTHN_RP_ID`, and `WEBAUTHN_ORIGIN`
   - `BLOCKED_UPSTREAM_HOSTS` with the vault, relay, and Access hosts (the
     Worker also derives and blocks its configured hosts and Access team domain
     automatically)
   - `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and `ADMIN_EMAILS` / `ADMIN_SUBS`

### 2. Configure Cloudflare Access

Create a **self-hosted Access application** for the vault host (for example
`grant.example.com`):

- Add an allow policy for the people who should use the vault, such as a
  Google Workspace email-domain policy (`@example.com`) or explicit emails.
- Copy the application audience (AUD) tag to `ACCESS_AUD`.
- Set `ACCESS_TEAM_DOMAIN` to your Zero Trust team domain, for example
  `https://<your-team>.cloudflareaccess.com`.
- Add public path bypasses (or additional bypass applications) for the agent
  self-description, API, health, and static assets:

  ```text
  /, /llms.txt, /v1, /v1/*, /health, /assets/*
  ```

`/admin`, `/approve/*`, `/account/*`, and the rest of the UI stay
Access-protected. The Worker verifies the Access JWT independently and fails
closed; never rely on Access alone for authorization. Keep the `ADMIN_EMAILS` /
`ADMIN_SUBS` allowlist narrower than the Access policy.

Create a second Access application for the relay host (for example
`relay.example.com`) that bypasses everyone: the data plane authenticates only
with `X-Vault-Session` / `Authorization: Bearer vs_...`.

### 3. Install the record key

Generate a keypair locally:

```sh
npm run keygen -- kYYYYMMDD
```

Store the JSON as an encrypted Worker secret using the interactive prompt
(omit the value so Wrangler prompts instead of leaking it to shell history):

```sh
npx wrangler secret put VAULT_KEY_CURRENT -c wrangler.jsonc
```

Keep a backup in a password manager; a Worker secret cannot be read back. To
rotate later, bind the old key as `VAULT_KEY_PREVIOUS` and follow
[docs/KEY_MANAGEMENT.md](./docs/KEY_MANAGEMENT.md). A Secrets Store binding is
also supported for either key.

### 4. Apply migrations and deploy

```sh
npx wrangler d1 migrations apply claimcheck --remote -c wrangler.jsonc
npm run deploy
curl -sS https://grant.example.com/health
```

`/health` should report `"ok":true`, `"keyLoaded":true`, and
`"accessConfigured":true`. Then open `https://grant.example.com/admin`, sign in
through Cloudflare Access, add your first connection, grant access in
**People & Access**, and optionally enroll a passkey under `/account/passkeys`.

<details>
<summary>Optional split deployment</summary>

For stronger isolation, deploy the same codebase twice:

- Vault role: `VAULT_ROLE=vault`, with D1, Durable Objects, keys, and the
  vault UI/API host.
- Proxy role: `VAULT_ROLE=proxy`, with only a service binding to the vault:

```jsonc
"services": [
  { "binding": "VAULT", "service": "<vault-worker-name>", "entrypoint": "VaultRpc" }
]
```

The proxy deployment has no D1, Durable Object, or key binding. Its code calls
`env.VAULT.authorize(...)`, a private `WorkerEntrypoint` RPC that is never
mounted on the vault's public `fetch()` handler.

</details>

### Standalone relay on Go / Fly.io

The same data plane is also packaged as a standalone Go service (single static
binary). The vault keeps the record key, D1, Durable Objects, approvals, and
admin UI; the relay holds only the short-lived execution-plan request path.

1. In the vault admin UI, open **Admin → Relays**, create a relay with its
   public name and base URL, select the credentials it may relay, and copy its
   one-time token. The vault stores only the token's SHA-256 hash. You can edit
   the name, URL, and credential allowlist, and rotate or revoke each relay
   independently; no shared Worker secret is used for `/v1/relay/authorize`.
   Sketch: relay secrets are global per relay; a connection can be tied to
   multiple relays. Agents discover each connection's allowed relays (name and
   URL) from `/v1/catalog`.
2. Run the relay with its provisioned token:

```sh
VAULT_URL="https://grant.example.com" \
VAULT_RELAY_TOKEN="<relay token from Admin → Relays>" \
npm run build:relay && npm run relay:start
```

`PORT` defaults to `8080`, `HOST` to `0.0.0.0`. The relay calls
`POST ${VAULT_URL}/v1/relay/authorize` and returns only the execution plan for
one request; it never reads D1 or the record key. Authorization requires the
relay's own secret, the agent/machine's active session token, and an assignment
allowing that relay to relay the requested connection. Postgres wire tunnels are
available at `wss://<relay-host>/v1/pg/{connection}` and can be tuned with
`PG_TUNNEL_RECHECK_MS` (default `30000`), `PG_TUNNEL_IDLE_MS` (default
`900000`), `PG_TUNNEL_PING_MS` (default `25000`), `PG_TUNNEL_PONG_MS`
(default `15000`), and `PG_TUNNEL_HANDSHAKE_MS` (default `12000`).

The repository includes a multi-stage `Dockerfile` (Go build with vendored
modules into a nonroot distroless runtime) and `fly.toml`. On Fly.io:

```sh
fly secrets set -a claimcheck-relay VAULT_URL="https://grant.example.com" \
  VAULT_RELAY_TOKEN="<relay token from Admin → Relays>"
fly deploy -a claimcheck-relay
```

Set `/health` as the health check if desired; it reports `role: "proxy"`.
Point the relay hostname at the Fly app, or keep Cloudflare's relay Worker for
HTTP-only deployments and use Fly for Postgres workloads that need the Go
relay's TLS stack or wire tunnel.

<details>
<summary>Deploying through the relay</summary>

`scripts/wrangler-relay.mjs` runs Wrangler through the relay using a vault
session that grants Cloudflare API access (including static asset uploads):

```sh
VAULT_SESSION="vs_..." \
VAULT_RELAY_URL="https://relay.example.com" \
VAULT_CONNECTION="<cloudflare-connection-id>" \
CLOUDFLARE_ACCOUNT_ID="<account-id>" \
node scripts/wrangler-relay.mjs deploy -c wrangler.jsonc \
  --upload-source-maps=false --minify
```

</details>

## Configuration reference

| Variable / binding | Purpose |
|---|---|
| `VAULT_ROLE` | `combined` (default), `vault`, or `proxy`. |
| `DB` | D1 binding; required for `vault` and `combined`. |
| `SESSIONS` | Durable Object binding (`VaultSession`); required for `vault` and `combined`. |
| `VAULT_KEY_CURRENT` | Required record key JSON for `vault` and `combined`; a Worker secret or Secrets Store binding. |
| `VAULT_KEY_PREVIOUS` | Optional old record key during rotation. |
| `VAULT_PUBLIC_URL` / `VAULT_PUBLIC_HOST` | Public vault origin and host. |
| `PROXY_PUBLIC_URL` / `PROXY_PUBLIC_HOST` | Default/fallback public relay origin and host. Per-relay URLs are stored in `Admin → Relays` and published in `/v1/catalog`. |
| `BLOCKED_UPSTREAM_HOSTS` | Additional upstream hosts refused by SSRF checks. |
| `VAULT_RELAY_TOKEN` (relay process only) | Per-relay secret provisioned in `Admin → Relays`; sent as `X-Vault-Relay-Token` to `/v1/relay/authorize` together with the agent/machine session token. |
| `VAULT_URL` / `PORT` / `HOST` | Standalone relay settings for the vault origin and listen address. |
| `PG_TUNNEL_*` | Standalone Go relay Postgres tunnel intervals (`RECHECK_MS`, `IDLE_MS`, `PING_MS`, `PONG_MS`, `HANDSHAKE_MS`, `AUTH_MS`). |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | Cloudflare Access team domain and application audience tag. Required in production. |
| `ADMIN_EMAILS` / `ADMIN_SUBS` | Admin allowlist for `/admin`; separate from ACLs. |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` | WebAuthn relying party; derived from `VAULT_PUBLIC_URL` when omitted. |
| `PENDING_TTL_SECONDS` / `DELIVERY_TTL_SECONDS` | Request-approval and one-time-delivery TTLs. |
| `DEV_AUTH_EMAIL` | Local development only; ignored in production. |

## Security notes and design deviations

- **Cloudflare Access replaces bespoke OAuth sign-in.** No browser OAuth code
  lives in this repo; Access provides the human identity gate and the Worker
  verifies its JWT independently.
- **Referrer-Policy on HTML is `same-origin`** instead of `no-referrer`:
  Chromium turns form POST `Origin` into `null` under `no-referrer`, which
  would break the required Origin check. Cross-origin destinations still receive
  no referrer. JSON/API responses remain `no-referrer`. CSRF requires both the
  double-submit token and exact `Origin`; `Sec-Fetch-Site`, when present, must
  be `same-origin`.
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

Not yet built: Cloudflare Queues-based audit shipping and proof-of-possession
tokens.

See [SECURITY.md](./SECURITY.md) for reporting and security scope.

## Project layout

```text
src/
  index.ts             Worker entrypoint, role/hostname dispatch, VaultRpc, VaultSession
  env.ts               Worker bindings and environment variables
  auth.ts              Cloudflare Access JWT verification + admin allowlist
  db.ts                D1 queries, ACL resolution, audit, rate limits
  http.ts              response helpers, CSRF, client IP
  session.ts           Durable Object: approval, one-time delivery, token check, revoke
  passkeys.ts          passkey storage/challenges + WebAuthn ceremonies
  proxy.ts             data-plane HTTP gateway + SQL auth/target handling
  sql.ts               Postgres query execution for the /v1/sql endpoint
  relay/               standalone Go relay, HTTP vault client, Postgres wire tunnel
  guide.ts             public agent guide (text, HTML, JSON)
  cli.ts               hosted agent CLI
  vault/
    app.ts             Hono control plane: agent API, approvals, admin UI/API
    service.ts         catalog, token parsing, authorization, SSRF hosts
    registry.ts        sealed connection add/rotate/revoke
    requests.ts        request creation, polling, revocation, rate limits
    agent-tokens.ts    30-day agent login/catalog token issuance
    helpers.ts         JSON request body parsing helper
  webauthn/            CBOR/COSE/ES256 verification and WebAuthn config
  crypto/              HPKE seal/open, keyring, previous-key rotation
  shared/              types, validation, SSRF/path/header policy, encoding
  ui/                  server-rendered pages + browser sealing/WebAuthn client
migrations/            D1 schema migrations
docs/KEY_MANAGEMENT.md record-key storage, rotation, rollback, and recovery runbook
scripts/               client/relay bundles, key generation, Wrangler-through-relay helper
test/                  unit, Access JWT, WebAuthn, Worker/D1/DO, and Go relay integration tests
Dockerfile / fly.toml  standalone Go relay image and Fly.io config
go.mod / go.sum / vendor/  Go relay dependencies (vendored for reproducible builds)
wrangler.example.jsonc deployment template (copy to wrangler.jsonc)
wrangler.local.jsonc   local dev and tests
assets/                Claimcheck icon
```

This tree leaves out generated `public/assets`, dependencies, and deployment
configs (`wrangler.jsonc`, `wrangler.falkens.jsonc`) that are gitignored.

To read the code, start with these files in order:

1. `src/index.ts` — how requests are routed by role and hostname.
2. `src/vault/app.ts` — the vault routes, approvals, and admin API.
3. `src/session.ts` — the request/session state machine and one-time delivery.
4. `src/proxy.ts` and `src/vault/service.ts` — how a relay request is
   authorized and forwarded.

## Development

```sh
npm test                  # unit, WebAuthn, Access JWT, and end-to-end tests
npm run test:relay        # Go relay + HTTP proxy + SQL + Postgres wire tunnel tests
npm run typecheck         # TypeScript checks
npm run build:client      # bundle the browser UI into public/assets/app.js
npm run dev               # local Wrangler dev on http://localhost:8787
```

> [!TIP]
> Local development uses `wrangler.local.jsonc` and a local D1 database. No
> production bindings or real credentials are needed.

To add a new connection kind or capability rule, start in
`src/shared/validation.ts` and `src/vault/registry.ts`; the browser form
presets live in `src/ui/client.ts`.

## License

MIT — see [LICENSE](./LICENSE).
