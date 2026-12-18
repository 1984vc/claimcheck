<img src="assets/icon.svg" width="64" height="64" alt="Secret Vault">

# Secret Vault

Secret Vault is a Cloudflare-native credential broker and egress proxy for agents.
Instead of giving an agent a long-lived API key, a human approves an explicit
request in a browser, and the agent receives a short-lived session token that
can call upstream services only through the relay. The relay injects the stored
credential; the agent never sees the raw secret.

It is a replacement for a self-hosted agent vault (inspired by Infisical Agent
Vault) built to run on Cloudflare's developer platform. There is no server,
container, database, or custom login service to operate. The whole product is a
Worker codebase plus D1, Durable Objects, Cloudflare Access, and one encryption
key.

## Screenshots

> **Screenshot placeholder** — add screenshots here. Suggested shots: admin
> overview, write-only connection form, approval page (desktop), and approval
> page (mobile).

## Why Cloudflare-native

Everything in Secret Vault maps to a Cloudflare primitive:

| Cloudflare building block | What it does here |
|---|---|
| **Workers** | Serves the vault UI/API and the relay from one codebase (combined mode by default, or split into vault and proxy Workers). |
| **D1** | Stores the sealed connection registry, public metadata, users, ACLs, groups, audit events, agent tokens, and rate limits. |
| **Durable Objects** | `VaultSession` owns request state: approval, item-level grants, one-time token delivery, expiry, and revocation. |
| **Cloudflare Access** | The human identity gate for `/admin`, `/approve/*`, `/account/*`, and agent login approvals. Use Google Workspace, another IdP, or an email policy; no OAuth broker to build. |
| **Workers secrets / Secrets Store** | Holds the single long-lived HPKE record key (`VAULT_KEY_CURRENT`, plus optional `VAULT_KEY_PREVIOUS` during rotation). No per-credential bindings. |
| **Cloudflare DNS, TLS, and custom domains** | Terminates public traffic for the vault and relay hostnames (`grant.example.com`, `relay.example.com`). |
| **D1-backed WebAuthn** | Optional passkeys for step-up approval; stored and verified by the Worker. |

That architecture buys the properties that matter for a credential broker:

- **Nothing to host or patch.** There is no origin server, reverse proxy, or
  database process. Removing per-credential Worker bindings also means adding
  or rotating a connection is a D1 write, not a deployment.
- **Credentials stay write-only.** The browser seals a connection body with HPKE
  to the vault public key before upload. D1 stores ciphertext and public
  metadata; there is no reveal endpoint.
- **Identity is delegated to Access.** The Worker verifies Cloudflare's signed
  JWT itself (signature, issuer, audience, expiry, and `iat`) and fails closed.
  `/admin` has a second, narrower admin allowlist.
- **The relay is stateless.** In split mode a proxy-only Worker has no D1,
  Durable Object, or key binding. In combined mode the two hostnames keep the
  data plane off the admin origin.
- **Everything scales at the edge.** Requests, approvals, sessions, and relay
  calls are ordinary Cloudflare requests with D1/Durable Object coordination.

## How it works

```text
 Admin browser                    Agent                         Human
   │ seals connection locally       │                              │
   ▼                               ▼                              ▼
 vault Worker (/admin, /account, /approve) ◄── request ────► Cloudflare Access
   │  D1: sealed versions + metadata, ACLs, audit, agent tokens
   │  Durable Object: requests, grants, one-time token delivery
   │  private VaultRpc (split mode): authorize one relay request
   ▼
 relay Worker (/v1/http/*, /v1/sql/*) ── injects credential ──► upstream API / Postgres
```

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
`Cf-Access-Jwt-Assertion` header on every human route and fails closed when
Access is not configured.

`/admin` also requires an identity on the separate `ADMIN_EMAILS` /
`ADMIN_SUBS` allowlist. Sensitive admin writes and passkey enrollment/removal
require a recent Access sign-in (within 15 minutes), with styled reauth and
logout pages. A connection can optionally require a fresh passkey assertion at
approval time.

### Agent lifecycle

```text
1. POST /v1/login             { label, ttlDays? } -> loginUrl, pollUrl, pollToken
2. Human opens loginUrl, signs in through Cloudflare Access, and authorizes
3. GET /v1/login/:id          Bearer <pollToken> -> 202 pending, 200 one-time va_... catalog token
4. GET /v1/whoami             Bearer <va_...> -> account, token label/expiry (401 if invalid/revoked)
5. GET /v1/catalog            Bearer <va_...> -> permitted connections/capabilities + basePath hints
6. POST /v1/requests          Bearer <va_...> + { items: [{ connection, capability, ttlSeconds? }], reason, label? }
7. Show approveUrl to the human; they approve in a browser (Access + passkey if required)
8. GET /v1/requests/:id       Bearer <pollToken> (or ?wait=55, or wsUrl) -> one-time vs_... token
9. Call the relay with X-Vault-Session: vs_... (or Authorization: Bearer vs_...)
10. POST /v1/revoke           { token: "vs_..." }
```

A `va_...` catalog token is valid for 30 days by default (1–90 days) and starts
when a human approves the login request. `/v1/catalog` is never available
without a token; it returns only connections and capabilities permitted for
that user. A `vs_...` session token is scoped to the approved connections,
capabilities, and TTL; its TTL starts at approval, not at request creation.

Requests are explicit item lists, never bundles: approval grants only the
selected items. A request, approval, or session cannot contain two connections
with the same `service`. ACLs (direct user permissions and flat groups,
allow-only union) are checked at approval and again on every credential
release. Removing a permission, group membership, or suspending a user stops
existing sessions on the next call.

The request's Durable Object delivers the one-time `vs_...` token once, storing
only its SHA-256 hash, then enforces expiry and revocation. Token holders can
revoke their own session. An admin kill switch halts proxy authorization
immediately.

### HTTP and SQL relay

The relay accepts `X-Vault-Session: vs_...` or `Authorization: Bearer vs_...`
and forwards the request to the connection's sealed upstream origin. `<path>`
is appended to the connection's `basePath` from the catalog; a path that already
includes `basePath` is also accepted without double-prefixing.

The relay filters caller headers, refuses redirects, strips
`Set-Cookie`/CORS/hop-by-hop headers, caps body size and time, returns
`no-store` responses, and requires HTTPS DNS names checked against SSRF and
path-traversal rules. In combined mode the data plane is served only on the
relay hostname.

For `kind: "postgres"` connections, use the SQL endpoint:

```text
POST https://relay.example.com/v1/sql/{connection}/query
X-Vault-Session: vs_<sessionId>.<secret>
Content-Type: application/json

{"sql": "select now() as now", "params": []}
```

The body also accepts `statements` (up to 20 statements) and optional `maxRows`
(default 1000, max 5000). The response is
`{"results":[{"columns":[...],"rows":[...],"rowCount":...,"truncated":...,"command":"..."}]}`.
SQL connections are sealed in the same write-only registry with host, port,
database, user, password, TLS mode (`verify-full` default), capabilities, TTL
limits, and `requirePasskey`. SQL capabilities are always treated as `sql` risk
and require human browser approval. Capability names containing `read` run in
a read-only transaction; use a least-privilege database role as the real SQL
permission boundary. A raw `psql` wire proxy is not built yet.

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

## Quick start (local development)

Requires Node.js 22.12 or newer.

```sh
npm install
cp .dev.vars.example .dev.vars
npm run keygen                         # copy the JSON value into VAULT_KEY_CURRENT in .dev.vars
npx wrangler d1 migrations apply secret-vault --local -c wrangler.local.jsonc
npm run dev                            # builds the browser bundle and starts Wrangler
```

Open <http://localhost:8787/admin>. Local development uses
`wrangler.local.jsonc`, so no production bindings are touched. In development
and tests only, authentication accepts `DEV_AUTH_EMAIL` (from `.dev.vars`) or
the `X-Dev-Email` request header instead of a Cloudflare Access JWT. That
fallback is rejected when `ENVIRONMENT=production`.

Checks:

```sh
npm test          # 31 tests: unit, WebAuthn, Access JWT, Worker/D1/DO end-to-end
npm run typecheck
```

## Deploying to Cloudflare

The repository does not include a real Cloudflare account, zone, D1 database,
Access application, or key configuration. Start from the template:

```sh
cp wrangler.example.jsonc wrangler.jsonc    # wrangler.jsonc is gitignored
```

### 1. Create the Cloudflare resources

1. Create the D1 database:

   ```sh
   npx wrangler d1 create secret-vault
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
npx wrangler d1 migrations apply secret-vault --remote -c wrangler.jsonc
npm run deploy
curl -sS https://grant.example.com/health
```

`/health` should report `"ok":true`, `"keyLoaded":true`, and
`"accessConfigured":true`. Then open `https://grant.example.com/admin`, sign in
through Cloudflare Access, add your first connection, grant access in
**Access**, and optionally enroll a passkey under `/account/passkeys`.

### Optional split deployment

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

### Deploying through the relay

`scripts/wrangler-relay.mjs` runs Wrangler through the relay using a vault
session that grants Cloudflare API access (including static asset uploads):

```sh
VAULT_SESSION="vs_..." \
VAULT_RELAY_URL="https://relay.example.com" \
VAULT_CONNECTION="<cloudflare-connection-id>" \
CLOUDFLARE_ACCOUNT_ID="<account-id>" \
node scripts/wrangler-relay.mjs deploy -c wrangler.jsonc --upload-source-maps=false --minify
```

## Agent API

Self-description (public, no login):

```text
GET  /                        plain-text guide for curl; HTML for browsers
GET  /llms.txt                plain-text agent guide
GET  /v1  and  /v1/guide      structured JSON guide
GET  /v1/cli.mjs              hosted zero-dependency CLI
GET  /health                  health + guide/catalog URLs
```

Catalog responses include `authenticated`, `account`, `catalogScope`, `empty`,
`emptyReason`, and safe `basePath` hints, with `howTo` instructions.
`POST /v1/requests` requires a valid `va_...` token and only permits items the
user is permitted to approve; unauthorized and nonexistent items return the
same `400 unavailable_item` response.

### Hosted CLI

```sh
curl -fsSL https://grant.example.com/v1/cli.mjs -o ~/.local/bin/grant && chmod +x ~/.local/bin/grant
grant login
grant whoami
grant catalog --service cloudflare
grant grant cloudflare-read:read --reason "inspect zones" --timeout 300
grant proxy cloudflare-read /client/v4/zones
grant sql my-postgres "select now()"
grant wrangler cloudflare-deploy -- deploy
grant run cloudflare-read -- env
grant status
grant revoke

# Non-interactive agent harness: create without blocking, then run wait in background
# so the agent resumes automatically as soon as the human clicks Approve:
grant grant cloudflare-read:read --reason "inspect zones" --no-wait
grant wait grant --timeout 300
```

The CLI supports `--no-wait`, `--timeout <10-3600>` (default 300 seconds), and
`wait [grant|login]`, so an agent can show the human the approval link and
background a waiter instead of making the human reply “approved”.

The CLI stores the 30-day `va_...` token and active session state under
`~/.config/secret-vault/<vault-host>.json` with mode `0600` and never prints
tokens in `status`. Prefer environment variables over CLI flags for tokens:
`GRANT_CATALOG_TOKEN`, `GRANT_SESSION_TOKEN`.

### Raw HTTP examples

```text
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

## Configuration reference

| Variable / binding | Purpose |
|---|---|
| `VAULT_ROLE` | `combined` (default), `vault`, or `proxy`. |
| `DB` | D1 binding; required for `vault` and `combined`. |
| `SESSIONS` | Durable Object binding (`VaultSession`); required for `vault` and `combined`. |
| `VAULT_KEY_CURRENT` | Required record key JSON for `vault` and `combined`; a Worker secret or Secrets Store binding. |
| `VAULT_KEY_PREVIOUS` | Optional old record key during rotation. |
| `VAULT_PUBLIC_URL` / `VAULT_PUBLIC_HOST` | Public vault origin and host. |
| `PROXY_PUBLIC_URL` / `PROXY_PUBLIC_HOST` | Public relay origin and host. |
| `BLOCKED_UPSTREAM_HOSTS` | Additional upstream hosts refused by SSRF checks. |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | Cloudflare Access team domain and application audience tag. Required in production. |
| `ADMIN_EMAILS` / `ADMIN_SUBS` | Admin allowlist for `/admin`; separate from ACLs. |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` | WebAuthn relying party; derived from `VAULT_PUBLIC_URL` when omitted. |
| `PENDING_TTL_SECONDS` / `DELIVERY_TTL_SECONDS` / `DEFAULT_TTL_SECONDS` | Request, one-time delivery, and default session TTLs. |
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

Not yet built: Cloudflare Queues-based audit shipping, proof-of-possession
tokens, and a raw `psql` wire proxy.

See [SECURITY.md](./SECURITY.md) for reporting and security scope.

## Layout

```text
src/index.ts             Worker entrypoint: role/hostname dispatch, VaultRpc, VaultSession
src/vault/app.ts         Hono control plane: agent API, approvals, admin UI/API
src/vault/service.ts     catalog, token parsing, single authorization path, SSRF hosts
src/vault/registry.ts    sealed connection add/rotate/revoke
src/vault/requests.ts    request creation, polling, revocation, rate limits
src/vault/agent-tokens.ts 30-day agent login/catalog token issuance
src/session.ts           Durable Object: approval, one-time delivery, token check, revoke
src/auth.ts              Cloudflare Access JWT verification + admin allowlist
src/passkeys.ts          passkey storage/challenges + WebAuthn ceremonies
src/webauthn/            CBOR/COSE/ES256 verification, WebAuthn config
src/guide.ts             public agent guide (text, HTML, JSON)
src/cli.ts               hosted agent CLI
src/crypto/              HPKE seal/open, keyring, previous-key rotation
src/shared/              types, validation, SSRF/path/header policy, encoding
src/proxy.ts             data-plane HTTP gateway + SQL auth/target handling
src/sql.ts               Postgres query execution for the /v1/sql endpoint
src/ui/                  server-rendered pages + browser sealing/WebAuthn client
migrations/              D1 schema migrations
docs/KEY_MANAGEMENT.md   record-key storage, rotation, rollback, and recovery runbook
scripts/                 client bundle, key generation, Wrangler-through-relay helper
test/                    unit, Access JWT, WebAuthn, and Worker/D1/DO integration tests
wrangler.example.jsonc   deployment template (copy to wrangler.jsonc)
wrangler.local.jsonc     local dev and tests
```

## Contributing

Issues and pull requests are welcome. Before opening a PR, run:

```sh
npm test && npm run typecheck
```

Please do not include real Cloudflare account IDs, zone IDs, Access audience
tags, emails, keys, or credentials in issues, commits, or test fixtures.

## License

MIT — see [LICENSE](./LICENSE).
