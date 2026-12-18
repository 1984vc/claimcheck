<img src="assets/icon.svg" width="64" height="64" alt="Secret Vault">

# Secret Vault

A Cloudflare-native credential broker and egress proxy for agents, inspired by
Infisical Agent Vault. One Worker codebase holds the write-only credential
server/admin UI and the credential-injecting relay. Adding or rotating a
connection does not require redeploying the Worker.

Agents discover permitted connections, request an explicit list of
capabilities, and wait for a human to approve in a browser. They receive a
short-lived `vs_...` session token and send work through the relay. The relay
injects the upstream credential. Raw credentials are never returned to agents
or stored in plaintext in D1.

## Features

- **One project, one Worker entrypoint, three roles.** `VAULT_ROLE` selects:
  - `combined` (default): one Worker serving both the Access-protected vault
    UI/API and the public relay data plane on separate hostnames.
  - `vault`: control plane and private `VaultRpc` credential-release RPC only.
  - `proxy`: data plane only, calling the vault over a private service binding.
    A proxy-only deployment needs no D1, Durable Object, or key binding.
- **Cloudflare Access is the human sign-in gate.** The Worker verifies the
  `Cf-Access-Jwt-Assertion` (RS256, issuer, audience, expiry, `kid`, with JWKS
  refresh) and fails closed when Access is not configured. `/admin` also
  requires an `ADMIN_EMAILS` / `ADMIN_SUBS` allowlist separate from the ACL.
- **Write-only sealed registry.** The browser seals connection bodies with
  HPKE (RFC 9180: X25519/HKDF-SHA256/AES-256-GCM) to the vault public key
  before upload. AAD binds `(connection id, version, service, kind, key id)`.
  D1 stores ciphertext plus public metadata only. There is no reveal endpoint.
- **Connections, versions, and rotations.** Add, rotate, revoke a version, or
  revoke a whole connection in `/admin`. Existing sessions stay pinned to the
  approved version until expiry or revocation.
- **Explicit requests, no bundles.** Requests are item lists; approval grants
  only selected items. A request, approval, or session cannot contain two
  connections with the same `service` key.
- **ACLs.** Direct user permissions and flat groups, allow-only union, on
  `connection + capability` resources, enforced at approval and again on every
  credential release. Removing a permission, group membership, or suspending a
  user stops existing sessions on the next call.
- **Durable Object sessions.** Pending requests expire; approval creates
  item-level grants; the first poll issues `vs_<sessionId>.<secret>` once and
  stores only its SHA-256 hash. Token holders can revoke their session.
- **HTTP and SQL relay.** `X-Vault-Session` (or `Authorization: Bearer vs_...`)
  is required. The relay filters caller headers, refuses redirect following,
  strips `Set-Cookie`/CORS/hop-by-hop headers, caps body size and time, and
  returns no-store responses. Upstream URLs must be HTTPS DNS names and are
  checked against SSRF/traversal rules. Postgres connections execute parameterized
  SQL through `/v1/sql/{connection}/query`; capabilities whose name contains
  `read` run in a read-only transaction.
- **Passkeys / WebAuthn.** Per-user passkey enrollment at `/account/passkeys`,
  ES256 assertion verification, single-use challenges, user verification
  required, existing-passkey step-up for adding/removing passkeys, and a
  per-connection `requirePasskey` flag enforced at approval.
- **Kill switch, rate limits, audit.** An admin can halt all proxy
  authorization immediately. Public endpoints and approval attempts are
  rate-limited in D1. Sensitive audit writes are synchronous, fail-closed, and
  atomic with their D1 mutations. Proxy logs avoid credentials and session
  tokens.
- **Host separation.** The data plane only serves its configured relay host;
  `/v1/http/*` and `/v1/sql/*` are not exposed on the admin/WebAuthn host.
- **Agent onboarding.** `/` content-negotiates plain text (curl), HTML
  (browsers), or JSON (`/v1`), and a hosted zero-dependency CLI is served at
  `/v1/cli.mjs`.

Not yet built: Cloudflare Queues-based audit shipping, proof-of-possession
tokens, and a raw `psql` wire proxy. Use a least-privilege Postgres role as the
real SQL permission boundary.

## Architecture

```text
 Admin browser                    Agent                         Human
   │ seals connection locally       │                              │
   ▼                               ▼                              ▼
 vault Worker (/admin, /account, /approve) ◄── request ────► Cloudflare Access
   │  D1: sealed versions + metadata
   │  Durable Object: requests, grants, one-time tokens
   │  private VaultRpc: authorize one request
   ▼
 relay Worker (/v1/http/*, /v1/sql/*) ── injects credential ──► upstream API/DB
```

The vault key is loaded into the vault/combined Worker from a Worker secret
(`VAULT_KEY_CURRENT`, with optional `VAULT_KEY_PREVIOUS` during rotation) or
an optional Secrets Store binding. A proxy-only deployment has no key binding.
See [Encryption key management](./docs/KEY_MANAGEMENT.md) for key setup,
rotation, rollback, and recovery.

## Local development

```sh
npm install
cp .dev.vars.example .dev.vars
npm run keygen                          # paste output into .dev.vars VAULT_KEY_CURRENT
npx wrangler d1 migrations apply secret-vault --local -c wrangler.local.jsonc
npm run dev                             # builds browser bundle and starts Wrangler
```

`npm run dev` uses `wrangler.local.jsonc`, so no production bindings are
touched. In development and tests only, authentication accepts `DEV_AUTH_EMAIL`
or the `X-Dev-Email` request header instead of a Cloudflare Access JWT. This
fallback is rejected when `ENVIRONMENT=production`.

Checks:

```sh
npm test          # 31 tests: unit, WebAuthn, Access JWT, Worker/D1/DO end-to-end
npm run typecheck
```

## Deploying

The repository does not include a real Cloudflare account, zone, D1, Access,
or key configuration. Start from the template:

```sh
cp wrangler.example.jsonc wrangler.jsonc    # wrangler.jsonc is gitignored
```

Edit `wrangler.jsonc` and replace the example hosts and IDs:

- Two custom-domain routes: a vault UI/API host (e.g. `grant.example.com`) and
  a relay host (e.g. `relay.example.com`).
- A D1 database (`secret-vault`) and its `database_id`; run migrations with
  `npx wrangler d1 migrations apply secret-vault --remote -c wrangler.jsonc`.
- `VAULT_PUBLIC_URL`, `PROXY_PUBLIC_URL`, `VAULT_PUBLIC_HOST`,
  `PROXY_PUBLIC_HOST`, `WEBAUTHN_RP_ID`, and `WEBAUTHN_ORIGIN`.
- `BLOCKED_UPSTREAM_HOSTS`: the vault, relay, and Access hosts (the Worker also
  derives and blocks its configured hosts automatically).
- Cloudflare Access: `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and `ADMIN_EMAILS` /
  `ADMIN_SUBS`.
- Key secrets: put the JSON from `npm run keygen` into the encrypted Worker
  secret `VAULT_KEY_CURRENT`:

  ```sh
  npx wrangler secret put VAULT_KEY_CURRENT -c wrangler.jsonc
  ```

Then deploy:

```sh
npm run build:client
npx wrangler deploy -c wrangler.jsonc
curl -sS https://grant.example.com/health    # expect {"ok":true,"keyLoaded":true}
```

### Cloudflare Access layout

Create a self-hosted Access application for the vault host (for example
`grant.example.com`) with your identity provider policy, such as Google
Workspace domain or explicit emails. The following endpoints must be public
path overrides or bypass apps so agents can self-describe and onboard before
they have a browser identity:

- `/`, `/llms.txt`, `/v1`, `/v1/*`, `/health`, and `/assets/*`

`/admin`, `/approve/*`, `/account/*`, and the rest of the UI remain
Access-protected. The Worker independently verifies the Access JWT and fails
closed; never rely on Access alone for authorization. Make `/admin` access
narrow and keep `ADMIN_EMAILS` / `ADMIN_SUBS` smaller than the Access policy.

Create a second Access application for the relay host (for example
`relay.example.com`) that bypasses everyone: the data plane authenticates only
with `X-Vault-Session` / `Authorization: Bearer vs_...`. Access duration is
deployment-configured; high-risk admin mutations and passkey enrollment/removal
also require a recent Access assertion (within 15 minutes), with styled
reauth and logout pages using `returnTo`.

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
session that grants Cloudflare API access (including static asset uploads).
It requires:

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

Agent flow:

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
when a human approves the login request. A `vs_...` session token is scoped to
the approved connections, capabilities, and TTL; TTL starts at approval, not at
request creation. Catalog responses include `authenticated`, `account`,
`catalogScope`, `empty`, `emptyReason`, and safe `basePath` hints, with
`howTo` instructions.

HTTP proxy call:

```text
GET https://relay.example.com/v1/http/{connection}/{path...}
X-Vault-Session: vs_<sessionId>.<secret>
```

`<path>` is appended to the connection's `basePath`. A path that already
includes `basePath` is also accepted without double-prefixing (for example
`/zones` and `/client/v4/zones` reach the same URL when `basePath` is
`/client/v4/`).

For `kind: "postgres"` connections:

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
database, user, password, TLS mode, capabilities, TTL limits, and
`requirePasskey`. SQL capabilities are always treated as `sql` risk and still
require human browser approval.

### Hosted CLI

```sh
curl -fsSL https://grant.example.com/v1/cli.mjs -o ~/.local/bin/grant && chmod +x ~/.local/bin/grant
grant login
grant whoami
grant catalog --service cloudflare
grant grant cloudflare-read:read --reason "inspect zones" --timeout 300
grant proxy cloudflare-read /client/v4/zones
grant sql my-postgres "select now()"
grant status
grant revoke

# Non-interactive agent harness: create without blocking, then run wait in background
# so the agent resumes automatically as soon as the human clicks Approve:
grant grant cloudflare-read:read --reason "inspect zones" --no-wait
grant wait grant --timeout 300
```

The CLI stores the 30-day `va_...` token and active session state under
`~/.config/secret-vault/<vault-host>.json` with mode `0600` and never prints
tokens in `status`. Prefer environment variables over CLI flags for tokens:
`GRANT_CATALOG_TOKEN`, `GRANT_SESSION_TOKEN`.

## Security notes and design deviations

- **Cloudflare Access replaces bespoke OAuth sign-in.** No browser OAuth code
  lives in this repo; Access provides the human identity gate and the Worker
  verifies its JWT independently.
- **`Referrer-Policy: same-origin` on HTML** instead of `no-referrer`:
  Chromium turns form POST `Origin` into `null` under `no-referrer`, which
  would break the required Origin check. Cross-origin destinations still
  receive no referrer. JSON/API responses remain `no-referrer`. CSRF requires
  both the double-submit token and exact `Origin`; `Sec-Fetch-Site`, when
  present, must be `same-origin`.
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
