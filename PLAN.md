# Claimcheck — design and build plan

> **Historical design document (superseded).** This is the original design and
> planning record, kept for rationale and history. It is **not** the current
> implementation guide and it describes an earlier OAuth provider and
> two-Worker topology that were not used. For the current architecture,
> deployment, agent API, and security model, use
> [README.md](./README.md), [docs/FLY_GRANT.md](./docs/FLY_GRANT.md),
> [docs/KEY_MANAGEMENT.md](./docs/KEY_MANAGEMENT.md), and
> [SECURITY.md](./SECURITY.md). Where this file disagrees with those, those
> documents win.
>
> **What shipped instead:** one Go codebase in `cmd/claimcheck` with `vault`,
> `relay`, and `combined` roles; Postgres storage (Fly Managed Postgres for the
> grant vault) with an embedded TypeScript UI; Cloudflare Tunnel + Access as the
> human gate; browser-side HPKE sealing; Postgres row locks and `LISTEN`/`NOTIFY`
> for one-time `vs_...` delivery and long-poll/WebSocket wakeups; HTTP and
> Postgres SQL relay plus a Postgres wire tunnel; agent login/catalog tokens
> (`va_...`) with a hosted CLI and automatic waiting; WebAuthn passkeys; and the
> admin/account/approval UI. The original Cloudflare Worker implementation
> remains in `src/` for the legacy deployment; the earlier two-Worker topology
> described below was not used.

Status: historical revision 5 design document. See README.md for the
implemented behavior and tests.

> **Revision 5 implementation decisions (supersede older text below):**
>
> 1. **One project / Worker codebase, role-selected at runtime.** The default
>    deployment is a **combined** Worker serving both the Access-protected vault
>    UI and the public proxy. `VAULT_ROLE=vault` and `VAULT_ROLE=proxy` are also
>    supported; the proxy role calls the private `VaultRpc` entrypoint over a
>    service binding. See README for the split-deployment configuration.
> 2. **Cloudflare Access replaces `auth.example.com` sign-in.** The vault UI and
>    approval pages sit behind a Cloudflare Access self-hosted application with
>    an allow policy; the Worker verifies `Cf-Access-Jwt-Assertion` (RS256,
>    issuer, audience, expiry, `kid`, and `iat`) and fails closed without Access
>    configuration. The admin allowlist remains separate deployment
>    configuration.
> 3. **CSRF and Referrer-Policy.** HTML uses `Referrer-Policy: same-origin`
>    (not `no-referrer`) because Chromium sends `Origin: null` on form POSTs
>    under `no-referrer`, which would defeat the Origin check. CSRF still
>    requires the double-submit token and exact Origin; `Sec-Fetch-Site`, when
>    present, must be `same-origin`.
> 4. **Status relative to this original plan.** Implemented since this slice:
>    Postgres SQL connections, the hosted agent CLI and login/catalog tokens,
>    fresh-auth (`iat`) enforcement, WebAuthn passkeys, and the public agent
>    guide. Still not built: Cloudflare Queues audit shipping and
>    proof-of-possession tokens.

## 1. What this is

A replacement for Infisical Agent Vault on Cloudflare Workers, Cloudflare Secrets Store, and Cloudflare D1.

An agent asks for access to a **connection** — `github`, a particular database, or several named connections — for a short period. A person approves that exact list in a browser. The agent gets an opaque session token and sends its work through a proxy Worker. The proxy asks the vault for a credential package for that request only, injects the credential, and sends the request upstream. The agent never receives the credential.

Two Workers with different jobs:

- **`vault`** — the secret store and control plane. It owns sign-in, the write-only admin UI, the connection registry, access requests, approvals, sessions, revocation, audit, the decryption key, and the credential-release endpoint. It is the only Worker that can decrypt a stored credential.
- **`vault-proxy`** — the data plane. It validates nothing on its own and holds no credentials at rest. For each agent request it asks `vault` over a private service binding for an execution plan for that session, connection, and operation. If allowed, it executes the plan: an HTTP request with an injected credential, or SQL over a database connection.

Three constraints settle the shape:

1. **Adding a secret or connection must not redeploy the proxy.** The proxy changes only when its transport code or connector types change.
2. **There are no bundles.** A request is an explicit list of connections and capabilities, and approval grants only the items selected.
3. **One connection per service per session.** A session can contain at most one connection for a given upstream service. This is intentional, not a conflict to resolve by combining credentials.

A simple ACL layer decides which people may approve and use each connection capability. It uses direct user grants and flat groups, and it is separate from both the admin role and the request itself.

`vault` can be redeployed freely for code or key changes. In the design below, adding a secret or connection does not even require that: it is a D1 write. If a later requirement needs `vault` bindings to individual Secrets Store entries, that is a `vault` deploy, never a proxy deploy.

## 2. Where the secrets live

Cloudflare Secrets Store values are readable only through bindings fixed when a Worker is deployed. Putting every credential in Secrets Store would therefore mean changing the proxy's bindings (which we do not want) or redeploying a vault with a new binding for every credential. The second option is allowed, but it keeps Secrets Store's beta limits — roughly 100 secrets and 1 KB each — and needs a mechanism to create values and deploy the vault on every addition.

Instead, Secrets Store holds one long-lived secret: **the vault's connection-record key(s)**, using **HPKE (RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)**. X25519 private keys are 32 bytes, fitting comfortably inside Secrets Store's 1 KB per-secret limit (unlike RSA/PEM keys). Two bindings — `VAULT_KEY_CURRENT` and `VAULT_KEY_PREVIOUS` — allow zero-downtime key rotation, with each sealed record storing its `key_id` (`kid`). Everything else is a sealed record in D1.

- An admin creates a connection in the vault UI. The browser encrypts the connection body — credential, upstream/database details, injection rule, allowed methods, and limits — to the vault's public key before submitting. The plaintext value is not sent to the API.
- On write, `vault` test-decrypts the submitted record in memory (without logging or returning any secret) to validate its schema, verify that the authenticated associated data (AAD) matches the submitted public metadata, and run SSRF/policy validation on the upstream destination. Malformed or mismatched records are rejected immediately.
- `vault` stores the ciphertext and public catalog metadata in D1. It cannot display the value because the UI has no read/reveal endpoint and only ciphertext is stored.
- When a valid session calls the proxy, the proxy asks `vault` to authorize the operation. `vault` checks the global kill switch, session, grant, ACL, version, expiry, and limits, loads the record, decrypts it with the key identified by `kid`, asserts exact equality between decrypted fields and D1 metadata, and returns a minimal one-request execution plan to the proxy over a private binding.
- The proxy performs the upstream call and discards the plan. It keeps no credential cache.

This supports many connections, credentials larger than 1 KB, immediate additions and rotations, and a simple write-only admin UI. All of it is inside the dedicated Cloudflare account. The root key is a Secrets Store entry; the records are authenticated ciphertext in D1.

## 3. Architecture

```text
 Admin browser                         Agent                         Person
   │ seal connection locally            │                              │
   │ (plaintext never leaves it)        │                              │
   ▼                                    │                              │
 vault admin UI ──► vault ◄─────────────┤ create request               │
                    │  │                 │                              │
                    │  │                 │      sign in / approve ◄─────┘
                    │  │                 │              │
                    │  │                 │              ▼
                    │  │                 │        auth.example.com
                    │  │                 │
                    │  ├── Session DO ◄──┼── poll; receive session token once
                    │  ├── D1 registry: metadata + sealed connection versions
                    │  └── Secrets Store binding: decryption key
                    │
                    │◄──── private RPC ──┼──── vault-proxy
                    │  session token +   │       │
                    │  requested call    │       │ execution plan + credential
                    │  ── allow/deny ────┼───────►│ (memory only, one request)
                    │                    │       ├──► upstream HTTP or database
                    │                    │       │
 agent ─────────────┼────────────────────┼──────►│
                    │                    │       │◄── proxy response
```

`vault` is on the request path for every proxy call. That is deliberate: it means the proxy holds neither the key nor any stored secret, and all grant checks happen in one place. The cost is an extra internal round trip per call and the vault being a critical dependency. If the vault or the binding fails, the proxy denies.

The credential-release RPC is exposed **only** through a dedicated Cloudflare `WorkerEntrypoint` class bound privately to `vault-proxy`. It is never mounted on `vault`'s public `fetch()` handler, so a routing bug on `claimcheck.example.com` cannot expose it to the internet. A global emergency kill switch (checked on every authorize call) allows an operator to halt all proxy traffic immediately without a deploy.

`vault-proxy` never accepts browser cookies, never enables CORS, strips `Set-Cookie` from upstream responses, and sets `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox` on all responses so untrusted upstream content cannot execute scripts or plant cookies on the proxy origin. Requests missing `X-Vault-Session` are rejected immediately with a plain JSON `401`.

## 4. The admin UI

A small section of `vault` at `claimcheck.example.com/admin`, protected separately from the normal user and approver pages.

- **Who gets in:** an explicit allowlist of user IDs (`sub` claims) from `auth.example.com`, requiring a verified **Google** sign-in (`provider === "google"`; email magic-link sessions are rejected across all of `vault`, including `/approve` and `/admin`). It is not granted by the ordinary app roles and not shared with the approver list. Start with one configured admin. Write actions in `/admin` (adding/rotating/revoking connections, editing ACLs, suspending users) require **fresh authentication** (`iat` within 15 minutes), redirecting through `auth.example.com` to re-verify if stale.
- **What it shows:** a list of connections with label, kind, current version, status, and creation time; a connection page with public metadata, versions, active sessions, and revoke/rotate actions. Never a credential value.
- **Add connection:** a short form for the connection type, label, upstream or database details, injection rule, method and TTL limits, and a secret field. On submit, the browser seals the record to the vault public key and sends ciphertext plus metadata. The secret field is cleared and not kept in browser storage.
- **Rotate:** the same form with a new secret and whatever rules change, producing a new sealed version. Existing sessions stay pinned to the version they were approved against unless that version is revoked.
- **Revoke/delete:** marks versions unusable immediately. The catalog hides deleted connections; existing sessions are denied on their next call.
- **Never view:** there is no endpoint that returns a credential, no "show" button, no downloadable backup of plaintext, and no plaintext in logs, audit, error messages, or D1. Even an admin cannot recover an old value; they can only replace it.

The UI is served by the same Worker that holds the key, so browser-side sealing protects against accidental plaintext in transit and storage, not against a compromised vault. The vault is the trust anchor for secrets; all `vault` pages must enforce:

- strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`), no inline scripts, no third-party scripts, escaped user content;
- `Referrer-Policy: no-referrer` and `Cache-Control: no-store`;
- **both** a per-session CSRF token **and** `Origin` / `Sec-Fetch-Site: same-origin` verification on every state-changing POST (`/admin/*`, `/approve/*`, `/logout`);
- **synchronous audit writes** to D1 for every admin mutation, approval, denial, and revocation (failing closed if the audit write fails), plus out-of-band alerting (webhook/email) on all admin changes and high-privilege approvals.

The seal format is generated once and used by both the browser UI and an optional admin CLI. A CLI is useful for automation and for admins who prefer not to paste secrets into a browser, but the UI is the primary path.

Admin access is deliberately separate from connection permissions. Being allowed into `/admin` does not give an admin the right to use a connection, and being granted a connection does not let a user manage connections or ACLs. The admin allowlist itself is deployment configuration, not editable from the UI, so an admin cannot add another admin or remove the last one.

## 5. Who can use what: users, groups, and permissions

A simple ACL layer answers one question: **which signed-in person is allowed to approve and use a given connection capability?**

It does not decide which connections a particular session gets. That still comes only from the explicit item list a person approves.

### Model

A permission is an **allow** on a resource for a subject:

- Resource: `connection + capability`, for example `github:read`, `github:write`, `prod-db-read:sql`, `prod-db-admin:sql`. It refers to the stable connection ID, not a version. Rotating a credential does not change permissions. A newly added capability is not granted to anyone until it is added to the ACL.
- Subject: a user or a group.
- Effect: allow. Effective access is the union of direct user permissions and permissions from the user's groups. There are no explicit deny rules in v1.
- Groups are flat named sets of users. No nesting. Membership contributes permissions; a group cannot contain a connection or become a grant by itself.

Suggested records in D1:

```text
users            id (auth sub), email, display name, status, created_at, last_login_at
groups           id, name, description, created_at, created_by
group_members    group_id, user_id, added_by, added_at
permissions      id, subject_type (user | group), subject_id,
                 connection_id, capability, created_by, created_at
```

A user row is created on their first verified sign-in through `auth.example.com`, keyed by the stable `sub` claim. The admin adds existing users to groups or grants them a connection. Pre-provisioning by email before first sign-in can be added later if the extra convenience is worth the account-binding rules.

### Example

```text
Groups
  engineering   Alice, Bob
  operations    Bob, Carol
  contractors   Dan

Permissions
  engineering   → github:read
  engineering   → staging-db-read:sql
  operations    → prod-db-admin:sql
  Alice         → github:write          (direct, one-off need)

Effective access
  Alice         → github read + write, staging-db-read
  Bob           → github read, staging-db-read, prod-db-admin
  Carol         → prod-db-admin
  Dan           → nothing
```

### Where it is enforced

1. **Approval page.** After sign-in, `vault` computes the person's effective permissions for the requested items. Items they cannot use are shown as not permitted and cannot be approved. Allowed items are selectable, as before.
2. **Approval POST.** The server re-checks every selected item against the ACL. It never trusts hidden form fields or a prior rendering.
3. **Every credential release.** The authorize call from the proxy re-checks that the session's user is still active and still has an effective permission for the connection and capability, using **primary D1 reads only** (never read replicas). Removing a permission, removing someone from a group, or suspending a user therefore stops their existing sessions on the next call. Adding a permission does not widen an existing session; it still needs a new approved request.

The subject is always the authenticated person who approved the request. An agent cannot name or choose a user, and one person cannot approve on behalf of another. The session and all its grants belong to that approver.

### Why this does not reintroduce bundles

Group membership grants eligibility to request and approve named connections; it never places connections into a session automatically. If `engineering` has five permissions, an agent still requests the one or two it needs, and the approver still sees and selects those exact items. A UI shortcut may pre-fill a request from a group's permissions, but the resulting page and grants are still item-by-item.

### Admin UI

The admin area gets simple People, Groups, and Access views alongside Connections:

- A group page adds or removes members and shows the group's connection permissions. A group may include two connections for the same service; it only makes the user eligible for both, and the user still chooses at most one of them per session.
- A user page shows groups, direct permissions, and the effective result.
- A connection page shows which users and groups can use each capability and allows adding or removing a grant.
- Every ACL change is audited with the acting admin, subject, resource, and time.

The starting state is deny: nobody can approve any connection until an admin grants it. The bootstrap admin does not automatically receive use rights. An admin can grant a permission to themselves or their group, so admin access is still a powerful role; it is just separate from secret-value access and from ordinary use rights.

Nested groups, explicit deny rules, SCIM or directory sync, and per-permission TTL overrides are out of scope for v1. TTL remains a property of the connection and capability.

## 6. Connections, versions, and grants

A connection is a named capability whose sealed body contains the rules that matter:

```text
connection id, version, service, kind
HTTP:
  upstream origin and base path
  credential
  injection rule (header name and format, or basic auth)
  allowed methods, optional path restrictions
  default/max TTL and rate/body limits
SQL:
  driver, host, port, database, user, credential
  TLS requirements, read-only flag, TTL and query limits
```

`service` is a stable, admin-chosen, canonicalized service key (`^[a-z0-9][a-z0-9-]{1,62}$`) — for example `cloudflare`, `github`, or `prod-postgres`. It identifies the upstream credential domain and is the unit of the one-per-session rule. `r2-read-cloudflare` and `cloudflare-worker-read` can both have service `cloudflare`, for instance; they are separate connections, not separate services. `service` is **immutable** once a connection is created (changing it requires creating a new connection) and is bound into the sealed AAD so it cannot be altered silently.

Public metadata in D1 — alias, label, description, service, kind, capability names, TTL cap — is for listing and approval pages. `vault` trusts the decrypted sealed body for the actual limits when it builds an execution plan, and asserts that the decrypted `connection_id`, `version`, `service`, and `kind` match the D1 row and session grant; any mismatch fails closed and raises an alert. The proxy trusts the plan from `vault`.

Sealing uses **HPKE (RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)**, binding `(connection_id, version, service, kind, key_id)` as associated authenticated data (AAD). A ciphertext cannot be moved to another connection, replayed onto another version, or paired with altered metadata without failing decryption.

- **Add:** version 1 becomes current immediately.
- **Rotate:** a new version becomes current for new approvals. Existing grants name their approved version and keep using it until expiry, unless an administrator revokes that version. A credential change never silently changes the terms of an approval in progress.
- **Emergency revoke:** mark a connection or version revoked. The vault refuses the next plan request referencing it.
- **Delete:** retire all versions and hide the connection from the catalog; keep records for audit.

A session grant names a connection ID and version. It cannot be widened after approval.

## 7. Requests without bundles

There is no bundle object.

An access request is a list of items, for example:

```text
{ connection: "github", capability: "read" | "write", ttlSeconds }
{ connection: "prod-db-admin", capability: "sql", ttlSeconds }
{ connection: "staging-db-read", capability: "sql", ttlSeconds }
```

The agent can discover available connections from the catalog and ask for one item or ten, subject to a hard rule: **a request may contain at most one item for a given `service`.** The catalog shows each connection's service so the agent can choose. If an agent asks for `r2-read-cloudflare` and `cloudflare-worker-read` together and both are classified as `cloudflare`, the request is rejected with a conflict explaining that one service is already represented. The agent chooses one connection for that session, or creates a separate request for the other. Two sessions for the same person and service can exist; the limit is one connection per service inside one session.

This rule is enforced when the request is created, when an approver submits selected items, and when the session grants are written. An approver cannot create a conflicting subset either. A connection that needs several capabilities of one service should expose them as capabilities of that one connection; the vault does not combine connections.

Each item has its own TTL cap and effective expiry. The approval page shows every item separately — service, destination, account, database or role, capability, and duration — and the person can deselect items before approving. Granting one item never implicitly grants another.

The approved items become grants in one session. The agent collects the session token exactly once. Each grant has its own expiry; the token stays usable for any active grant. New needs require a new request.

Whether a person may approve an item is decided by the ACL for its connection and capability. Any saved request templates in the UI only pre-fill item lists; the person still approves each item.

## 8. Flows

### Request and approval

1. The agent calls `POST /v1/requests` with the item list and reason. Unauthenticated endpoints (`POST /v1/requests` and catalog) are protected by Cloudflare WAF and Worker rate limits (per-IP and global), a maximum item count per request (e.g. 10), a maximum reason length (500 chars), and a short pending expiry (10 minutes). `vault` rejects the request if two items share a canonical `service`. Otherwise it returns an approval URL, a short verification code, a one-time `pollToken` (only its `SHA-256` hash is stored), and the pending expiry.
2. The person opens the URL, signs in with **Google** through `auth.example.com` if needed (magic-link sessions are rejected), and sees the verification code, requester IP/ASN and agent label, reason, and each item with clear risk badges for write, admin, or SQL capabilities. `vault` computes their effective ACL for every requested connection and capability. Items they are not allowed to use are marked not permitted and cannot be selected.
3. The person approves a selected subset of the permitted items. For write, admin, or SQL grants, the form requires **confirming the verification code** (preventing blind one-click approval phishing) and fresh authentication (`iat` within 15 minutes). The server verifies CSRF + `Origin`/`Sec-Fetch-Site`, re-checks the ACL and one-per-service rule on POST, writes the audit record synchronously, and creates the session in `awaiting_delivery` state.
4. On the first valid poll (constant-time comparison of `SHA-256(pollToken)`, rate-limited), the session DO atomically transitions `awaiting_delivery → delivered`, generates a session token formatted as `vs_<sessionId>.<256-bit-random-secret>`, stores only `SHA-256(secret)`, and returns the token once. Uncollected sessions are never issued and expire after the delivery window (e.g. 2 minutes).

The browser never sees the session token. TTLs start at approval. Routing by the public `sessionId` prefix lets `vault` call the Session DO directly without a D1 token-index lookup while keeping the secret unlogged and unstored in plaintext.

### A proxy call

```text
POST https://relay.claimcheck.example.com/v1/http/github/repos/acme/site/issues
X-Vault-Session: vs_<sessionId>.<secret>
Authorization: placeholder-for-the-sdk
```

1. The proxy sends a private `WorkerEntrypoint` RPC to `vault` with the session token, connection alias, method, and raw request path/query. It does not send a credential.
2. `vault` checks the global kill switch, parses `sessionId`, and validates `SHA-256(secret)` in the Session DO (constant-time). It finds the grant for `github`, checks its capability and expiry, confirms via a primary D1 read that the session's user is still active and still has an effective ACL permission for `github:read` or `github:write`, loads the connection version named in the grant, decrypts it with the key for `kid`, asserts metadata/AAD equality, and validates the requested method and path against the sealed rules.
3. If allowed, `vault` returns a minimal one-request execution plan: fixed upstream URL, method, allowed headers, injection rule, credential, and limits. Denials return a reason code, never a credential.
4. The proxy constructs a fresh upstream request, applies the injector, and streams the response back (stripping `Set-Cookie` and hop-by-hop headers). It discards the plan afterward.

HTTP gateway hardening rules:

- **SSRF protection:** upstream connections must use `https://` only. Reject IP literals, `localhost`, `.local`/`.internal`, RFC1918/loopback/link-local/ULA ranges, and the vault's own hosts (`claimcheck.example.com`, `relay.claimcheck.example.com`, `auth.example.com`), validated both when an admin saves a connection and when `vault` builds a plan.
- **Strict path validation:** reject any raw path containing `..`, `%2e`, `%2f`, `%5c`, `\`, `%00`, or ASCII control characters. Construct the target URL from the sealed `origin + basePath` plus validated path segments (never raw string concatenation) and assert `target.origin === sealed.origin` and segment-boundary `target.pathname.startsWith(sealed.basePath)`.
- **Header filtering:** never forward `Host`, `Authorization`, `Cookie`, `Proxy-*`, `X-Vault-*`, `CF-*`, `X-Forwarded-*`, `Forwarded`, `True-Client-IP`, `X-Real-IP`, `Origin`, `Referer`, hop-by-hop headers, **method-override headers** (`X-HTTP-Method-Override`, `X-Method-Override`), or the connection's own configured injection header (case-insensitive). Prefer a safe outbound header allowlist (`Accept`, `Accept-Encoding`, `Content-Type`, `If-Match`, `If-None-Match`, `User-Agent`) plus per-connection configured extra headers (e.g. `X-GitHub-Api-Version`).
- **Read vs. write:** `read` permits only `GET`, `HEAD`, and `OPTIONS` (never `POST`, so GraphQL endpoints require `write` or a dedicated read-only upstream token). Where an upstream supports scoped tokens, prefer separate read-only and write-capable connections rather than relying on HTTP method filtering alone.
- **Redirects and retries:** the proxy never follows upstream redirects; a redirect goes back to the caller and the next call starts at step 1. Automatic retries are limited to safe idempotent requests. Writes and transactions are never retried.

The inline `placeholder-for-the-sdk` exists so clients that require an API key work unchanged. It has no authority. The session token and grant do.

### SQL

SQL is a connector kind handled the same way. The proxy asks the vault to authorize `connection + sql capability`, and the returned plan includes the database driver, host, TLS configuration, user, credential, and limits.

- `POST /v1/sql/{connection}/query` — one parameterized statement, returns rows.
- `POST /v1/sql/{connection}/execute` — one statement, returns affected-row information.
- `POST /v1/sql/{connection}/transaction` — an ordered batch on one database connection, committed only if every statement succeeds.

SQL hardening rules:

- **No multi-statement injection:** `/query` and `/execute` use PostgreSQL's Extended Query Protocol (parameterized execution), which rejects multi-statement strings natively.
- **Defense-in-depth read-only:** a read-only connection uses a database role that cannot write, **and** the proxy wraps its statements in `BEGIN TRANSACTION READ ONLY` with `SET LOCAL statement_timeout` so a misconfigured role still cannot write.
- **Verified TLS:** require TLS with certificate verification (`rejectUnauthorized: true`, valid SNI/CA); never allow plaintext TCP or unverified TLS in production. Reject private/loopback IP targets unless explicitly allowlisted in deployment config.
- **Connection exhaustion protection:** each HTTP request opens and closes its own database connection (always rolling back on error and closing in `finally`). To prevent a valid session from exhausting `max_connections` on the database, enforce a per-connection **concurrency cap** (e.g. 2–5 in-flight requests) and per-session rate limit.
- **Bounded work and sanitized errors:** cap statement timeout, wall-clock time (e.g. 15s), max statements per transaction (e.g. 50), max rows, max result bytes, and request size. Never return raw driver/socket errors; map connection failures to generic error codes and return only safe SQLSTATE and sanitized messages. No `COPY`, `psql` meta-commands, `LISTEN/NOTIFY`, or multi-minute jobs in v1.

PostgreSQL comes first using a Workers-compatible driver over outbound TCP sockets with TLS; MySQL follows if needed. Hyperdrive is not used initially because it moves database credentials outside the sealed registry.

## 9. Security model

**Compromised agent or stolen session token.** A bearer token can call only its granted connections, capabilities, and methods until expiry or revocation. It can read data those calls return and perform allowed writes. It cannot read a credential, call an ungranted connection, change the upstream, or approve itself. Short TTLs, revocation, and keeping tokens out of URLs and logs are the first controls; proof-of-possession is later.

**Compromised proxy.** The proxy has no decryption key, no stored credentials, and no catalog or admin access. It can redeem active, granted sessions through the vault for the credentials those sessions cover, and can act as an oracle within those grants. It cannot obtain credentials for ungranted connections or enumerate the vault. A global disable switch limits damage.

**Compromised vault.** The vault holds the key and releases credentials, so this is the highest-impact application compromise. It belongs only in the dedicated Cloudflare account, has tightly restricted deploy access, and is the only Worker with the Secrets Store binding or admin API. A compromised vault can decrypt stored records and fabricate grants. The proxy split limits what the proxy can leak; it does not make a compromised vault harmless.

**Compromised D1.** It contains metadata and ciphertext, not plaintext. Moving, editing, or replaying a sealed record onto another connection or version fails authenticated decryption.

**Compromised admin user or browser.** An admin can add, rotate, and revoke connections and can read a secret while entering it; they cannot view previously stored values. Admins can also change ACLs, including granting themselves or others use of a connection, after which they can approve a session and reach the credential through the proxy. Admin access is therefore effectively control over credential use, even without a reveal button, and the allowlist stays narrow. A compromised vault serving the admin UI can also capture values at entry, since it is the trust anchor.

**User or group changes.** ACLs are checked at approval and again at every credential release. Removing a permission, removing a user from a group, or suspending a user denies their existing sessions on the next call. Adding a permission does not add a connection to an existing session. A person can only approve for themselves; there is no path to approve on another user's behalf.

**Invalid or unavailable dependencies.** Unknown records, failed decryption, metadata/AAD mismatches, unavailable D1, unavailable session DO, unavailable vault RPC, active kill switch, and missing keys are denials. There is no unauthenticated pass-through.

**Upstream echo and log hygiene.** An upstream that echoes request headers (such as a debug/test endpoint) would disclose the injected credential to the caller; admins must never bind real credentials to untrusted or echoing origins. Both Workers run a central redaction layer over logs and error responses that scrubs `vs_*`, `vp_*`, auth headers, and any credential materialized for the current request. Agent tooling must never accept or pass session tokens via CLI flags or URL query strings (use `0600` files, stdin, or environment variables only).

**Audit integrity.** Admin mutations, approvals, denials, and revocations write to D1 synchronously and fail closed if the audit write fails. High-volume proxy call events are shipped asynchronously via Cloudflare Queues with alerting on delivery failures so silent operation is detected.

## 10. Operations

### Identity and access

`auth.example.com` supplies identity through OAuth Authorization Code + PKCE. Add `https://claimcheck.example.com/auth/callback`. `vault` keeps a host-only session cookie and verifies issuer, audience, signature, expiry, and verified email. Users are keyed by the stable `sub` claim. Direct permissions, groups, and group memberships live in D1 and are managed in the admin UI. The admin allowlist is deployment configuration, separate from and narrower than the ACL, and is not editable through the UI.

The proxy has no user cookies and no browser-facing administration. Its only caller-facing API takes a session token.

### Cloudflare layout

Use the dedicated Cloudflare account for both Workers, with a delegated zone such as `claimcheck.example.com`: `claimcheck.example.com` for the control plane and admin UI, `relay.claimcheck.example.com` for the data plane.

- Cloudflare Secrets Store: the vault record key(s), bound only to `vault`.
- D1: sealed connection records, catalog metadata, users, groups, group memberships, permissions, and audit index.
- Durable Objects: access requests and sessions, authoritative for approval, delivery, expiry, and revocation.
- Service binding: private `vault-proxy → vault` RPC; no public internal endpoint or header-based trust.
- Audit pipeline: admin mutations, approvals, denials, and revocations write synchronously to D1 (failing closed on error); high-volume proxy call events ship asynchronously via Cloudflare Queues with delivery-failure alerting.

`vault` and `vault-proxy` deploy independently. Adding a connection, rotating a value, or changing its rules uses the admin UI and D1 only. Adding a connector kind or changing transport/policy code may deploy the proxy; key rotation deploys the vault.

### Migration from Infisical

Run both systems in parallel. There is no bundle to import. An operator lists the connections needed for a task, creates and seals each one individually, and moves a few high-value capabilities first. Credentials go from a trusted machine into the vault UI, never through an agent. Test expiry, rotation, revocation, and audit, then retire the corresponding Infisical grants.

## 11. Build sequence

1. **Crypto and runtime spike.** Confirm the sealing library in the browser and Workers, key rotation, D1 record sizing, and PostgreSQL over Workers sockets.
2. **Vault core, ACL, and sessions.** Sign-in, user records, groups, direct and group permissions, effective-permission lookup, catalog, explicit item requests, per-item approval with ACL filtering, DO lifecycle, one-time delivery, per-grant expiry, revocation, and audit. Use a fake connector so the whole flow works before real credentials exist.
3. **Admin UI and sealed registry.** Admin allowlist, People, Groups, and Access pages, connection add/rotate/revoke pages, browser sealing, D1 storage, and a mutual check that no read endpoint or log exposes plaintext. Confirm a new connection appears and is usable with no proxy change.
4. **Credential-release RPC and HTTP proxy.** The private authorize call, effective-ACL re-check at release, execution plan, fixed-origin gateway, header filtering, method/capability checks, path normalization, no redirects, streaming, limits, and denial reasons.
5. **Agent tooling.** CLI or MCP wrapper to list connections, request a specific list, show the link and code, poll, hold the session token with `0600` permissions, call the gateway, and revoke. Export only the session token and proxy URL.
6. **SQL connectors.** PostgreSQL query, execute, transactional batch, TLS, parameter binding, limits, sanitized errors, and genuinely read/write-separated roles. MySQL later.
7. **Hardening and migration.** Rate limits, quotas, audit export, alerts, rotation/revocation drills, log-redaction tests, dependency-failure behavior, and a focused security review of URL parsing, header handling, CSRF/CSP, sealing, admin authentication, and RPC boundaries.

## 12. Acceptance checks

- Adding, rotating, or revoking a connection through the admin UI takes effect without deploying or changing the proxy.
- The proxy has no Secrets Store binding, decryption key, or stored credentials; it asks the vault for one plan per request and cannot obtain a plan for a connection not in the session.
- The admin UI is usable only by an explicitly allowed admin identity. No endpoint returns a credential, no page reveals one after submission, and no log or error contains one.
- An agent can request one connection or a list; the approver can deselect items; only the selected grants are created.
- Effective access is the union of a user's direct permissions and their flat groups' permissions. With no ACL grant, no one can approve a connection. A user who is not permitted cannot approve an item even if they alter the form.
- Removing a user from a group, removing a permission, or suspending a user denies their existing sessions on the next call. Adding a permission does not widen an existing session. One user cannot approve for another.
- A group permission makes its members eligible to request and approve that connection; it does not put any connection into a session without an explicit approved item.
- A request, approval, or session cannot contain two connections with the same service key. Asking for both `r2-read-cloudflare` and `cloudflare-worker-read` is rejected as a conflict; using them in separate sessions works.
- A session is delivered once, cannot be widened, and is denied immediately on expiry or revocation.
- A leaked session reaches only its grants under their sealed rules. It cannot change origin, escape the base path, override `Host`/`Cookie`/`Authorization`, or cause an automatic redirect.
- Read-only SQL is enforced by a database role. Write transactions are atomic and never retried automatically.
- Every admin change, approval, denial, delivery, proxy decision, revocation, and expiry is attributable to a person and session ID, with no credential or session token in audit data. Admin mutations, approvals, denials, and revocations fail closed if their synchronous audit write fails.
- Magic-link sessions from `auth.example.com` are rejected on both `/approve` and `/admin`; stale sessions must re-authenticate before admin writes or high-risk approvals.
- SSRF targets (non-HTTPS, IP literals, loopback/private ranges, vault/proxy/auth hosts), encoded path-traversal attempts (`%2e`, `%2f`, `\`), method-override headers, and D1 metadata/AAD mismatches are rejected.
- SQL connections reject multi-statement strings on `/query` and `/execute`, enforce verified TLS, enforce per-connection concurrency caps, and wrap read-only queries in read-only transactions in addition to using a read-only database role.
- Changing connector or transport code still deploys the relevant Worker; adding data, connections, and secrets does not.

## 13. Not in v1

Generic forward proxying, raw TCP/TLS proxying, local TLS interception, WebSockets or gRPC, persistent SQL sessions, interactive SQL shells, long-running SQL jobs, new protocol connectors without a proxy deploy, credential retrieval by anyone, rolling grants, proof-of-possession tokens, automated bundle migration, nested groups, explicit deny rules, SCIM or directory sync, per-permission TTL overrides, and combining multiple connections for the same service in one session.

The central idea: explicitly approved named connections, used through a static proxy with short-lived sessions, where adding or rotating connections is a write in the admin UI, the proxy never holds the key, and the agent never holds the underlying credential.
