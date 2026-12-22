# Encryption key management and rotation

This document is the operational runbook for the Claimcheck record encryption
keys: what they protect, how they are stored for the Go vault on Fly, how the
vault uses them, and how to rotate, verify, roll back, and recover them. New to
the project? Start with the [README](../README.md) for the architecture and
deployment steps, [docs/FLY_GRANT.md](./FLY_GRANT.md) for the Fly grant vault,
and [SECURITY.md](../SECURITY.md) for the security model.

## What the vault keys are

The vault uses **one long-lived HPKE keypair**, called the record key, to protect
connection bodies in Postgres. It is **not** an individual upstream credential
and is not used to encrypt session tokens or passkeys.

- **Suite:** HPKE RFC 9180 with `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`,
  and `AES-256-GCM`.
- **Keys:** raw 32-byte X25519 public and private keys, encoded as base64url.
- **Key id (`kid`):** matches `^[A-Za-z0-9_-]{1,40}$`. Date-based ids such as
  `k20260101` are conventional because they are easy to sort and audit.
- **Key JSON:** one JSON object stored in a Fly secret on the vault app:

  ```json
  {"id":"kYYYYMMDD","publicKey":"<base64url-32-bytes>","privateKey":"<base64url-32-bytes>"}
  ```

  The private key is part of that JSON. Never commit it, print it, paste it into
  chat, or pass it on a command line. See [Secret handling](#secret-handling).

### What gets encrypted

When an admin adds or rotates a connection, the browser:

1. Fetches the **current public key** from `/api/admin/seal-key` (which returns
   only `{ kid, publicKey }`).
2. Seals the connection body (origin, base path, injection header/secret,
   capabilities, TTL limits, `requirePasskey`, and request-body limits) with
   HPKE to that public key.
3. Sends only the sealed envelope `{ v, kid, enc, ct }` to the vault.

Postgres stores the ciphertext envelope in `connection_versions.envelope` plus
public metadata (name, service, capabilities, TTL limits, `require_passkey`,
timestamps). Plaintext credentials never reach the vault server or Postgres.

The AEAD associated data (AAD) binds each envelope to:

```text
claimcheck:record:v1
<connection id>
<version>
<service>
<kind>
<kid>
```

Records sealed before the Claimcheck rename used `secret-vault:record:v1` as the
first line; the Go vault still accepts that legacy prefix when decrypting
existing records. New records always seal with `claimcheck:record:v1`.

At relay authorization time, the vault reads the envelope for the granted
connection version, looks up the matching private key by `envelope.kid`, decrypts
and validates the sealed body, and checks that the sealed public metadata
(capabilities, `requirePasskey`, `maxTtlSeconds`) matches the database row. Any
missing key, wrong AAD, or metadata mismatch fails closed with
`record_integrity`.

## Where the keys live

The active deployment stores the keys as Fly secrets on **`claimcheck-grant`**
(the Go `vault` role). The vault reads:

- `VAULT_KEY_CURRENT` (required in production): the key new records seal to.
- `VAULT_KEY_PREVIOUS` (optional): the old key kept during a rotation or
  migration so existing records still open.

The keyring lives in `internal/crypto/keyring.go` and is loaded from the process
environment at startup. At most two keys are active at a time, and each key is
addressed by its JSON `id` (`kid`).

Only the vault role has the key. The `relay` role on Fly has no
`VAULT_KEY_CURRENT`/`VAULT_KEY_PREVIOUS`, no `DATABASE_URL`, and no keyring
binding. Individual connection credentials live only as sealed envelopes in
Postgres.

The keys are loaded only by the vault: `/health` reports `keyLoaded: true`
without revealing key material, `/api/admin/seal-key` returns only the current
public key, and there is no endpoint that returns a private key or decrypts a
connection for an admin.

## Secret handling

- Set key values through `fly secrets import` from a mode-`0600` file or a
  secure password manager, or through the Fly dashboard. Do not put key JSON in
  a shell command argument: it can end up in shell history and process lists.
- Delete any temporary file used for `fly secrets import` immediately after the
  secret is stored.
- Keep the current key JSON in a secure password manager or encrypted escrow
  outside the repository if you need to restore it or set it as
  `VAULT_KEY_PREVIOUS` during rotation. Fly secrets cannot be read back.
- Do not commit generated key files, `.dev.vars`, command output, or backups to
  this repository.
- Do not print key JSON to chat, logs, or CI output. `fly secrets list -a
  claimcheck-grant` shows names and digests, not values.
- The relay app must not have key secrets. If you see `VAULT_KEY_*` on
  `claimcheck-relay`, remove it with `fly secrets unset`.

## Initial setup (new deployment)

For a fresh deployment (and the surrounding Fly/Tunnel/Access setup, see
[docs/FLY_GRANT.md](./FLY_GRANT.md) and the [README](../README.md#deploying)):

1. Generate a keypair locally without printing it into a shared terminal log if
   possible:

   ```sh
   go run ./cmd/claimcheck keygen --id kYYYYMMDD
   ```

   This prints the key JSON object. Save it in your password manager or a
   protected local file.

2. Store the key as a Fly secret on the vault app. Use a mode-`0600` import file
   so the value is not in shell history:

   ```sh
   umask 077
   # Put the key JSON on one quoted line in a temporary file:
   # VAULT_KEY_CURRENT='{"id":"kYYYYMMDD","publicKey":"...","privateKey":"..."}'
   fly secrets import -a claimcheck-grant < /path/to/claimcheck-key.env
   rm -f /path/to/claimcheck-key.env
   ```

   Fly restarts the vault machine with the new secret.

3. Confirm the secret exists without printing its value:

   ```sh
   fly secrets list -a claimcheck-grant
   ```

4. Deploy/verify:

   ```sh
   curl -sS https://claimcheck.1984vc.com/health
   ```

   Expect `"ok":true` and `"keyLoaded":true`. Sign in to `/admin`, add a test
   connection, and check that the connection detail page shows the expected
   `kid`. The browser only ever receives the public key from
   `/api/admin/seal-key`.

5. For local development only, set a separately generated local key JSON in the
   process environment as `VAULT_KEY_CURRENT` (and optionally
   `VAULT_KEY_PREVIOUS`). Never reuse the production key locally.

## Rotation runbook

Rotation is **two-secret rotation**: the Go vault supports at most two keys at a
time, `VAULT_KEY_CURRENT` and `VAULT_KEY_PREVIOUS`. Complete one rotation before
starting another.

During rotation, old records keep working because their envelope stores the old
`kid` and the vault still has the old private key under `VAULT_KEY_PREVIOUS`.
New records seal to the new current key. There is no downtime and no relay
redeploy needed when adding or rotating connections.

### Preflight

1. Record the current key id and check existing envelopes (this prints no key
   material or ciphertext):

   ```sh
   psql "$DATABASE_URL" -c \
     "SELECT c.id, c.current_version, (v.envelope::jsonb)->>'kid' AS kid
      FROM connections c
      JOIN connection_versions v
        ON v.connection_id = c.id AND v.version = c.current_version
      ORDER BY c.id"
   ```

   You can also read `kid` from `/api/admin/seal-key` while signed in to `/admin`.

2. Run tests and typecheck before changing production:

   ```sh
   go test ./... && npm run test:relay && npm run typecheck
   ```

3. Make sure you have a way to re-enter every active connection's credential in
   the admin UI. The vault is write-only: rotating a connection creates a new
   sealed version, but the old plaintext credential cannot be revealed. Admins
   must supply the credential again (from their password manager/upstream
   console) when moving a connection to the new key.

### Step 1 — Preserve the old key as `VAULT_KEY_PREVIOUS`

You need the old key JSON from your secure backup. Store it as a second Fly
secret on the vault app without changing `VAULT_KEY_CURRENT` yet:

```sh
umask 077
# VAULT_KEY_PREVIOUS='<old key JSON>'
fly secrets import -a claimcheck-grant < /path/to/claimcheck-previous.env
rm -f /path/to/claimcheck-previous.env
```

### Step 2 — Verify both secrets are active

Fly restarts the vault machine when secrets change. Verify health and that the
current `kid` is still reported by the signed-in `/api/admin/seal-key` response:

```sh
curl -sS https://claimcheck.1984vc.com/health
```

This ordering matters: the old key must be available under
`VAULT_KEY_PREVIOUS` before it is removed from `VAULT_KEY_CURRENT`.

### Step 3 — Generate and install the new current key

1. Generate a fresh key with a **new** id:

   ```sh
   go run ./cmd/claimcheck keygen --id kYYYYMMDD
   ```

2. Store the new JSON as `VAULT_KEY_CURRENT` using a mode-`0600` import file:

   ```sh
   umask 077
   # VAULT_KEY_CURRENT='<new key JSON>'
   fly secrets import -a claimcheck-grant < /path/to/claimcheck-current.env
   rm -f /path/to/claimcheck-current.env
   ```

3. Confirm the new value is being used by the vault. Check the signed-in
   `/api/admin/seal-key` response or rotate a connection and confirm the detail
   page's **Key** column shows the new `kid`.

At this point both keys work: `VAULT_KEY_CURRENT` is the new key, and
`VAULT_KEY_PREVIOUS` is the old key.

### Step 4 — Re-seal active connections

Every active connection's `current_version` must be sealed to the new key before
the old key can be removed:

1. In `/admin`, open each connection whose current version still shows the old
   `kid`.
2. Click **Rotate / new version** and enter the credential again. The browser
   seals the new version with the new current public key.
3. Verify the detail page lists the new version with the new **Key** (`kid`).
4. Repeat until all active connections have a current version with the new key.

Useful Postgres check (no ciphertext or plaintext is printed):

```sh
psql "$DATABASE_URL" -c \
  "SELECT c.id, c.current_version, (v.envelope::jsonb)->>'kid' AS kid
   FROM connections c
   JOIN connection_versions v
     ON v.connection_id = c.id AND v.version = c.current_version
   WHERE c.status = 'active'
   ORDER BY c.id"
```

Existing sessions stay pinned to the version they were approved against. Old
versions remain readable with `VAULT_KEY_PREVIOUS`, but after a connection is
rotated, new approvals use the new version. To stop old-version sessions
immediately, revoke the old version from the connection detail page; otherwise
wait at least the maximum grant TTL (`maxTtlSeconds`, at most 3600 seconds / 1
hour) after the last old-key approval before removing the old key.

### Step 5 — Retire `VAULT_KEY_PREVIOUS`

Only remove the old key after:

- Every active connection's current version uses the new `kid`.
- Any old version that must remain usable has been revoked or its sessions have
  expired (at least the maximum grant TTL has elapsed since the last old-key
  approval).
- `go test ./... && npm run test:relay && npm run typecheck` still pass.

Then:

```sh
fly secrets unset -a claimcheck-grant VAULT_KEY_PREVIOUS
curl -sS https://claimcheck.1984vc.com/health
```

Verify only `VAULT_KEY_CURRENT` remains with `fly secrets list -a
claimcheck-grant`.

Any remaining old-`kid` envelope now fails closed with `record_integrity` rather
than decrypting; it never falls back to plaintext. Old revoked versions can be
left in Postgres as unreadable historical envelopes or cleaned up separately.

### Rotation rollback

While `VAULT_KEY_PREVIOUS` still contains the old key:

- **Old records fail to open:** check the vault logs for `unknown vault key id`
  or keyring errors. Confirm `VAULT_KEY_PREVIOUS` contains the old JSON and its
  `id` matches the `kid` stored in the envelopes. Do not remove the old secret
  while diagnosing.
- **New key was installed incorrectly:** restore the old JSON into
  `VAULT_KEY_CURRENT` using `fly secrets import`. Because `VAULT_KEY_PREVIOUS`
  still holds the old key, both old and any new-version records remain
  decryptable while you fix the current secret.
- **New records are not using the new key:** check `/api/admin/seal-key` returns
  the new `kid`; if not, wait for the machine restart to finish or redeploy.
  Never force a browser to seal to an old key just to finish a rotation.

## Emergency procedures

### Suspected key compromise

A compromised record key plus a copy of Postgres ciphertext allows offline
decryption, so treat all credentials sealed under that key as exposed.

1. Immediately turn on the global kill switch in `/admin` (stops relay
   authorization without a redeploy).
2. Generate a new key and rotate `VAULT_KEY_CURRENT` as described above. Because
   the old key is compromised, do not plan to leave it bound longer than needed.
3. Re-enter and rotate every affected upstream credential itself (not just
   re-seal it), revoke old connection versions, and issue new sessions.
4. Remove the old key from `VAULT_KEY_PREVIOUS` and delete any previous secret
   after the new versions are live.
5. Review audit events and vault logs; turn the kill switch off only after the
   incident is contained.

### Lost or corrupted current key

- If `VAULT_KEY_CURRENT` cannot be read or parsed, the keyring fails closed and
  no connection can be decrypted or sealed (`vault_key_not_configured` /
  `internal_error`). Restore the exact key JSON from secure backup if available.
- If the private key is lost and no backup exists, all connection records sealed
  only to that key are unrecoverable. Generate a new key and recreate the
  connections/credentials in `/admin`.
- If `VAULT_KEY_CURRENT` is corrupted while `VAULT_KEY_PREVIOUS` still has a
  valid old key, restore a valid `VAULT_KEY_CURRENT` value or temporarily point
  current at a valid key, then re-seal records as needed. Do not leave the
  keyring pointing at invalid JSON.

### More than one key generation

The keyring loads exactly one current key and at most one previous key. Do not
run a second rotation until the first is fully completed and `VAULT_KEY_PREVIOUS`
has been retired.

## Local development and tests

- Go local development sets `VAULT_KEY_CURRENT` (and optionally
  `VAULT_KEY_PREVIOUS`) in the process environment from a key generated with
  `go run ./cmd/claimcheck keygen`. Never reuse production keys locally.
- The legacy Worker tests use `.dev.vars` and a fixed **test-only** key pair in
  `vitest.config.ts`. Never reuse that key in any deployed environment.
- Tests use `VAULT_KEY_PREVIOUS` only to verify that old envelopes still open
  during rotation; production has no previous secret until a rotation is in
  progress.

## Legacy Cloudflare Worker deployments

The original Worker implementation (`src/`, D1 `migrations/`) still reads
`VAULT_KEY_CURRENT` and `VAULT_KEY_PREVIOUS` from Worker secrets or Secrets
Store and stores envelopes in D1. For a legacy deployment, use the corresponding
Wrangler commands (`wrangler secret put`, `wrangler d1 execute`) to install and
inspect keys; the rotation, AAD, and rollback rules above are identical. New
deployments should use the Go vault on Fly and Fly Managed Postgres.
