# Encryption key management and rotation

This document is the operational runbook for the Claimcheck record encryption
keys: what they protect, how they are stored in Cloudflare, how the Worker uses
them, and how to rotate, verify, roll back, and recover them. New to the
project? Start with the [README](../README.md) for the architecture and
deployment steps, and see [SECURITY.md](../SECURITY.md) for the security model.

## What the vault keys are

The vault uses **one long-lived HPKE keypair**, called the record key, to protect
connection bodies in D1. It is **not** an individual upstream credential and is
not used to encrypt session tokens or passkeys.

- **Suite:** HPKE RFC 9180 with `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`,
  and `AES-256-GCM`.
- **Keys:** raw 32-byte X25519 public and private keys, encoded as base64url.
- **Key id (`kid`):** matches `^[A-Za-z0-9_-]{1,40}$`. Date-based ids such as
  `k20260101` are conventional because they are easy to sort and audit.
- **Key JSON:** the value stored in a Cloudflare Worker secret (or Secrets
  Store) is one JSON object:

  ```json
  {"id":"kYYYYMMDD","publicKey":"<base64url-32-bytes>","privateKey":"<base64url-32-bytes>"}
  ```

  The private key is part of that JSON. Never commit it, print it, paste it into
  chat, or pass it with Wrangler's `--value` flag (which would leave it in shell
  history and process lists). See [Secret handling](#secret-handling).

### What gets encrypted

When an admin adds or rotates a connection, the browser:

1. Fetches the **current public key** from `/admin/api/seal-key` (which returns
   only `{ kid, publicKey }`).
2. Seals the connection body (origin, base path, injection header/secret,
   capabilities, TTL limits, `requirePasskey`, and request-body limits) with
   HPKE to that public key.
3. Sends only the sealed envelope `{ v, kid, enc, ct }` to the Worker.

D1 stores the ciphertext envelope plus public metadata (name, service,
capabilities, TTL limits, `require_passkey`, timestamps). Plaintext credentials
never reach the Worker or D1.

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
first line; the Worker still accepts that legacy prefix when decrypting existing
records. New records always seal with `claimcheck:record:v1`.

At proxy authorization time, the Worker reads the envelope for the granted
connection version, looks up the matching private key by `envelope.kid`, decrypts
and validates the sealed body, and checks that the sealed public metadata
(capabilities, `requirePasskey`, `maxTtlSeconds`) matches D1. Any missing key,
wrong AAD, or metadata mismatch fails closed with `record_integrity`.

## Where the keys live

The Worker reads two optional bindings in `src/crypto/keyring.ts`:

- `VAULT_KEY_CURRENT` (required in production): the key new records seal to.
- `VAULT_KEY_PREVIOUS` (optional): the old key kept during a rotation or
  migration so existing records still open.

Each binding can be either:

1. **An encrypted Worker secret** (recommended), set with
   `wrangler secret put`. This is the default and simplest deployment; no
   extra Wrangler config is needed beyond the Worker code.
2. **A Cloudflare Secrets Store binding** via `secrets_store_secrets` in
   `wrangler.jsonc`:

```jsonc
"secrets_store_secrets": [
  {
    "binding": "VAULT_KEY_CURRENT",
    "store_id": "<your-store-id>",
    "secret_name": "VAULT_KEY_CURRENT"
  }
]
```

A Secrets Store binding can be used for either key name. Secrets Store is
optional; its beta limits (roughly 100 secrets and 1 KB each) are far above
what one or two record keys need. Whichever storage you use, `loadKeyring()`
reads the bindings at runtime:

- `loadKeyring()` reads `VAULT_KEY_CURRENT`, and `VAULT_KEY_PREVIOUS` when
  present, and builds a map keyed by each key JSON's `id`.
- `currentPublicKey()` reads `VAULT_KEY_CURRENT` and returns only
  `{ kid, publicKey }`.
- The private key is used only inside the Worker during authorization. There is
  no endpoint that returns it or decrypts a connection for an admin.

Only the vault record key(s) live in Worker secrets / Secrets Store. Individual
connection credentials live only as sealed envelopes in D1. Local development
and tests use plain bindings from `.dev.vars` / `vitest.config.ts`, never a
production key.

The key is bound only to a `vault` or `combined` Worker. A proxy-only Worker
(`VAULT_ROLE=proxy`) or standalone Node relay has no key binding, D1, or Durable
Object; it receives one short-lived execution plan at a time from the vault over
private RPC or the authenticated `POST /v1/relay/authorize` endpoint.

## Secret handling

- Set key values through the interactive Wrangler prompt (`wrangler secret put`)
  or the Cloudflare dashboard. Do **not** use `--value` or pass the JSON as a
  command-line argument: the value can end up in shell history and process
  lists.
- If you use Secrets Store, put the key value through the dashboard or the
  interactive prompt. Do not use `secrets-store secret create --value ...` or
  `update --value ...` for the same reason.
- Keep the current key JSON in a secure password manager or encrypted escrow
  outside the repository if you need to restore it or set it as
  `VAULT_KEY_PREVIOUS` during rotation. A Worker secret cannot be read back.
- Do not commit generated key files, `.dev.vars`, command output, or backups to
  this repository.
- Do not print key JSON to chat, logs, or CI output. `wrangler secret list` and
  `secrets-store secret list` show names/ids, not values.
- The key JSON is small (< 1 KB), well within Secrets Store's per-secret limit
  if you choose that option.

## Initial setup (new deployment)

For a fresh deployment (and the surrounding Cloudflare/Access setup, see the
[README deployment guide](../README.md#deploying-to-cloudflare)):

1. Generate a keypair locally:

   ```sh
   npm run keygen -- kYYYYMMDD
   ```

   This prints `VAULT_KEY_CURRENT='{"id":...}'`. Keep it in the shell/session
   only long enough to store it, or copy it directly from a secure password
   manager. Save a copy in your password manager if you will rotate later; do
   not save it in the repository.

2. Store the key as an encrypted Worker secret. Omit the value so Wrangler
   prompts interactively:

   ```sh
   npx wrangler secret put VAULT_KEY_CURRENT -c wrangler.jsonc
   ```

   If you prefer Secrets Store, create the secret with the interactive prompt:

   ```sh
   npx wrangler secrets-store secret create \
     <YOUR_STORE_ID> \
     --name VAULT_KEY_CURRENT \
     --scopes workers \
     --remote
   ```

   and add the matching `secrets_store_secrets` binding to `wrangler.jsonc`
   (with `binding` set to `VAULT_KEY_CURRENT`, `store_id` set to your store id,
   and `secret_name` set to `VAULT_KEY_CURRENT`).

3. Confirm the secret exists without printing its value:

   ```sh
   npx wrangler secret list -c wrangler.jsonc
   # or, for Secrets Store:
   npx wrangler secrets-store secret list <YOUR_STORE_ID> --remote --per-page 50
   ```

4. Deploy and verify:

   ```sh
   npm run deploy
   curl -sS https://grant.example.com/health
   ```

   Expect `{"ok":true,"keyLoaded":true}`. Sign in to `/admin`, add a test
   connection, and check that the connection detail page shows the expected
   `kid`. The browser only ever receives the public key from
   `/admin/api/seal-key`.

5. For local development only, put a separately generated local key JSON in
   `.dev.vars` as `VAULT_KEY_CURRENT` (and optionally `VAULT_KEY_PREVIOUS`).
   Never reuse the production key locally.

## Rotation runbook

Rotation is **two-binding rotation**: the Worker supports at most two keys at a
time, `VAULT_KEY_CURRENT` and `VAULT_KEY_PREVIOUS`. Complete one rotation before
starting another.

During rotation, old records keep working because their envelope stores the old
`kid` and the Worker still has the old private key under
`VAULT_KEY_PREVIOUS`. New records seal to the new current key. There is no
downtime and no redeploy needed when adding or rotating connections.

### Preflight

1. Record the current key id and check existing envelopes (this prints no key
   material or ciphertext):

   ```sh
   npx wrangler d1 execute claimcheck --remote -c wrangler.jsonc --command \
     "SELECT c.id, c.current_version, json_extract(v.envelope, '$.kid') AS kid
      FROM connections c
      JOIN connection_versions v
        ON v.connection_id = c.id AND v.version = c.current_version
      ORDER BY c.id"
   ```

   You can also read `kid` from `/admin/api/seal-key` while signed in.

2. Run tests and typecheck before changing production:

   ```sh
   npm test && npm run typecheck
   ```

3. Make sure you have a way to re-enter every active connection's credential in
   the admin UI. The vault is write-only: rotating a connection creates a new
   sealed version, but the old plaintext credential cannot be revealed. Admins
   must supply the credential again (from their password manager/upstream
   console) when moving a connection to the new key.

### Step 1 — Preserve the old key as `VAULT_KEY_PREVIOUS`

You need the old key JSON from your secure backup. Set it as a second Worker
secret:

```sh
npx wrangler secret put VAULT_KEY_PREVIOUS -c wrangler.jsonc
```

Paste the current key JSON at the prompt. Do not change `VAULT_KEY_CURRENT`
yet. (With Secrets Store, duplicate without printing using
`wrangler secrets-store secret duplicate <STORE_ID> --secret-id
<CURRENT_SECRET_ID> --name VAULT_KEY_PREVIOUS --scopes workers --remote`, then
bind `VAULT_KEY_PREVIOUS` to that store secret in `wrangler.jsonc` and deploy.)

### Step 2 — Verify both bindings are active

For Worker secrets, a `secret put` updates the Worker secrets version. For
Secrets Store bindings, deploy after adding the second binding:

```sh
npm run deploy
curl -sS https://grant.example.com/health
```

This ordering matters: the old key must be available under
`VAULT_KEY_PREVIOUS` before it is removed from `VAULT_KEY_CURRENT`.

### Step 3 — Generate and install the new current key

1. Generate a fresh key with a **new** id:

   ```sh
   npm run keygen -- kYYYYMMDD
   ```

2. Store the new JSON as `VAULT_KEY_CURRENT` using the interactive prompt:

   ```sh
   npx wrangler secret put VAULT_KEY_CURRENT -c wrangler.jsonc
   ```

   (With Secrets Store, use
   `wrangler secrets-store secret update <STORE_ID> --secret-id
   <CURRENT_SECRET_ID> --remote` and paste the new JSON at the prompt.)

3. Confirm the new value is being used by the Worker. Check the signed-in
   `/admin/api/seal-key` response or rotate a connection and confirm the detail
   page's **Key** column shows the new `kid`. If a Secrets Store binding still
   serves the old value after a short wait, redeploy with `npm run deploy`.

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

Useful D1 check (no ciphertext or plaintext is printed):

```sh
npx wrangler d1 execute claimcheck --remote -c wrangler.jsonc --command \
  "SELECT c.id, c.current_version, json_extract(v.envelope, '$.kid') AS kid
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
- `npm test && npm run typecheck` still pass.

Then:

1. Delete the `VAULT_KEY_PREVIOUS` Worker secret (or, for Secrets Store, remove
   its binding from `wrangler.jsonc` and deploy):

   ```sh
   npx wrangler secret delete VAULT_KEY_PREVIOUS -c wrangler.jsonc
   npm run deploy
   curl -sS https://grant.example.com/health
   ```

   With Secrets Store, also delete the old stored secret:

   ```sh
   npx wrangler secrets-store secret delete \
     <YOUR_STORE_ID> \
     --secret-id <PREVIOUS_SECRET_ID> \
     --remote
   ```

2. Verify only `VAULT_KEY_CURRENT` remains (in `wrangler secret list` or
   `secrets-store secret list`).

Any remaining old-`kid` envelope now fails closed with `record_integrity` rather
than decrypting; it never falls back to plaintext. Old revoked versions can be
left in D1 as unreadable historical envelopes or cleaned up separately.

### Rotation rollback

While `VAULT_KEY_PREVIOUS` still contains the old key:

- **Old records fail to open:** check the Worker logs for `unknown vault key id`
  or keyring binding errors. Confirm `VAULT_KEY_PREVIOUS` contains the old JSON
  and its `id` matches the `kid` stored in the envelopes. Do not delete the old
  secret while diagnosing.
- **New key was installed incorrectly:** restore the old JSON into
  `VAULT_KEY_CURRENT` using the interactive `wrangler secret put` prompt.
  Because `VAULT_KEY_PREVIOUS` still holds the old key, both old and any
  new-version records remain decryptable while you fix the current binding.
- **New records are not using the new key:** check `/admin/api/seal-key` returns
  the new `kid`; if not, wait for secret propagation or redeploy. Never force a
  browser to seal to an old key just to finish a rotation.

## Emergency procedures

### Suspected key compromise

A compromised record key plus a copy of D1 ciphertext allows offline decryption,
so treat all credentials sealed under that key as exposed.

1. Immediately turn on the global kill switch in `/admin` (stops proxy
   authorization without a deploy).
2. Generate a new key and rotate `VAULT_KEY_CURRENT` as described above. Because
   the old key is compromised, do not plan to leave it bound longer than needed.
3. Re-enter and rotate every affected upstream credential itself (not just
   re-seal it), revoke old connection versions, and issue new sessions.
4. Remove the old key from `VAULT_KEY_PREVIOUS` / Secrets Store and delete any
   previous binding after the new versions are live.
5. Review audit events and Worker logs; turn the kill switch off only after the
   incident is contained.

### Lost or corrupted current key

- If `VAULT_KEY_CURRENT` cannot be read or parsed, `loadKeyring()` fails closed
  and no connection can be decrypted or sealed (`vault_key_not_configured` /
  `internal_error`). Restore the exact key JSON from secure backup if available.
- If the private key is lost and no backup exists, all connection records sealed
  only to that key are unrecoverable. Generate a new key and recreate the
  connections/credentials in `/admin`.
- If `VAULT_KEY_CURRENT` is corrupted while `VAULT_KEY_PREVIOUS` still has a
  valid old key, restore a valid `VAULT_KEY_CURRENT` value or temporarily point
  current at a valid key, then re-seal records as needed. Do not leave the
  keyring binding pointing at invalid JSON.

### More than one key generation

The keyring loads exactly one current key and at most one previous key. Do not
run a second rotation until the first is fully completed and `VAULT_KEY_PREVIOUS`
has been retired.

## Local development and tests

- `.dev.vars` holds plain local key JSON generated with `npm run keygen`; it is
  ignored by git.
- `vitest.config.ts` contains a fixed **test-only** key pair. Never reuse it in
  any deployed environment.
- Tests use `VAULT_KEY_PREVIOUS` only to verify that old envelopes still open
  during rotation; production has no previous binding until a rotation is in
  progress.
