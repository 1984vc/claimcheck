# Upgrading, backups, and rollback

Claimcheck 0.x releases may include breaking changes between minor versions. Read
the release notes in [CHANGELOG.md](../CHANGELOG.md) before upgrading.

## Before upgrading

1. Back up Postgres:

   ```sh
   pg_dump --format=custom --no-owner "$DATABASE_URL" > claimcheck-$(date +%Y%m%d).dump
   ```

2. Back up `VAULT_KEY_CURRENT` (and `VAULT_KEY_PREVIOUS` during rotation) in a
   secure secret store. Losing the record key makes sealed connection bodies
   unrecoverable; see [docs/KEY_MANAGEMENT.md](./KEY_MANAGEMENT.md). Never put
   keys in shell history or commit them.
3. Record the currently deployed image tag or digest and binary version
   (`claimcheck --version` / vault `/health`).
4. Review the release notes for migration or configuration changes.

## Upgrade order

The vault applies embedded Postgres migrations automatically at startup under a
Postgres advisory lock. Run one vault instance during a migration when possible.

- **Vault first**, then **relays**. Relays are stateless apart from active
  WebSocket tunnels; restarting a relay drops active tunnels, and agents can
  reconnect with a still-valid session token.
- On Fly, use the approved deployment flow or `fly deploy` with the desired
  GitHub Container Registry image, for example:

  ```sh
  fly deploy -c fly.grant.toml -a claimcheck-grant \
    --image ghcr.io/1984vc/claimcheck-vault:<version>
  ```

  Keep the existing secrets, `HOST=127.0.0.1`, `TRUSTED_PROXIES`, WebAuthn, and
  Cloudflare Tunnel configuration intact. Verify `/health` reports `"ok":true`,
  `"keyLoaded":true`, and the expected `version`.

- **Relay:** deploy `ghcr.io/1984vc/claimcheck:<version>` with the existing
  `VAULT_URL` and `VAULT_RELAY_TOKEN`. Verify `/health` returns
  `{"ok":true,"service":"claimcheck","role":"proxy"}`.

The migrations are designed to be expand/contract so the previous binary can
still operate after a minor rollout. If a release note says a migration is
destructive, treat the upgrade as one-way and restore from backup to roll back.

## Rollback

1. Stop traffic or accept a brief outage depending on the failure.
2. Roll the vault and relay back to the previous image tag/digest.
3. If the new binary applied an incompatible migration (rare and only called out
   in release notes), restore the Postgres backup from before the upgrade, then
   start the previous vault version. Restoring the database also reverts data
   changes made after the backup.
4. Confirm `/health`, sign-in through Cloudflare Access, approval flow, and a
   relay smoke request. Revoke any deployment sessions you created for the
   upgrade.

## Key rotation

Key rotation is independent of software upgrades; follow
[docs/KEY_MANAGEMENT.md](./KEY_MANAGEMENT.md) and keep `VAULT_KEY_PREVIOUS` until
every active connection version has been re-sealed to the new key.
