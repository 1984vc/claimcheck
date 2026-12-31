## Summary

Describe the change and why it is needed.

## Testing

- [ ] `npm run typecheck`
- [ ] `go test -mod=vendor ./...`
- [ ] `npm run test:relay`
- [ ] Postgres E2E (`TEST_DATABASE_URL=... go test ./internal/vault -run TestEndToEnd`) if store/session/auth changed
- [ ] `npm run check:version` if version files changed

## Checklist

- [ ] No credentials, tokens, keys, or account-specific secrets are included
- [ ] Security implications considered (auth, relay boundaries, logging, SSRF)
- [ ] Changelog `[Unreleased]` updated if user-facing
- [ ] Docs updated if behavior or configuration changed
