# Contributing

Thanks for helping improve Claimcheck. The active implementation is the unified
Go service in `cmd/claimcheck` and `internal/`, with the TypeScript UI in
`web/` and the agent-facing guide/CLI source in `agent/`.

## Development setup

Requirements: Node.js 22.12+ (Node 24 recommended), Go 1.27.5+, and PostgreSQL 16+
for the vault integration test.

```sh
npm ci
npm run build:web
go test -mod=vendor ./...
npm run test:relay
npm run typecheck
```

For the Postgres end-to-end test:

```sh
TEST_DATABASE_URL='postgres://claimcheck:claimcheck@127.0.0.1:5432/claimcheck?sslmode=disable' \
  go test -mod=vendor ./internal/vault -run TestEndToEnd -v
```

Local development run instructions and the development auth caveat are in the
README.

## Pull requests

- Keep API/business logic in Go and browser UI code in TypeScript.
- Add or update tests for behavior changes where practical.
- Run `npm run typecheck`, `go test -mod=vendor ./...`, and
  `npm run test:relay` before opening a PR.
- Do not commit real credentials, Access audience tags, account/zone IDs, vault
  keys, or session tokens.
- If your change affects users, mention the changelog entry you added under
  `[Unreleased]` in `CHANGELOG.md`.

## Versioning and releases

Claimcheck uses Semantic Versioning. `VERSION` is the single source of truth for
the release version; `package.json` and `package-lock.json` must match it
(`npm run check:version`). Changelog entries are curated manually. See
[docs/RELEASING.md](docs/RELEASING.md) for the release runbook.

Security issues should be reported privately per [SECURITY.md](SECURITY.md), not
as public issues or PRs.
