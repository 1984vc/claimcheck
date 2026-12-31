# Changelog

All notable changes to Claimcheck are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Nothing yet.

## [0.1.1] - 2026-12-31

### Added
- Public `/guide` and `/docs` routes (including `/docs/`, `/v1/docs`, HTML,
  plain-text, and JSON representations) for agents and readers without a login.
- `/health`, the guide, and guide JSON now advertise the public docs and guide
  URLs.

### Changed
- Cloudflare Access deployment docs now list `/guide` and `/docs` as public
  paths; authentication remains required for listing credentials and scoped
  access.

## [0.1.0] - 2026-12-31

First tagged release of the unified Go vault + relay.

### Added
- Unified `claimcheck` Go binary with `vault`, `relay`, and `combined` roles.
- Postgres-backed store with embedded migrations, HPKE-sealed connection
  records, one-time session delivery, long-poll and WebSocket wakeups, and
  audit logging.
- Embedded TypeScript admin, approval, account, onboarding, and passkey UI.
- Cloudflare Access JWT verification, CSRF/Origin protection, reauthentication
  flow, and chained Access sign-out that clears application and team cookies.
- WebAuthn passkeys with step-up verification, invited-user onboarding, admin
  passkey reset, and passkey-gated approvals.
- HTTP relay, SQL query endpoint, and Postgres wire tunnel over WebSocket.
- Hosted zero-dependency CLI (`grant`) at `/v1/cli.mjs` with login, grant,
  proxy, SQL, tunnel, and revoke commands.
- Build/version metadata exposed by `claimcheck --version`, `grant --version`,
  vault `/health`, `/api/me`, startup logs, and container image labels.
- GitHub Actions CI and tag-driven GitHub Releases with cross-platform static
  binaries, CLI artifact, checksums, provenance attestations, SBOM, and
  multi-architecture GHCR images.
- Generic self-hosting, upgrading, and release documentation.

### Changed
- Documentation now covers release installation, GHCR images, and versioning
  policy.

### Removed
- Legacy Cloudflare Worker implementation, D1 migrations, Wrangler
  configuration, and its Vitest test suite. They remain available in git
  history.
