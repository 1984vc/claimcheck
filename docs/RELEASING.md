# Releasing Claimcheck

Claimcheck follows [Semantic Versioning](https://semver.org/) with tags of the
form `vMAJOR.MINOR.PATCH` (pre-releases use `-rc.N`). The release version lives
in [`VERSION`](../VERSION); `package.json` and `package-lock.json` must match
it. Changelog entries are curated manually in
[`CHANGELOG.md`](../CHANGELOG.md).

## Versioning policy

- **0.x releases:** pre-1.0. Minor releases may contain breaking changes and
  backwards-incompatible schema or configuration changes; they are called out in
  the changelog. Patch releases contain fixes and small compatible improvements.
- **1.0 and later:** standard SemVer. Breaking changes require a major release;
  additive, backward-compatible changes use a minor; fixes use a patch.
- **HTTP API:** `/v1` remains backward compatible within a major release.
  Breaking API changes ship under a new path prefix (`/v2`).
- **Database:** migrations embedded in the binary are applied on vault startup.
  A new migration should be additive (expand/contract) so the previous image can
  still run during a rollout or rollback. Destructive changes require a major
  release and an explicit backup/upgrade note.
- **Configuration:** new environment variables in minor releases are optional or
  have safe defaults. Renames/removals are deprecated first and removed only at
  a breaking release.

## Cutting a release

1. Make sure `main` is green in CI.
2. Add the release notes under `[Unreleased]` in `CHANGELOG.md`, then move them
   into a new `## [X.Y.Z] - YYYY-MM-DD` section (Keep a Changelog categories:
   Added, Changed, Deprecated, Removed, Fixed, Security).
3. Bump the version files (do not tag yet):

   ```sh
   node scripts/bump-version.mjs 0.1.1
   npm run check:version
   ```

   Commit both the version bump and changelog.
4. Tag the release and push the tag:

   ```sh
   git tag -a v0.1.1 -m "Claimcheck v0.1.1"
   git push origin v0.1.1
   ```

5. The **Release** GitHub Actions workflow runs CI, verifies the tag matches
   `VERSION`, and publishes:
   - `claimcheck_<version>_{linux,darwin}_{amd64,arm64}.tar.gz`
   - `grant.mjs` (standalone CLI asset)
   - `SHA256SUMS`
   - `sbom.spdx.json`
   - build provenance attestations for the release files
   - multi-arch container images in GHCR:
     - `ghcr.io/1984vc/claimcheck:<version>` (relay/combined)
     - `ghcr.io/1984vc/claimcheck-vault:<version>` (vault + cloudflared)
   - a GitHub Release whose notes come from the matching `CHANGELOG.md`
     section plus image digests.

Pre-release tags such as `v0.2.0-rc.1` are published as GitHub pre-releases and
do not update the `latest` image tag.

6. Verify the release page, checksums, and image digests. Then deploy the
   desired version following [docs/UPGRADING.md](./UPGRADING.md) and
   [docs/DEPLOYMENT.md](./DEPLOYMENT.md). Release publication does not
   automatically deploy production.

## Hotfixes

Branch from the affected tag, make the fix with tests, add a patch entry to
`CHANGELOG.md`, bump to `X.Y.Z+1`, and tag from that branch. If `main` has
diverged, merge or cherry-pick the fix back to `main` afterwards.

## Release artifacts and verifying them

- Verify checksums: `sha256sum -c SHA256SUMS` in a directory containing all
  release assets.
- Verify binary version: `claimcheck --version` prints version, commit, and build
  date; `grant.mjs --version` prints the CLI version.
- Image digests are listed in the GitHub Release notes and can be checked with
  `docker buildx imagetools inspect ghcr.io/1984vc/claimcheck:<version>`.
- The released `grant.mjs` has placeholder vault/relay defaults. Use the copy
  served by your vault at `https://<vault>/v1/cli.mjs` for an immediately
  configured CLI, or set `GRANT_URL` (and optionally `GRANT_RELAY_URL`) when
  using the release asset. `scripts/install-cli.sh` installs a pinned release
  and verifies its checksum.
