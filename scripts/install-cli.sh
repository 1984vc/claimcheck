#!/bin/sh
# Install the Claimcheck `grant` CLI from GitHub Releases.
#
# Usage:
#   scripts/install-cli.sh [version] [install-dir]
#
# version defaults to "latest"; install-dir defaults to ~/.local/bin.
# Set REPO to override the GitHub repository (default 1984vc/claimcheck).
set -eu

version="${1:-latest}"
install_dir="${2:-$HOME/.local/bin}"
repo="${REPO:-1984vc/claimcheck}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "error: $1 is required" >&2; exit 1; }; }
need curl
if command -v sha256sum >/dev/null 2>&1; then
  verify() { (cd "$1" && grep '  grant.mjs$' SHA256SUMS > grant.sha256 && sha256sum -c grant.sha256 >/dev/null); }
elif command -v shasum >/dev/null 2>&1; then
  verify() { (cd "$1" && grep '  grant.mjs$' SHA256SUMS > grant.sha256 && shasum -a 256 -c grant.sha256 >/dev/null); }
else
  echo "error: sha256sum or shasum is required" >&2
  exit 1
fi

if [ "$version" = "latest" ]; then
  base="https://github.com/${repo}/releases/latest/download"
else
  case "$version" in v*) ;; *) version="v${version}" ;; esac
  base="https://github.com/${repo}/releases/download/${version}"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "${base}/grant.mjs" -o "$tmp/grant.mjs"
curl -fsSL "${base}/SHA256SUMS" -o "$tmp/SHA256SUMS"
verify "$tmp"
mkdir -p "$install_dir"
install -m 0755 "$tmp/grant.mjs" "$install_dir/grant"
echo "installed $install_dir/grant"
echo "Run '$install_dir/grant --version' to verify."
echo "Set GRANT_URL=https://your-vault.example (and optionally GRANT_RELAY_URL) unless this CLI came from your vault's own /v1/cli.mjs."
