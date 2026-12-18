# Security policy

## Reporting a vulnerability

Please report security issues privately using GitHub's Security Advisory
feature for this repository ("Report a vulnerability"). Do not open a public
issue or include exploit details, credentials, or session tokens in a public
discussion.

Include a minimal description, affected version/commit, and reproduction steps
or a proof of concept where possible. Please avoid accessing or modifying data
that does not belong to you.

## Scope and design notes

Secret Vault is a credential broker: the vault Worker is the trust anchor for
stored credentials, while the proxy role holds no decryption key. The README
describes the intended security model and known limitations, including the
upstream header-echo risk and the absence of proof-of-possession tokens.

Never include real Cloudflare account IDs, zone IDs, Access audience tags,
API tokens, vault key JSON, or upstream credentials in reports, test fixtures,
or commits.
