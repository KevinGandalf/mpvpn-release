# Security policy

## Reporting a vulnerability

Please report security problems **privately** through GitHub:
repository → **Security** → **Report a vulnerability** (private vulnerability reporting).
Do not open a public issue for them.

Include the version, the setup and steps to reproduce. You will get an answer as
soon as possible; fixes are released as a new signed release and mentioned in the
changelog once users had a chance to update.

## Supported versions

Only the latest release gets security fixes. Boxes install it with
`mpvpn-pro -update-apply` or admin UI → Einstellungen → Updates.

## Verifying releases

Every release ships `SHA256SUMS` and, when signed, `SHA256SUMS.sig` and
`manifest.json.sig` (Ed25519 release key, public part in `internal/update`).
Boxes install updates only from a manifest signed with that key. Builds are
reproducible – see [docs/supply-chain.md](docs/supply-chain.md).
