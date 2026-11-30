# Contributing to MPVPN

MPVPN is free software under the GNU GPL v3.0. Contributions are welcome –
bug reports, documentation, translations and code.

## Reporting bugs

Open an issue with:

- the MPVPN version (`mpvpn-pro -version`) and how it runs (RAM-disk image, Alpine, Debian, …),
- what you did, what you expected and what happened,
- the relevant log lines (`/var/log/mpvpn.log`, `journalctl -u mpvpn` or admin UI → Protokoll).

**Remove secrets before posting:** private keys, pre-shared keys, account
numbers, passwords, tokens and public IP addresses. Never attach a backup or a vault.

Security problems: please do not open a public issue – see [SECURITY.md](SECURITY.md).

## Code

```sh
make test     # go test ./...
make vet
make uitest   # admin UI checks (node + npm)
cd ramdisk && go test ./...   # RAM-disk tools
```

- Go code is formatted with `gofmt`; shell scripts pass `shellcheck`.
- Every feature needs tests and documentation (README, `docs/`, the manuals in
  `docs/anleitung/`). Changes must apply live and stay configurable through the
  config file and the shell (`mpvpn-pro -set …`).
- Nothing may leave the box outside a tunnel; keep IPv6 off; never log secrets.
- By contributing you agree that your contribution is licensed under the GPL v3.0.
