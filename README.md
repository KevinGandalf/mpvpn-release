# MPVPN – Multi-Path VPN Gateway

[![Discord](https://img.shields.io/badge/Discord-MPVPN_Community-5865F2?logo=discord&logoColor=white)](https://discord.gg/AWUYujqysC)

MPVPN is a VPN gateway for a whole network: it keeps several VPN connections
(WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5, Tailscale) open at the same time,
balances traffic over them, fails over in seconds and never lets anything leave
outside a tunnel. It runs as a normal Linux service or as a stateless RAM-disk
appliance booted from USB, ISO, KVM or PXE.

**MPVPN is free software under the [GNU General Public License v3.0](LICENSE).**
Every feature is included – there are no editions, no license keys and no
license server. Releases (binaries and boot images) are on the
[releases page](https://github.com/KevinGandalf/mpvpn-release/releases).

## Community

Questions, help and news: **[MPVPN on Discord](https://discord.gg/AWUYujqysC)**.

[<img src="docs/discord-qr.png" alt="QR code: MPVPN on Discord" width="180">](https://discord.gg/AWUYujqysC)

## Documentation

- **Start here:** [Installationsanleitung](docs/anleitung/installation.md) (German, step by step:
  RAM-disk image on USB/ISO/KVM/PXE, an Alpine box from scratch with `mpvpn-pro -install`, Debian/Ubuntu/Alma, first setup, updates)
- **Build and deploy the Go application:** [Go-Anwendung](docs/anleitung/go-anwendung.md) (German: installing Go and tools on Alpine/Debian/Ubuntu/Alma/macOS/Windows, building, cross-compiling, deploying, offline builds)
- **Only one Windows PC to protect?** MPVPN Lite: [guide](docs/anleitung/windows-lite-en.md), [Anleitung](docs/anleitung/windows-lite.md), preview
- [Benutzerhandbuch](docs/anleitung/benutzerhandbuch.md) and [Administratorhandbuch](docs/anleitung/administratorhandbuch.md) (German)
- Topics: [hardening](docs/hardening.md), [Netz-Fingerprint](docs/netz-fingerprint.md), [Rotation](docs/rotation.md), [Notfall](docs/notfall.md), [Paranoid](docs/paranoid.md), [Spuren & Speicher](docs/spuren-und-speicher.md), [updates](docs/updates.md), [supply chain](docs/supply-chain.md), [support matrix](docs/support-matrix.md), [OpenWrt](docs/openwrt.md), [Mac client](docs/obfuscation-mac.md), [management WireGuard](docs/management-wireguard.md), [Zugang für unterwegs](docs/roadwarrior.md), [Tailscale/Headscale](docs/tailscale.md), [Anbieter-Client](docs/fremd-client.md), [VLANs & Netzwerk](docs/vlan.md), [release process](docs/release-process.md)
- RAM-disk image build: [ramdisk/README.md](ramdisk/README.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) · security reports: [SECURITY.md](SECURITY.md)

## Features

| Feature | Notes |
|---------|--------|
| Multi-path WireGuard | Userspace netstack uplinks, several balancing strategies |
| Domain / IP / port / client rules | Domain rules use a DNS IP→name cache so TCP/UDP match after lookup; `src_ip` matches clients or a whole VLAN |
| VLANs | 802.1Q interfaces created live; per VLAN its own uplinks (e.g. VLAN 10 → NordVPN, VLAN 20 → Mullvad, drop or fallback when they are down), DNS through the same uplinks, own DHCP server, admin-UI-only VLANs, isolation – [docs/vlan.md](docs/vlan.md) |
| Certificates | Let's Encrypt certificates for the admin UI, the HTTP/3 access and the obfuscation relay: issued by DNS (Cloudflare, Hetzner, deSEC, DuckDNS, CNAME alias, script) or HTTP check, wildcards, automatic renewal at two thirds of the lifetime, keys encrypted ([docs/zertifikate.md](docs/zertifikate.md)) |
| Web proxy | own HTTP/HTTPS proxy for the LAN and the VLANs (port 3128, off by default): same rules, uplinks and DNS blocks per device, HTTPS tunnelled and never decrypted, HTTP cache in RAM, no access to local addresses, PAC file and distribution by DHCP (option 252) – [docs/proxy.md](docs/proxy.md) |
| Telegram proxy | own proxy for Telegram, off by default: SOCKS5 inside the road-warrior WireGuard (nothing visible from the internet) and/or Telegram's WEB proxy type over HTTPS behind the camouflage website, with one revocable link per person; only Telegram's own addresses, only through the VPN tunnels chosen per mode, never directly – [docs/telegram-proxy.md](docs/telegram-proxy.md) |
| Provider assistant | menu Anbieter: log in at NordVPN (WireGuard or OpenVPN UDP/TCP), PIA, IVPN, AzireVPN, AirVPN (WireGuard, OpenVPN UDP/TCP), Mullvad (switch `mullvad_api`) or Surfshark (WireGuard, OpenVPN, IPsec/IKEv2), pick country, city, protocol and servers, uplinks are created – the APIs in Go, no scripts; one account key per provider where the provider works that way; PIA keys renewed every 12 h and on failure; guided import for Proton, Windscribe, ExpressVPN, PureVPN; shell `-provider-*` – [docs/anbieter-assistent.md](docs/anbieter-assistent.md) |
| Netzwerk page | every device of the LAN and the VLANs as map, table and gateway star (MPVPN or router as gateway, by traffic and a ping test): neighbour table, DHCP, scan, mDNS/NetBIOS names, vendor (IEEE registry, offline), device type, uplinks used; RAM only, history switchable off; `-clients` in the shell; pin a device to an uplink with one click (rule with `src_ip`, `-device-uplink IP=UPLINK`); optional alert on new, unknown devices (UI, log, push via ntfy/Gotify/webhook through the tunnels, `-device-known`) |
| Health + failback | Probe, EWMA RTT; named rule falls back to balancer if uplink is down |
| First-run wizard | Once only, on the machine's current IPv4:9090, console PIN + generated WG keys |
| Encrypted config | Entire YAML as `MPVN1` vault (Argon2id + XChaCha20-Poly1305) at `/etc/mpvpn/config.vault` |
| HTTPS Admin Web-UI | `:8443`, bcrypt + sessions + lockout, optional 2FA (TOTP, security keys) |
| SQLite at rest | AES-256-GCM master key (`/etc/mpvpn/master.key`) for uplink `conf` |
| Encrypted vault export | `/api/vault/export` (admin password in `X-Admin-Password`, base64) or `mpvpn-pro -vault-export /dev/shm/mpvpn.vault` |
| OpenVPN uplinks | own Go implementation: UDP/TCP, tls-crypt(-v2), CBC/GCM, proxy, hybrid post-quantum TLS (X25519MLKEM768) |
| IPsec/IKEv2 uplinks | userspace via go-ipsec (no strongSwan, no kernel XFRM): EAP-MSCHAPv2 or PSK, hybrid post-quantum IKE SA (X25519 + ML-KEM, RFC 9370; `PQ = auto|require|off`), ESP in UDP into the uplink's own gVisor stack; router logins of providers like AdGuard VPN; web form with connection test, `-ipsec-add` – [docs/ipsec-ikev2.md](docs/ipsec-ikev2.md) |
| AmneziaWG uplinks | WireGuard disguised against DPI (junk packets, padding, own headers, imitation packets, AWG 3 header protection) via amneziawg-go in the uplink's own gVisor stack; AWG 1.0/2.0/3 files as the Amnezia app exports them – [docs/amneziawg.md](docs/amneziawg.md) |
| Transport fallback | per WireGuard/AmneziaWG uplink: Shadowsocks (AEAD UDP), SOCKS5 (UDP ASSOCIATE), HTTPS; switches when handshakes go unanswered, probes back – [docs/transport-fallback.md](docs/transport-fallback.md) |
| SOCKS5 uplinks | connections through a SOCKS5 proxy, reached through another uplink's gVisor stack (Mullvad's per-relay proxies: exit elsewhere without a second key) or over the WAN; TCP CONNECT, UDP ASSOCIATE with fallback – [docs/mullvad-spezifisch.md](docs/mullvad-spezifisch.md) |
| Mullvad extras | multihop via multihop_port, SOCKS5 exits of all relays, own servers first, PQ automatically |
| Menu Verbindung | add uplinks per type (WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5, Tailscale/Headscale): optional file import with preview, or by hand; they then show under Uplinks |
| Post-quantum WireGuard | Mullvad ephemeral peer (ML-KEM-1024), detected automatically (`pq_auto`); IVPN uplinks of the provider assistant: PSK via ML-KEM-1024 with every account key |
| Obfuscation | TLS or WebSocket, length-prefixed WG datagrams, optional shared token, mode `auto` (also in the RAM-disk image) |
| Supply chain | reproducible builds, govulncheck, pinned actions and modules, CycloneDX SBOM, offline root signing key – [docs/supply-chain.md](docs/supply-chain.md) |
| Mac client | `mpvpn-obfs`: WireGuard app on a Mac/laptop → HTTPS to your obfuscation relay – [docs/obfuscation-mac.md](docs/obfuscation-mac.md) |
| Tailscale / Headscale | **uplink**: own tailscaled per uplink (userspace, unprivileged), logged in at your Headscale or Tailscale, exits at an exit node of the tailnet – balanced and failed over like every uplink; **exit node**: the box is exit node / subnet router of the tailnet, so phone and laptop send all traffic on the road through MPVPN and its uplinks; Alpine package tailscale (in the RAM-disk image), no log uploads, IPv4 only – [docs/tailscale.md](docs/tailscale.md) |
| Provider client ("Fremd-Client") | the provider's own Linux client in a network namespace of its own as an uplink – AdGuard VPN (SOCKS5 mode), NordVPN incl. NordWhisper (gcompat), Surfshark Dausos (dausos-cli), any other client; installed from the admin UI (pinned version, checked SHA-256), AdGuard login from the dashboard; kill switch in the namespace, the client's own traffic NATed straight to the WAN; clients not included in the image – [docs/fremd-client.md](docs/fremd-client.md) |
| Remote access | optional management WireGuard: admin UI/SSH from outside only through an own tunnel, per-device keys + QR, optional LAN lock – [docs/management-wireguard.md](docs/management-wireguard.md) |
| DNS blocker | ads, trackers and malware blocked in MPVPN's own resolver (own Go code, off by default): selection of HaGeZi lists plus own lists (URL or pasted text), exceptions, different lists per device, subnet and VLAN, statistics of what was blocked when and for which device (RAM only), lists downloaded through the tunnels only – [docs/dns-sinkhole.md](docs/dns-sinkhole.md) |
| Road warrior | WireGuard access for own phones/laptops on the move (4G/5G): full tunnel through the box and its uplinks, preshared key per device, MTU 1280, QR code/file download, `-rw-add`; optionally hidden as HTTPS: HTTP/3 on 443 with a real Let's Encrypt certificate (TLS-ALPN, HTTP or DNS check – also behind CGNAT) and a masquerade website that looks like nginx, own error page, Hysteria-2-compatible (sing-box, Shadowrocket, Stash, Hiddify) – [docs/roadwarrior.md](docs/roadwarrior.md) |
| Rotation | switch active uplinks from a pool and WireGuard servers, manual or automatic with jitter – [docs/rotation.md](docs/rotation.md) |
| Paranoid mode | short-interval dead-man switch kept alive by knocks on IMAP/IMAPS/SMTP/DNS that look like failed logins, see [docs/paranoid.md](docs/paranoid.md) |
| Signed updates | signed releases fetched from GitHub (no account, no machine ID), signed manifest + changelog, notice in admin UI/CLI/login, optional `updates.auto_apply` (binary or RAM-disk image), see [docs/updates.md](docs/updates.md) |
| Operating system updates | packages of the system below MPVPN (Alpine, Debian/Ubuntu, RHEL family, openSUSE): daily check, dashboard/login notice, install now, once at a planned time or in a recurring maintenance window, optional reboot when needed (not on the RAM-disk, whose system is part of the image); end-of-support warning – [docs/os-updates.md](docs/os-updates.md) |

Update checks are on by default (`updates.enabled`), installing is opt-in
(`updates.auto_apply`). Every release file is SHA256-hashed and the manifest is
Ed25519-signed with the release key (`MPVPN_SIGNING_KEY` in CI).

## Installation

`make build` produces a static binary (pure-Go SQLite, `CGO_ENABLED=0`) that runs on
glibc and musl alike. The binary carries its own installer: `mpvpn-pro -install` (as root)
installs the packages it needs (iproute2, nftables, procps, ca-certificates), the OpenRC or
systemd services and the IPv6 switch-off – nothing but the binary is needed on the box.
From a source checkout, `deploy/install.sh ./mpvpn-pro` does the same. Step by step,
including a fresh Alpine box and installing Go: [installation guide](docs/anleitung/installation.md),
[Go application](docs/anleitung/go-anwendung.md).

### Alpine Linux (OpenRC)

```sh
wget https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/mpvpn-pro-linux-amd64
wget https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS 2>/dev/null | grep mpvpn-pro    # mpvpn-pro-linux-amd64: OK
chmod +x mpvpn-pro-linux-amd64 && ./mpvpn-pro-linux-amd64 -install
rc-service mpvpn start && tail -f /var/log/mpvpn.log
```

This installs `/etc/init.d/mpvpn` (supervise-daemon, restarts after a crash or an
auto-update) and `/etc/conf.d/mpvpn`. `rc-service mpvpn reload` re-reads rules and DNS
settings (SIGHUP). Point `/etc/resolv.conf` at `dns.local` for domain rules (see below).
`kill -USR1 $(pgrep -x mpvpn-pro)` logs the memory figures and writes a heap profile to
`/tmp/mpvpn-heap.pprof` (`go tool pprof`); the dashboard's **Top-Domains** card shows the
most asked sites and which uplink (or direct, cache, local) answered them.

### systemd

```bash
sudo ./mpvpn-pro-linux-amd64 -install     # or, in a source checkout: sudo ./deploy/install.sh ./mpvpn-pro
sudo systemctl start mpvpn && journalctl -u mpvpn -f
```

First boot with **no** config starts the setup wizard on the current LAN IP, port 9090.
The wizard also sets the **Admin UI password** (stored as bcrypt in the vault, seeded
into SQLite on first start). After that, `:8443` uses `/login` instead of `/setup`.
The console / journal prints the URL, PIN and the fingerprint of the wizard's
one-off HTTPS certificate (self-signed: the browser warns once – compare the
fingerprint before entering anything):

```
  Setup (once-only)
  URL:   https://192.168.1.10:9090/?pin=AB3DK9PQ
  PIN:   AB3DK9PQ
  Vault: /etc/mpvpn/config.vault
  Cert:  SHA-256 4F:1A:…:9C
```

Provider files (wg-quick, `[Interface]`/`[Peer]`) can be pasted as they are;
`local_ip` is taken from `Address`.

After save the service writes `config.vault` + `vault.env` + `.setup-complete` and
restarts into VPN mode. The wizard does **not** come back after reboot.
Force again only with `mpvpn-pro -setup -reconfigure`.

Reference platform: **Alpine Linux** (100 %, also the RAM-disk image). Debian, Ubuntu and Alma/Rocky are supported with three host adjustments that `install.sh` makes (systemd-resolved, host DNS, sudo path); check them any time with `sudo mpvpn-hostcheck --leaktest`, undo with `--revert`. Details: [docs/support-matrix.md](docs/support-matrix.md), admin manual 2.2.1.

## Release build

Every push to `main` (workflow `ramdisk-images`) builds, boot-tests and
publishes release `v<YYYY.MM.DD.N>` on GitHub: boot images, `mpvpn-pro-linux-amd64`
and the signed update manifest with the changelog. Boxes look there for updates
(`https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/`,
`updates.url` overrides it) – see [docs/updates.md](docs/updates.md).

```bash
make release VERSION=2026.12.01.1   # dist/: binaries (amd64, arm64), .sha256, manifest.json (+ .sig with MPVPN_SIGNING_KEY)
```

Builds are reproducible: the same commit, version and Go version give a
bit-identical binary, so anyone can rebuild a release and compare the SHA-256.

```bash
# ramdisk vault export of live DB snapshot
sudo MPVPN_VAULT_PASSWORD='...' mpvpn-pro -config /etc/mpvpn/config.vault \
  -vault-export /dev/shm/mpvpn.vault
```

## Capture mode and kill switch

With `tun.capture_default_route: true` all IPv4 traffic of the host, and of LAN
devices that use it as their gateway, goes through the tunnels:

- Policy rules send everything that is not WireGuard's own (fwmarked) UDP into table
  23900 (`mpvpn0`). Local routes still work, but main-table routes of /7 or shorter
  are ignored, so a rogue DHCP option-121 route ("TunnelVision") cannot pull traffic
  past the tunnel.
- DNS on port 53 (UDP and TCP) that reaches the box, to **any** resolver, is sent into
  the tunnel and answered by the tunnel DNS. Exception: a LAN device in the same subnet
  as the router can ask the router directly, without the box – set the box as the DNS
  server of the devices (MPVPN's DHCP does).
- IPv4 forwarding is switched on for gateway use. MPVPN switches it off again when
  capture is turned off, unless it was already on before.

The **kill switch** (`tun.kill_switch`, default `true`) is an nftables table
`inet mpvpn`. It lets traffic leave only through `mpvpn0`, as WireGuard UDP, or to
local networks (RFC 1918, link-local, multicast/broadcast, DHCP). Forwarded LAN
traffic may only go into the tunnel. It is enforced by the kernel, so nothing leaks
when MPVPN crashes, is OOM-killed, restarts or is stopped; SSH and the admin UI from
the LAN keep working. A blackhole fallback route in table 23900 covers the moment
`mpvpn0` disappears. MPVPN writes the rules to `/etc/mpvpn/firewall.nft`; the
`mpvpn-firewall` service loads them at boot, before the network comes up. Set
`kill_switch: false` to get normal internet access while MPVPN is stopped. Capture
mode with the kill switch needs `nftables` (`install.sh` installs it on Alpine) and
fails closed without it.

MPVPN only adds its own tables (`inet mpvpn`, `inet mpvpn_ipv6`); it never flushes
other rulesets. Do not enable Alpine's stock `nftables` service with its default
`/etc/nftables.nft` unless you adapt it: that file starts with `flush ruleset` and
drops all inbound traffic, including SSH.

## IPv6

MPVPN tunnels IPv4 only, so IPv6 is switched off completely; otherwise IPv6
traffic would leave outside the tunnels.

- `install.sh` installs `/etc/sysctl.d/90-mpvpn-disable-ipv6.conf`
  (`disable_ipv6=1` for all, default and lo), applies it right away and makes sure
  the `sysctl` service runs at boot on OpenRC. IPv6 is therefore off from boot on,
  before MPVPN starts, and stays off while MPVPN is stopped or restarting.
- On every start MPVPN disables IPv6 on all interfaces again and checks the result.
  If any interface keeps IPv6, MPVPN does not start. It never switches IPv6 back on.
- WireGuard endpoints must be IPv4 (a hostname needs an A record); IPv6 endpoints
  are rejected with a clear error.
- The DNS listener answers AAAA queries itself with no records, so programs use
  IPv4 straight away instead of trying IPv6 first.
- While running, MPVPN re-checks every 5 seconds and disables IPv6 again if a network
  manager or interface script switched it back on. The nftables table
  `inet mpvpn_ipv6` drops all IPv6 packets as an independent second layer, from boot on.

This covers the box. A router in the same LAN that hands out IPv6 still leads devices past
it; MPVPN listens for such routers and warns, and a test page for LAN devices checks IPv6,
DNS and WebRTC – [docs/leak-schutz.md](docs/leak-schutz.md).

Strongest option: boot with `ipv6.disable=1` (no IPv6 in the kernel at all). On Alpine
add it to `default_kernel_opts` in `/etc/update-extlinux.conf` and run
`update-extlinux`; on GRUB systems add it to `GRUB_CMDLINE_LINUX`. To use IPv6 on the
host again later, remove the sysctl file and reboot.

## Netz-Fingerprint and Notfall

Two optional, **OFF-by-default** feature groups harden the appliance further:

- **Netz-Fingerprint** — IPv4-only WAN fingerprint reduction: WAN-MAC
  randomisation, a neutral hostname + DHCP client-ID, and TTL normalisation
  (all reversible, config-file only, never re-enabling IPv6). See
  [docs/netz-fingerprint.md](docs/netz-fingerprint.md). Rotating VPS endpoints
  across multiple providers is still open (it depends on the VPS-Server-Modus
  epic).
- **Notfall (emergency)** — a Panic button in the admin UI,
  an optional USB-pull = shutdown + RAM-wipe watcher, a duress passphrase for
  LUKS, and a dead-man switch. See
  [docs/notfall.md](docs/notfall.md).

Both documents include step-by-step VM/KVM-host runbooks for the parts that need
real hardware.

## Spuren & Speicher

MPVPN minimises the traces it leaves on disk and in memory: a **No-Log mode**
(`logging.no_log`) that suppresses per-query log lines and forces the DNS
Top-Domains statistics off (`dns.top_domains`), a **RAM log ring buffer**
(`logging.ring_size`, default 500) that keeps recent lines in memory only and
is read via the `GET /api/logs` endpoint (nothing on disk), process
hardening at startup that **locks memory and disables core dumps** so key
material never hits swap or a core file (`cmd/mpvpn/harden_linux.go`, default-on,
degrades gracefully without `CAP_IPC_LOCK`), and a **heap profile that only
exists in dev builds** (the SIGUSR1 pprof dump is behind the `devprofile` build
tag; the release `make build` ships it off, `make build-dev` turns it on). The
privacy switches work from the YAML config and the admin UI. IPv6 is never touched.
See [docs/spuren-und-speicher.md](docs/spuren-und-speicher.md), including a
host-only runbook (`VmLck` via `/proc/<pid>/status`, `ulimit -c` 0, core-dump
suppression).

## DNS and domain rules

Domain rules and lists only match names that were resolved through MPVPN's own
DNS listener (`dns.local`), because that is where MPVPN learns which IP belongs
to which name. Point the system resolver at it, e.g. `nameserver 127.0.0.1` in
`/etc/resolv.conf` with `dns.local: "127.0.0.1:53"` (resolv.conf only speaks
port 53). Otherwise DNS goes straight to your router, bypasses the tunnel, and
domain rules never match; MPVPN logs a warning at startup in that case.

## Split DNS templates

Split DNS lists can refer to templates (streaming, banking, shopping, social,
gaming, music, video calls, news, mail & cloud, AI) and to single services
(`streaming/netflix`, `banking/paypal`) instead of copying domains. The
templates are maintained centrally in
[KevinGandalf/mpvpn-lists](https://github.com/KevinGandalf/mpvpn-lists) and
fetched over HTTPS once a day (and on **Update templates** in the admin UI). A
new version is installed only if every file is valid; the last good version is
cached next to the database, and a built-in copy (`internal/presets/builtin`,
refresh with `make sync-lists`) covers first boot and offline use. Overrides
send one service or one pattern of a list through another uplink.

## Backup

Admin UI → **Backup**: one encrypted file holds every uplink (with its WireGuard keys),
rule, Split DNS list, static DHCP assignment and setting, plus the config file. The admin
password is not part of it. Backups are always encrypted, in the [age](https://age-encryption.org)
format:

- **Passphrase** (at least 12 characters, or let the UI generate one): scrypt, then
  ChaCha20-Poly1305 in authenticated 64 KiB chunks.
- **Public keys**: post-quantum hybrid ML-KEM-768 + X25519 (`age1pq1…`, the UI can generate a
  key pair; the private key is shown once and never stored), X25519 (`age1…`) or SSH keys
  (`ssh-ed25519`, `ssh-rsa`).

Automatic backups (daily or weekly, kept in `$MPVPN_STATE_DIR/backups`, the newest *n* kept)
use public keys only, so the gateway never holds anything that could open them. Restoring
first shows what the backup contains and changes nothing until confirmed.

Without MPVPN: `age -d -i key.txt -o backup.tar.gz mpvpn-backup-….age && tar xzf backup.tar.gz`
(age 1.3 or newer for `age1pq1…` keys).

## Ports

| Port | Service | Auth |
|------|---------|------|
| 8080 | Status + `/metrics` | `listen_token` **required** unless listen is loopback |
| 8443 | Admin Web-UI | HTTPS + password (+ optional 2FA) + CSRF origin check |
| 9090 | First-run wizard | current IPv4, **once only**, console PIN in query |

## Config

Default on disk is **encrypted** `/etc/mpvpn/config.vault`. systemd loads the password
from `/etc/mpvpn/vault.env` (`systemctl enable --now mpvpn` → autostart, vault unlocks
unattended). If `vault.env` is missing, set `MPVPN_VAULT_PASSWORD` or the process
cannot decrypt. Backup both `config.vault` and `vault.env`; keep the generated
password in a password manager.

A leftover plaintext YAML still works if you pass it with `-config`.

When admin is enabled the SQLite DB is seeded from the decrypted YAML if empty, then
becomes the live source for uplinks/rules (changes apply without restart). Settings
saved on the admin settings page override the config file: strategy, tunnel DNS and the
health check apply immediately; TUN name/MTU/address and the local DNS listener on the
next restart (the page marks them). Clearing a field falls back to the config file.

## Architecture

```
first boot (no vault) ──► :9090 wizard (PIN, once) ──► config.vault + vault.env
                                                              │
config.vault  ── decrypt ──► SQLite (/var/lib/mpvpn/mpvpn.db)
                                      │ live-apply
mpvpn-pro ── TUN (gVisor) ──► balancer / rules ──► WireGuard uplinks
                 │
                 ├── :8080 status
                 ├── :8443 admin UI
                 └── updates ◄── signed GitHub releases (manifest.json + .sig)
```


Tests: [TEST.md](TEST.md).

## License

Copyright © the MPVPN contributors. MPVPN is free software: you can redistribute it
and/or modify it under the terms of the GNU General Public License as published by the
Free Software Foundation, version 3. It is distributed WITHOUT ANY WARRANTY; see
[LICENSE](LICENSE). Third-party components keep their own licenses – [THIRD-PARTY.md](THIRD-PARTY.md).
