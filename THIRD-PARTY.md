# Third-party components (selection)

Components linked into `mpvpn-pro` whose licenses ask for a notice. The full
module list with versions is in the CycloneDX SBOM of every release
(`build/sbom.sh`, `*.cdx.json`).

| Component | License | Used for |
|---|---|---|
| [github.com/n0madic/go-ipsec](https://github.com/n0madic/go-ipsec) | MIT, © 2026 n0madic | IPsec/IKEv2 uplinks (IKEv2 + ESP in userspace; patched copy in third_party/go-ipsec with hybrid ML-KEM, see MPVPN-PATCH.md) |
| [github.com/n0madic/go-tun2net](https://github.com/n0madic/go-tun2net) | MIT, © 2026 n0madic | packet-tunnel interface used by go-ipsec |
| [layeh.com/radius](https://github.com/layeh/radius) | MPL-2.0 (unmodified; source at the link) | MS-CHAPv2 helpers used by go-ipsec's EAP |
| [golang.zx2c4.com/wireguard](https://git.zx2c4.com/wireguard-go) | MIT | WireGuard uplinks, userspace network stack |
| [github.com/amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) v3 | MIT | AmneziaWG uplinks (patched copy in third_party/amneziawg-go, see MPVPN-PATCH.md) |
| [github.com/shadowsocks/go-shadowsocks2](https://github.com/shadowsocks/go-shadowsocks2) | Apache-2.0 | tests only (Shadowsocks interop); MPVPN's Shadowsocks is its own code |
| [github.com/quic-go/quic-go](https://github.com/quic-go/quic-go) | MIT | QUIC and HTTP/3 of the HTTP/3 road-warrior access (Hysteria-2-compatible server is MPVPN's own code) |
| [gvisor.dev/gvisor](https://github.com/google/gvisor) | Apache-2.0 | userspace network stack (ingress and uplinks) |

## External programs (not linked, started by MPVPN)

| Program | License | Used for |
|---|---|---|
| [tailscale / tailscaled](https://github.com/tailscale/tailscale) (Alpine package `tailscale`, in the RAM-disk image) | BSD-3-Clause, © Tailscale Inc & contributors | Tailscale/Headscale uplinks and exit node – [docs/tailscale.md](docs/tailscale.md) |

## Data

| Data | Source | Used for |
|---|---|---|
| MAC address block registry (MA-L, MA-M, MA-S) | [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/), public listings at standards-oui.ieee.org; shortened copy in `internal/clients/oui.txt.gz` (`scripts/gen-oui.py`) | manufacturer of devices on the Netzwerk page (offline lookup) |
| PIA root CA (`ca.rsa.4096.crt`) | [pia-foss/manual-connections](https://github.com/pia-foss/manual-connections), MIT, © 2020 Private Internet Access, Inc. – embedded as `internal/providers/pia-ca.crt` | TLS check of PIA's WireGuard key registration (provider assistant) |
| HaGeZi DNS Blocklists | [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists), GPL-3.0 – not part of MPVPN, downloaded by the box when the DNS blocker is switched on | DNS blocker – [docs/dns-sinkhole.md](docs/dns-sinkhole.md) |
