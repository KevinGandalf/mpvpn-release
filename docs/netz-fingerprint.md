# Netz-Fingerprint (WAN fingerprint reduction)

MPVPN can reduce how recognisable the appliance is on its WAN uplink. These are
host-level, **IPv4-only** measures. All are **OFF by default** and never touch
or re-enable IPv6.

Configuration lives in the `fingerprint:` block of the MPVPN config
(`/etc/mpvpn/config.vault`, or a plaintext YAML passed with `-config`). It is
file-only (not in the admin UI): it belongs to the WAN NIC and the boot.

```yaml
fingerprint:
  interface: eth0          # WAN NIC – required as soon as any option below is set
  randomize_mac: false     # random locally-administered MAC, set before the first DHCP request
  neutral_hostname: ""     # neutral host name for DHCP (with send_hostname: true)
  send_hostname: false     # true: send neutral_hostname; false: send no host name at all
  dhcp_client_id: ""       # option 61: "" = MAC (udhcpc default), "none" = send none, a token, or 0x<hex>
  dhcp_vendor_class: ""    # option 60: one word instead of "udhcp <version>" (e.g. MSFT_5.0)
  normalize_ttl: 0         # 0 = off; otherwise rewrite outbound IPv4 TTL (typically 64 or 128)
```

The DHCP identity is managed as soon as `neutral_hostname`, `dhcp_client_id`
or `dhcp_vendor_class` is set; `send_hostname: false` then means *no* host
name in the request.

## How it works

### Before networking: the `mpvpn-fingerprint` boot service
A MAC change after DHCP is useless (the router has already seen the factory
MAC) and costs the lease and every route through the WAN. So the parts that
must precede DHCP run in the OpenRC service **`mpvpn-fingerprint`**
(`mpvpn-pro -fingerprint-boot`, boot runlevel, `before networking`; on the
RAM-disk after `mpvpn-import`). It reads the `fingerprint:` section and

- sets the random MAC while the link is still down (only the address, the
  link state is left to networking), recorded in `/run/mpvpn-fingerprint.mac`;
- writes the DHCP identity files (below);
- never fails the boot and never starts the setup wizard (no config = no-op).

`deploy/install.sh` installs and enables it (systemd: `mpvpn-fingerprint.service`,
`Before=network-pre.target`). The RAM-disk image has it in its default runlevel.

The running MPVPN sees from the state file that the MAC was set at boot and
leaves it alone; it is not "restored" on stop (that would expose the factory
MAC on a link that already has an address). The next boot picks a new one.

### MAC change while running (fallback)
If the feature is switched on without a reboot, MPVPN changes the MAC at
start. Taking the link down makes the kernel drop every route through it – the
default route from DHCP included, which udhcpc does **not** put back until its
next renewal. MPVPN therefore saves the IPv4 routes of the interface in every
table and restores them after the change (and again when it restores the
original MAC on stop). It logs a warning that the DHCP server already saw the
factory MAC and that the boot service should be enabled.

### DHCP-client identity
On Alpine the WAN gets its lease from BusyBox `udhcpc`, started by
`ifupdown-ng`. What identifies the box there (measured with udhcpc 1.37):

| Option | Default | MPVPN |
|---|---|---|
| 12 host name | ifupdown-ng sends the system host name | neutral name, or none |
| 61 client-ID | the MAC | `-C` (none), a token (sent as type 0 + bytes) or hex |
| 60 vendor class | `udhcp 1.37.0` (client and version) | one neutral word via `-V` |

MPVPN writes per interface, into `/etc/mpvpn/dhcp/`:

- `<iface>.opts` – extra udhcpc words (client-ID, vendor class)
- `<iface>.hostname` – the name to send; empty = send none

and `/etc/network/interfaces` reads them when the interface comes up:

```
auto eth0
iface eth0 inet dhcp
  udhcpc-opts "$(cat /etc/mpvpn/dhcp/$IFACE.opts 2>/dev/null)"
  dhcp-hostname $(/usr/local/bin/mpvpn-dhcp-hostname)
```

`ifupdown-ng` evaluates both values in the shell, but keeps only the **first
word** of `dhcp-hostname` – hence the helper `mpvpn-dhcp-hostname` (prints the
file, or the system host name without the files). The RAM-disk writes these
two lines itself (`mpvpn-netcfg`); on a normal install add them to the WAN
interface. MPVPN logs a warning when the interfaces file does not reference the
files.

The files are configuration, not runtime state: they stay when MPVPN stops or
crashes – so they are always valid udhcpc input – and are removed only when
the feature is switched off. When MPVPN stops it puts the persistent host name
(`/etc/hostname`) back as transient host name.

### TTL normalisation (`normalize_ttl`)
An nftables table rewrites the IPv4 TTL of every packet the host sends, so the
WAN cannot read the OS default or hop count:

```
table inet mpvpn_ttl {
  chain output { type route hook output priority mangle; policy accept; ip ttl set <N> }
}
```

IPv4-only, removed when disabled or when MPVPN stops. Tunnel traffic of LAN
clients leaves inside the tunnels; what the WAN sees are the host's own packets
(WireGuard/OpenVPN to the providers).

## Tested (2026-11-08, Alpine 3.24 VM on the KVM host, udhcpc)

- Cold boot with `mpvpn-fingerprint`: the **first** DHCP Discover/Request
  already carried the random MAC, no host name, no client-ID and vendor class
  `MSFT_5.0` (captured on a neighbour VM); the factory MAC never appeared.
- MPVPN start afterwards: MAC left as set at boot, default route kept, TTL
  rule active; stop: MAC unchanged, files kept.
- MAC change at runtime: new MAC, default route restored, ping through the WAN ok.
- `kill -9` of MPVPN, then `ifdown/ifup`: lease obtained, no udhcpc error.
- Host name: files with empty name → none sent; `box` → `box` sent; files
  removed → system name, `udhcp 1.37.0` and MAC client-ID again (defaults).
- TTL: packets to a neighbour VM with TTL 99 instead of 64 while running, rule
  gone after stop.

Before the fix (fork state) the same tests showed: default route lost for good
after the MAC change (box offline with udhcpc), `dhcp_client_id: none` produced
`-x 0x3d::none` which udhcpc rejects (no lease at all), the identity never
applied at boot, and `-C` was used as "no host name" (it means "no client-ID").

## Uplink and endpoint rotation

Implemented: menu **Rotation** switches which uplinks of a pool are active
(manual or automatic with jitter) and rotates the server of WireGuard uplinks
among alternative peers of the same provider. See [rotation.md](rotation.md).
Rotating among own VPS servers of several providers still needs the VPS server
mode.
