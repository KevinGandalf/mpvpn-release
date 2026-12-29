# Set up MPVPN on your OpenWrt router

> For everyone who wants to run MPVPN directly on their router. Deutsch: [openwrt.md](openwrt.md). As of 29 December 2026.
>
> Tested in containers and on a virtual ARM router, **not yet on real hardware**. Make a backup in LuCI first (System → Backup / Flash Firmware) and pick a time when the internet may be down for a moment.

## 1. Does my router fit?

- **OpenWrt 25.12** (recommended) or 24.10. OpenWrt no longer provides security updates for 24.10.
- aarch64 (64-bit ARM) or x86-64 processor.
- 512 MB of RAM for up to 5 tunnels, 1 GB for up to 10. About 30 MB of free storage.
- **GL.iNet:** only with firmware based on OpenWrt 24.10 or newer. The stock firmware of Flint 2 and Beryl AX does not work.
- Do not run it together with mwan3, pbr or the GL.iNet VPN dashboard.

Have the WireGuard files of your VPN provider ready. OpenVPN and IPsec are not yet tested on OpenWrt.

### Recommended models

**We have not tested MPVPN on any of these devices yet.** The selection is based on processor, memory and the availability of official OpenWrt 25.12 for the device (checked with 25.12.7).

| Model | RAM | Tunnels | Good for |
|---|---|---|---|
| **GL.iNet Beryl 7** (GL-MT3600BE) | 512 MB | up to 5 | small, with Wi-Fi, also for travel. **First choice for up to 5 tunnels** |
| **Keenetic Titan** (KN-1812) | 1 GB | up to 10 | home, with Wi-Fi. **First choice for up to 10 tunnels** |
| **NanoPi R76S** with 4 GB | 4 GB | 20 and more | Wi-Fi only with an add-on module. **First choice for many tunnels** |
| **ASUS ZenWiFi BT8** | 1 GB | up to 10 | home, with Wi-Fi, switching to OpenWrt takes more steps |
| **Cudy WR3000P** | 512 MB | up to 5 | affordable, home, with Wi-Fi, install Cudy’s intermediate firmware first |
| **Cudy TR3000** | 512 MB | up to 5 | cheapest device, travel, install Cudy’s intermediate firmware first |
| **OpenWrt One** | 1 GB | up to 10 | home, with Wi-Fi, ships with OpenWrt |
| **Banana Pi BPI-R4 Lite** | 2 GB | 20 and more | board for tinkerers |
| **Mini PC** with x86-64 and two network ports | 2 GB or more | 20 and more | many tunnels at high speed |

Prices, performance figures and upcoming models are in the comparison on [openwrt.mpvpn.dev](https://openwrt.mpvpn.dev). Older models with official OpenWrt 25.12 remain an option, for example GL.iNet Flint 2 (up to 10 tunnels) and Beryl AX (up to 5).

The number of tunnels follows from the memory. How fast a device is with them is unknown until we have tested it.

**Not suitable:** devices with 256 MB of RAM or less (including the Cudy WR3000H), with a MIPS or 32-bit ARM processor, and devices without official OpenWrt 25.12, for example GL.iNet Brume 3 (GL-MT5000), Cudy TR3600, GL.iNet Flint 3 (GL-BE9300) and Slate 7 (GL-BE3600).

**Switching a GL.iNet router to official OpenWrt:** Download the “Sysupgrade” image for exactly your model from the [Firmware Selector](https://firmware-selector.openwrt.org) and install it in the GL.iNet interface under System → Upgrade. Turn **“Keep settings” off**, otherwise the router may not be reachable as expected afterwards. You then find it at `192.168.1.1`, and Wi-Fi is off at first. Download the original firmware beforehand as well, so you can go back.

## 2. Install

1. Connect to the router over SSH: `ssh root@192.168.1.1` (adjust the address).
2. Check the version: `cat /etc/openwrt_release`
3. Paste the commands for your version.

**OpenWrt 25.12**

```sh
B=https://openwrt.mpvpn.dev
wget -O /etc/apk/keys/mpvpn.pem $B/mpvpn.pem
echo "$B/25.12/$(cat /etc/apk/arch)/packages.adb" >> /etc/apk/repositories.d/customfeeds.list
apk update && apk add mpvpn
```

**OpenWrt 24.10**

```sh
B=https://openwrt.mpvpn.dev
wget -O /tmp/mpvpn.pub $B/mpvpn.pub && opkg-key add /tmp/mpvpn.pub
. /etc/openwrt_release
echo "src/gz mpvpn $B/24.10/$DISTRIB_ARCH" >> /etc/opkg/customfeeds.conf
opkg update && opkg install mpvpn
```

Nothing changes on the router up to this point.

## 3. Start and set up

```sh
uci set mpvpn.main.enabled=1 && uci commit mpvpn
service mpvpn start
service mpvpn setup_info
```

1. The last command shows the address and PIN of the setup wizard. If it shows nothing, wait a few seconds and run it again.
2. Open the address in a browser on your LAN. The browser warns once about the self-signed certificate; its fingerprint is shown next to the PIN.
3. Set the passwords, store them in your password manager and add at least one uplink.
4. Turn on the **default route via MPVPN**, otherwise your devices bypass the VPN.
5. Save. MPVPN then starts in VPN mode by itself.

MPVPN sets up the router's firewall, DNS and IPv6 itself. Devices on the LAN need no change.

## 4. Check

- Web interface: `https://<router address>:8443`. If 8443 was in use, MPVPN takes the next free port.
- On the router: `mpvpn-openwrt status`
- On a device in the LAN: a site that shows your IP address must show the one of the VPN provider.

## 5. Update

| | OpenWrt 25.12 | OpenWrt 24.10 |
|---|---|---|
| MPVPN | `apk update && apk upgrade mpvpn` | `opkg update && opkg upgrade mpvpn` |

**Router firmware:** choose “Keep settings”. MPVPN then starts with its old settings. Devices on the LAN are offline until the tunnels are up. To make the package manager list MPVPN again, run `apk update && apk add mpvpn` once afterwards (24.10: `opkg update && opkg install mpvpn`).

## 6. If something does not work

| Problem | What to do |
|---|---|
| No internet, router reachable | This is the kill switch at work while no tunnel is up. Check the uplinks in the web interface; log: `logread -e mpvpn` |
| No tunnel after a long power cut | Check the clock: LuCI → System → System → “Sync with browser” |
| “Signature check failed” or “UNTRUSTED signature” | The key is missing: repeat the commands of step 2 |
| Slow with many tunnels | Not enough memory, use fewer uplinks |
| Back to normal internet right away | `uci set mpvpn.main.enabled=0; uci commit mpvpn; service mpvpn stop; sleep 15; mpvpn-openwrt revert`. **Traffic then runs without the VPN.** |

## 7. Remove

`apk del mpvpn` (24.10: `opkg remove mpvpn`). The router's firewall, DNS and IPv6 settings are then as before, and traffic runs without the VPN. Your MPVPN data stays in `/etc/mpvpn`.

Technical details, VLANs and all options (German): [docs/openwrt.md](../openwrt.md).
