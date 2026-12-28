# Support-Matrix

> Auf welchen Systemen MPVPN läuft, was dort geht und wie weit es getestet ist. Stand 08.11.2026.

MPVPN ist ein statisches Programm (`mpvpn-pro`, ohne C-Bibliotheken): **dasselbe Binary** läuft auf musl (Alpine) und glibc (Debian, Ubuntu, RHEL-Familie). Die RAM-Disk ist ein eigenes Alpine-Image, das komplett im Arbeitsspeicher läuft.

**Referenz: Alpine Linux.** MPVPN wird für Alpine entwickelt (OpenRC, musl, `udhcpc`/`ifupdown-ng`, kein systemd-resolved); dort und im RAM-Disk-Image (Alpine) ist alles zu 100 % unterstützt – inklusive Netz-Fingerprint – ohne Anpassungen am System. Andere Distributionen laufen ebenfalls, brauchen aber Anpassungen (macht `install.sh`, prüfbar mit `mpvpn-hostcheck`, Administratorhandbuch 2.2.1).

## Stufen

- **Referenz (100 %)** – Alpine und RAM-Disk: alle Funktionen, Entwicklungs- und Testplattform.
- **Unterstützt** – auf einer echten VM Ende zu Ende getestet (Installation, Assistent, Uplinks, Kill-Switch, Leak-Test, Panic, Update) und bei jedem Push in CI geprüft.
- **CI** – `install.sh` läuft bei jedem Push in einem Container dieser Distribution durch (Pakete, IPv6-Sperre, Programm startet); Dienste und Netz noch nicht live getestet.
- **Best effort** – sollte laufen, wird nicht getestet.

## Matrix

| System | Init | Stufe | Pakete von `install.sh` | Besonderheiten |
|---|---|---|---|---|
| Alpine 3.22+ | OpenRC | **Referenz, 100 %** (Test-VMs: MPVPN-Box, OpenVPN-Server) | `iproute2`, `nftables` (apk) | Netz-Fingerprint vollständig (`udhcpc`/`ifupdown-ng`) |
| MPVPN RAM-Disk (Alpine 3.24) | OpenRC | **Referenz, 100 %** (QEMU/KVM bei jedem Image-Build: BIOS, UEFI, USB, qcow2, PXE, Persistenz, Notfall, Image-Prüfung) | – | Image-Prüfung beim Booten, Image-Update aufs Boot-Medium |
| Debian 13 | systemd | **unterstützt** (Live-Test 18/18) | `iproute2`, `nftables` (apt) | Anpassungen 1+2 (systemd-resolved), automatisch; Fingerprint: nur MAC + TTL |
| Ubuntu 24.04 LTS | systemd | **unterstützt** (Live-Test 18/18) | `iproute2`, `nftables` (apt) | Anpassungen 1+2 (systemd-resolved), automatisch; Fingerprint: nur MAC + TTL |
| AlmaLinux 10 | systemd | **unterstützt** (Live-Test 18/18, SELinux enforcing, firewalld) | `iproute`, `nftables` (dnf) | firewalld: Ports werden geöffnet (`MPVPN_FIREWALLD=no` aus); SELinux enforcing: Labels gesetzt; Anpassung 3 (sudo-Pfad), automatisch; Fingerprint: nur MAC + TTL |
| Rocky Linux 9 | systemd | CI | `iproute`, `nftables` (dnf) | wie Alma |
| OpenWrt 25.12, 24.10 | procd | CI (Container mit echter OpenWrt-Umgebung, keine Hardware) | eigenes Paket statt `install.sh` | [openwrt.md](openwrt.md); GL.iNet nur mit Firmware ab OpenWrt 24.10 |
| openSUSE, Arch, andere | systemd | best effort | zypper bzw. von Hand | – |

Architektur: `linux/amd64` (Releases). `linux/arm64` baut (`build/release.sh`), ist aber nicht getestet.

## Was `install.sh` je System tut

1. Pakete nachinstallieren, wenn `ip` nicht iproute2 ist oder `nft` fehlt (apk, apt-get, dnf, zypper).
2. IPv6 dauerhaft aus (`/etc/sysctl.d/90-mpvpn-disable-ipv6.conf`).
3. OpenRC (Alpine) oder systemd (nur wenn systemd wirklich läuft): Dienste `mpvpn-firewall`, `mpvpn-fingerprint`, `mpvpn`, Login-Hinweis für Updates.
4. systemd-Systeme zusätzlich: `systemd-resolved` auf MPVPN umstellen, firewalld-Ports, SELinux-Labels.

### Anpassungen außerhalb von Alpine (`install.sh` / `mpvpn-hostcheck`)

1. **DNS-Listener neben systemd-resolved** – ab MPVPN 2026.11.08.34 automatisch (Listener je Adresse).
2. **DNS des Rechners durch den Tunnel** – resolved fragt MPVPN, `/etc/resolv.conf` ohne `search`.
3. **`sudo mpvpn-pro` auf RHEL** – Link `/usr/sbin/mpvpn-pro`.

Prüfen: `sudo mpvpn-hostcheck --leaktest`; einstellen: `--fix`; zurücknehmen: `--revert`. Was der Benutzer von Hand tun müsste: Administratorhandbuch 2.2.1.

### systemd-resolved (Debian, Ubuntu)

- MPVPN lauscht im Gateway-Betrieb neben dem Stub auf 127.0.0.53 (je Adresse, wenn `:53` teilweise belegt ist).
- `install.sh` leitet die eigenen DNS-Anfragen des Rechners an MPVPN (`/etc/systemd/resolved.conf.d/mpvpn.conf`: `DNS=127.0.0.1`, `Domains=~.`) und ersetzt den Link `/etc/resolv.conf` durch eine Datei ohne `search`. Grund: glibc hängt sonst bei Namen ohne IPv6-Antwort die DHCP-Suchdomain an (`wikipedia.org.fritz.box`), und resolved schickt diese Anfrage direkt über die LAN-Schnittstelle an den Router – der Name wäre am Tunnel vorbei. LAN-Namen gehen weiter mit vollem Namen (`nas.fritz.box`).
- Der alte Link steht als Kommentar in `/etc/resolv.conf`. `MPVPN_RESOLVED=no ./install.sh` lässt resolved unverändert.

## Live-Test (08.11.2026)

Je eine frische Cloud-VM auf dem KVM-Host, zwei WireGuard-Uplinks zu einem eigenen Testserver, Skript `tests/distro-live.sh`:

| Prüfung | Debian 13 | Ubuntu 24.04 | AlmaLinux 10 |
|---|---|---|---|
| install.sh, nftables, IPv6 aus, Dienst (systemd) | ✔ | ✔ | ✔ |
| beide Uplinks oben (Multipath), Standardroute über mpvpn0 | ✔ | ✔ | ✔ |
| Verkehr geht durch den Tunnel (Echo-Server sieht 10.77.x), Internet | ✔ | ✔ | ✔ |
| DNS des Rechners über MPVPN, kein DNS-Leck auf der LAN-Schnittstelle | ✔ | ✔ | ✔ |
| Kill-Switch: Dienst gestoppt → kein Internet; Start → wieder da | ✔ | ✔ | ✔ |
| `mpvpn-pro -panic`: Verkehr gekappt; Neustart stellt her | ✔ | ✔ | ✔ |
| Update-Prüfung gegen einen Update-Server, signiertes Update installiert, Dienst läuft danach | ✔ | ✔ | ✔ |
| Rollback, wenn die neue Version nicht startet (3 min) | – | ✔ | – |

Dabei gefunden und behoben: DNS-Listener kollidierte mit systemd-resolved (Dienst startete nicht), DNS des Rechners ging am Tunnel vorbei, `sudo mpvpn-pro` fand das Programm auf RHEL nicht, `-update-check` ignorierte `updates.url`, und ein Update auf eine nicht startende Version ließ die Box offline (jetzt automatischer Rollback).

## Offene Punkte

- Live-Test mit Anbieter-Assistent, Webinterface, OpenVPN-Uplink und einem LAN-Client hinter der Box auf Debian/Ubuntu/Alma.
- firewalld: Weiterleitung für LAN-Clients im Gateway-Betrieb (Zone/Masquerading) prüfen.
- DHCP-Identität für NetworkManager, `systemd-networkd` und `dhclient`.
- arm64 testen.

## Ressourcen (gemessen 08.11.2026, Alpine 3.24)

| Maschine | VM-Zuteilung | tatsächlich gebraucht |
|---|---|---|
| MPVPN-Box (4 Uplinks: 3× WireGuard inkl. PQ, 1× OpenVPN; Webinterface, DNS) | 4 vCPU, 8 GB RAM, 4 GB Disk | Prozess ~215 MB RAM (RSS), System gesamt ~280 MB; Programm 20 MB, Konfiguration + Datenbank < 1 MB, Log ~0,5 MB; Last im Leerlauf ≈ 0 |

Richtwerte: MPVPN-Box ab 2 vCPU / 1 GB RAM / 1 GB Disk (RAM-Disk-Image: 2 GB RAM, da das System im RAM läuft); der Speicher wächst vor allem mit der Zahl der Uplinks (je Userspace-Tunnel ein Netzwerk-Stack mit Puffern).
