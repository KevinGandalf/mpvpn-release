# MPVPN auf OpenWrt

> Stand 28.12.2026. Paket `mpvpn` für OpenWrt 25.12 (`.apk`) und 24.10 (`.ipk`). Getestet in Containern und auf einem virtuellen ARM-Router (QEMU) mit OpenWrts eigenem Kernel, **noch nicht auf echter Hardware**.

## Voraussetzungen

- OpenWrt 24.10 oder neuer mit `firewall4` (nftables), aarch64 oder x86_64. Für 24.10 gibt es seit 30.09.2026 keine Sicherheitsupdates mehr, 25.12 ist die bessere Wahl.
- 512 MB RAM, empfohlen 1 GB; rund 30 MB freier Flash ([Tunnel und Speicher](#tunnel-und-speicher)).
- **GL.iNet:** nur Firmware auf Basis von OpenWrt 24.10 oder neuer („op24“, „op25“). Die normale Firmware von Flint 2 und Beryl AX beruht auf OpenWrt 21.02 mit iptables; dort lässt sich das Paket nicht installieren.
- Abhängigkeiten: `ip-full`, `kmod-tun`, `firewall4`, `ca-bundle` (kommen aus den OpenWrt-Paketquellen).

## Installieren

**Aus der Paketquelle:** Schritt für Schritt in der [Anleitung](anleitung/openwrt.md), Befehle auch auf [openwrt.mpvpn.dev](https://openwrt.mpvpn.dev). Danach kommen Updates über die Paketverwaltung.

**Von Hand:** Pakete bauen (Go, dazu Docker oder apk-tools 3):

```sh
openwrt/build-packages.sh 2026.12.28.1                       # alle Architekturen, Ergebnis in dist/openwrt/
openwrt/build-packages.sh 2026.12.28.1 aarch64_cortex-a53    # nur Flint 2, Beryl AX und andere mit Cortex-A53
```

Welche Architektur der Router hat, steht in `/etc/openwrt_release` (`DISTRIB_ARCH`). Datei nach `/tmp` kopieren, dann:

```sh
apk update && apk add --allow-untrusted /tmp/mpvpn_*.apk     # OpenWrt 25.12
opkg update && opkg install /tmp/mpvpn_*.ipk                 # OpenWrt 24.10

uci set mpvpn.main.enabled=1 && uci commit mpvpn
service mpvpn start
service mpvpn setup_info                                     # Adresse und PIN des Assistenten
```

Nach der Installation passiert nichts, bis `enabled` auf 1 steht. Der Assistent antwortet nur auf der LAN-Adresse. Nach dem Speichern startet MPVPN von selbst.

## Einstellungen in `/etc/config/mpvpn`

| Option | Standard | Wirkung |
|---|---|---|
| `enabled` | `0` | Dienst und Kill-Switch beim Booten |
| `integrate` | `1` | Firewall, dnsmasq und IPv6 anpassen (siehe unten) |
| `lan` | `lan` | Netz, dessen Geräte die Tunnel nutzen |
| `dns_port` | `5453` | Port des MPVPN-DNS auf 127.0.0.1; muss zu `dns_local` in MPVPN passen |
| `restore` | `1` | Nach einem Firmware-Update fehlende Pakete laden (siehe [Dateien und Updates](#dateien-und-updates)) |
| `memory_limit` | `auto` | Speicherziel der Go-Laufzeit in MiB, `auto` = halber RAM |

Alles Weitere (Uplinks, Regeln, Listen) steht wie überall in MPVPN: Webinterface oder `mpvpn-pro -config /etc/mpvpn/config.vault -set …`. Ist Port 8443 belegt, nimmt der Assistent den nächsten freien.

## Was sich am Router ändert

`mpvpn-openwrt apply` läuft bei jedem Start und ändert nur, was nötig ist:

- **Firewall:** Zone `mpvpn` mit `mpvpn0`, Weiterleitung aus der LAN-Zone. Der Kill-Switch liegt in eigenen nftables-Tabellen neben `fw4` und übersteht `service firewall restart`.
- **VLANs und Fernzugriff:** Schnittstellen, die MPVPN selbst anlegt (`br-lan.10`, `mpvpn-rw`, `mpvpn-mgmt`), kommen in die Zone `mpvpn_own`. Isolierung und Admin-VLAN regelt weiter MPVPN. Die Ports für den Zugriff aus dem Internet (WireGuard, HTTP/3) öffnet und schließt MPVPN in der WAN-Zone. In der OpenWrt-Firewall ist nichts von Hand einzustellen.
- **DNS:** dnsmasq bedient weiter das LAN, fragt aber nur noch MPVPN. Einträge für einzelne Domains (`/name/adresse`) bleiben.
- **IPv6:** Router Advertisements, DHCPv6 und `wan6` gehen aus, weil MPVPN nur IPv4 tunnelt.

Die alten Werte stehen in `/etc/mpvpn/openwrt`. Das Entfernen des Pakets stellt sie wieder her; von Hand: `service mpvpn stop`, dann `mpvpn-openwrt revert`. `mpvpn-openwrt status` zeigt den Stand.

`service mpvpn stop` lässt den Kill-Switch absichtlich zu: ohne MPVPN kein Internet, der Router bleibt erreichbar.

## Dateien und Updates

- Alle Daten liegen in `/etc/mpvpn` und überstehen `sysupgrade`. `/var/lib/mpvpn` ist nur ein Link dorthin, weil `/var` auf OpenWrt im RAM liegt. Ein Backup aus LuCI enthält damit auch die Schlüssel.
- **Firmware-Update:** MPVPN startet danach von selbst mit den alten Einstellungen, wenn „Einstellungen behalten“ gewählt ist. OpenWrt entfernt bei jedem Firmware-Update alle nachinstallierten Pakete. Programm, Startskripte und Daten von MPVPN sind deshalb zum Behalten vorgemerkt (`/lib/upgrade/keep.d/mpvpn`). `ip-full` und `kmod-tun` gehören zur neuen Firmware; `/usr/libexec/mpvpn-restore` lädt sie beim ersten Start aus den OpenWrt-Paketquellen.
  - Der Kill-Switch ist vom ersten Moment an aktiv. Bis die Tunnel stehen, sind die Geräte im LAN offline.
  - Nur dieser eine Download des Routers geht **direkt über den WAN-Anschluss**, denn ohne die Pakete gibt es keinen Tunnel. Wer das nicht will: `uci set mpvpn.main.restore=0; uci commit mpvpn` und die Pakete selbst per `scp` übertragen.
  - In der Paketverwaltung steht MPVPN danach nicht mehr als installiert. `apk add mpvpn` (24.10: `opkg install mpvpn`) meldet es wieder an.
- MPVPN meldet neue Versionen, ersetzt sein Programm aber nicht selbst: neues Paket installieren.
- Protokoll: `logread -e mpvpn`.

## VLANs

Wie überall in MPVPN ([vlan.md](vlan.md)), mit zwei Besonderheiten:

- **Schnittstelle (Trunk)** ist auf Routern `br-lan`, nicht die vorgeschlagene WAN-Schnittstelle.
- Welche Buchse zu welchem VLAN gehört, stellt OpenWrt ein: LuCI → Netzwerk → Schnittstellen → Geräte → `br-lan` → Bridge-VLAN-Filterung. In OpenWrt für dieses VLAN **keine** eigene Schnittstelle und kein DHCP anlegen, das übernimmt MPVPN.

## Paketquelle

`openwrt/build-feed.sh VERSION ORDNER` baut die signierte Paketquelle als einfachen Ordner für einen Webserver. In `mpvpn-release` veröffentlicht `.github/workflows/openwrt-feed.yml` sie nach jedem Release auf GitHub Pages. Einmalig nötig:

1. Schlüssel erzeugen: `openssl ecparam -name prime256v1 -genkey -noout`. Die Ausgabe offline sichern. Geht der Schlüssel verloren, müssen alle Nutzer den neuen eintragen.
2. Die ganze Ausgabe als GitHub-Secret `OPENWRT_FEED_KEY` in `mpvpn-release` anlegen.
3. In `mpvpn-release` unter Settings → Pages als Quelle „GitHub Actions“ wählen.

## Tunnel und Speicher

Die Zahl der Tunnel ist nicht fest begrenzt. Jeder WireGuard-Tunnel belegt aber rund 17 MB Puffer im Go-Speicher. Reicht `memory_limit` dafür nicht, räumt die Laufzeit ständig auf, und die Geschwindigkeit bricht ein. MPVPN stürzt dabei nicht ab.

| RAM des Routers | `memory_limit` (auto) | Empfehlung |
|---|---|---|
| 256 MB | 128 | nicht empfohlen, höchstens 1–2 Tunnel |
| 512 MB | 256 | bis 5 Tunnel |
| 1 GB | 512 | bis 10 Tunnel |
| 2 GB und mehr | 1024 | 20 Tunnel und mehr |

Gemessen am 28.12.2026 mit `MEASURE=1 tests/openwrt-e2e.sh` in OpenWrt 25.12.6 auf einem Server mit 4 x86-Kernen, 8 gleichzeitige Downloads durch die Tunnel:

| Tunnel | Ziel 128 MiB | Ziel 256 MiB | Ziel 512 MiB |
|---|---|---|---|
| 1 | 419 Mbit/s | 758 Mbit/s | – |
| 5 | 263 Mbit/s | 566 Mbit/s | – |
| 10 | – | 273 Mbit/s | 667 Mbit/s |
| 20 | – | 279 Mbit/s | 402 Mbit/s |

Im Leerlauf belegte MPVPN 97 MB (1 Tunnel) bis 114 MB (20 Tunnel), unter Last bis zu 397 MB. Die Werte zeigen den Einfluss des Speichers; ein Router mit ARM-Kernen ist deutlich langsamer und muss selbst gemessen werden.

## Grenzen

- Kernel-WireGuard und Hardware-Offload nutzt MPVPN nicht; die Geschwindigkeit hängt an der CPU.
- Anbieter-Clients (`[Client]`) gibt es auf OpenWrt nicht. Tailscale ist nicht getestet, sein Programm gehört nicht zum Paket.
- Werbeblocker: im LAN nur eine Auswahl für alle Geräte, je Gerät nur in MPVPNs VLANs ([docs/dns-sinkhole.md](dns-sinkhole.md#openwrt)).
- MPVPNs DHCP-Server für das LAN bleibt aus, dort verteilt dnsmasq die Adressen. In MPVPNs VLANs ist er nutzbar.
- Die SSH-Einstellungen im Webinterface gelten für OpenSSH, nicht für dropbear.
- Nicht zusammen mit anderem Policy-Routing betreiben (mwan3, pbr, VPN-Dashboard von GL.iNet).
- Router haben meist keine Uhr mit Batterie. Geht die Uhr nach langem Stromausfall nach, lehnen WireGuard-Server den Handshake ab, und der Kill-Switch hält NTP auf. Abhilfe bis zur Lösung: Uhrzeit in LuCI vom Browser übernehmen.

## Tests

`tests/openwrt-e2e.sh 25.12.6` und `tests/openwrt-e2e.sh 24.10.6` (root, Docker): Client, Router und „Internet“ mit WireGuard-Server; Installation, Assistent, Tunnel, DNS-Leck, Kill-Switch bei Stopp, Absturz und Firewall-Neustart, Fernzugriff, Neustart, Paket-Update, Entfernen.

`VM=1 tests/openwrt-e2e.sh 25.12.6` startet statt des Containers das offizielle ARM-Image in QEMU (4 × Cortex-A53, `RAM=512` wie Beryl AX, `RAM=1024` wie Flint 2) und prüft damit auch arm64, den OpenWrt-Kernel mit `kmod-tun`, VLANs, einen echten Neustart und das Firmware-Update. Dauert rund 10 Minuten.

Nicht abgedeckt: echte Hardware (Geschwindigkeit, WLAN, Switch, Hardware-Offload), IPv6, GL.iNet-Firmware.
