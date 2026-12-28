# MPVPN auf OpenWrt

> Stand 28.12.2026. Paket `mpvpn` für OpenWrt 25.12 (`.apk`) und 24.10 (`.ipk`). Auf der echten OpenWrt-Umgebung in Containern getestet, **noch nicht auf einem Router**.

## Voraussetzungen

- OpenWrt 24.10 oder neuer mit `firewall4` (nftables), aarch64 oder x86_64. Für 24.10 gibt es seit 30.09.2026 keine Sicherheitsupdates mehr, 25.12 ist die bessere Wahl.
- 512 MB RAM, empfohlen 1 GB; rund 30 MB freier Flash ([Tunnel und Speicher](#tunnel-und-speicher)).
- **GL.iNet:** nur Firmware auf Basis von OpenWrt 24.10 oder neuer („op24“, „op25“). Die normale Firmware von Flint 2 und Beryl AX beruht auf OpenWrt 21.02 mit iptables; dort lässt sich das Paket nicht installieren.
- Abhängigkeiten: `ip-full`, `kmod-tun`, `firewall4`, `ca-bundle` (kommen aus den OpenWrt-Paketquellen).

## Installieren

Pakete bauen (Go, dazu Docker oder apk-tools 3):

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
| `memory_limit` | `auto` | Speicherziel der Go-Laufzeit in MiB, `auto` = halber RAM |

Alles Weitere (Uplinks, Regeln, Listen) steht wie überall in MPVPN: Webinterface oder `mpvpn-pro -config /etc/mpvpn/config.vault -set …`. Ist Port 8443 belegt, nimmt der Assistent den nächsten freien.

## Was sich am Router ändert

`mpvpn-openwrt apply` läuft bei jedem Start und ändert nur, was nötig ist:

- **Firewall:** Zone `mpvpn` mit `mpvpn0`, Weiterleitung aus der LAN-Zone. Der Kill-Switch liegt in eigenen nftables-Tabellen neben `fw4` und übersteht `service firewall restart`.
- **DNS:** dnsmasq bedient weiter das LAN, fragt aber nur noch MPVPN. Einträge für einzelne Domains (`/name/adresse`) bleiben.
- **IPv6:** Router Advertisements, DHCPv6 und `wan6` gehen aus, weil MPVPN nur IPv4 tunnelt.

Die alten Werte stehen in `/etc/mpvpn/openwrt`. Das Entfernen des Pakets stellt sie wieder her; von Hand: `service mpvpn stop`, dann `mpvpn-openwrt revert`. `mpvpn-openwrt status` zeigt den Stand.

`service mpvpn stop` lässt den Kill-Switch absichtlich zu: ohne MPVPN kein Internet, der Router bleibt erreichbar.

## Dateien und Updates

- Alle Daten liegen in `/etc/mpvpn` und überstehen `sysupgrade`. `/var/lib/mpvpn` ist nur ein Link dorthin, weil `/var` auf OpenWrt im RAM liegt. Ein Backup aus LuCI enthält damit auch die Schlüssel.
- MPVPN meldet neue Versionen, ersetzt sein Programm aber nicht selbst: neues Paket installieren.
- Protokoll: `logread -e mpvpn`.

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
- Tailscale und Anbieter-Clients (`[Client]`) sind auf OpenWrt nicht getestet; die Installation der Anbieter-Clients aus dem Webinterface setzt Alpine voraus.
- MPVPNs eigener DHCP-Server und seine VLANs dürfen sich nicht mit dnsmasq und den OpenWrt-Netzen überschneiden.
- Die SSH-Einstellungen im Webinterface gelten für OpenSSH, nicht für dropbear.
- Nicht zusammen mit anderem Policy-Routing betreiben (mwan3, pbr, VPN-Dashboard von GL.iNet).
- Router haben meist keine Uhr mit Batterie. Geht die Uhr nach langem Stromausfall nach, lehnen WireGuard-Server den Handshake ab, und der Kill-Switch hält NTP auf. Abhilfe bis zur Lösung: Uhrzeit in LuCI vom Browser übernehmen.

## Tests

`tests/openwrt-e2e.sh 25.12.6` und `tests/openwrt-e2e.sh 24.10.6` (root, Docker): Client, Router und „Internet“ mit WireGuard-Server; Installation, Assistent, Tunnel, DNS-Leck, Kill-Switch bei Stopp, Absturz und Firewall-Neustart, Neustart, Paket-Update, Entfernen. Je 33 Prüfungen, am 28.12.2026 alle bestanden.

Nicht abgedeckt: echte Hardware, die Kernel-Module selbst (`kmod-tun` und `ip-full` werden aus den OpenWrt-Paketquellen installiert, der Kernel ist aber der des Testrechners), IPv6 (fehlt im Testkernel), arm64 zur Laufzeit, `sysupgrade`, GL.iNet-Firmware.
