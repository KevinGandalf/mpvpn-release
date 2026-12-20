# Zugang für unterwegs (Road Warrior)

> Stand 20.12.2026. Handy oder Laptop über 4G/5G (oder ein fremdes WLAN) mit der eigenen Box verbinden – der gesamte Verkehr läuft über die MPVPN-Uplinks.

## Idee

Die Verschlüsselung des Mobilfunknetzes selbst lässt sich nicht beeinflussen. Was zählt, ist der Tunnel vom Gerät bis zur Box:

- Die Box betreibt einen eigenen WireGuard-Server, Schnittstelle `mpvpn-rw`, Netz `10.255.78.0/24` (Box = `.1`), Standard-Port **UDP 51831**. Er läuft neben dem [Management-WireGuard](management-wireguard.md) (`mpvpn-mgmt`), mit eigenem Schlüssel, eigenem Netz und eigenen Geräten.
- Jedes Gerät bekommt einen **eigenen Schlüssel und einen eigenen Preshared Key** (PSK). Der PSK geht zusätzlich in den Handshake ein: Wer heute mitschneidet, kann den Verkehr auch mit einem späteren Quantenrechner nicht entschlüsseln (X25519 allein wäre dann angreifbar).
- **MTU 1280**: passt auch bei Mobilfunk mit zusätzlichen Headern (GTP, IPv6-Transport, DS-Lite/PPPoE beim Router) ohne Fragmentierung.
- **Voller Tunnel**: `AllowedIPs = 0.0.0.0/0, ::/0`. IPv6 bleibt auf der Box aus; `::/0` steht nur in der Gerätedatei, damit das Handy IPv6 in den Tunnel schickt (wo es verworfen wird) statt am Tunnel vorbei ins Mobilfunknetz.
- **DNS**: Standard ist die Box selbst (`10.255.78.1`), also MPVPNs Resolver mit Split DNS, DoT/DoH-Sperre usw.
- Zellwechsel und IP-Wechsel unterwegs laufen nahtlos (WireGuard bindet nicht an die Quelladresse). `PersistentKeepalive = 25` hält NAT-Einträge im Mobilfunk offen; `0` spart Akku.

Der Verkehr der Geräte wird von der Box in den MPVPN-Tunnel (`mpvpn0`) weitergeleitet und geht dann wie der eines LAN-Geräts über Balancer, Regeln und Uplinks hinaus. Die Firewall (Tabelle `inet mpvpn_in`) sorgt dafür:

- Die Geräte erreichen auf der Box nur **DNS (53) und Ping** – kein Webinterface, kein SSH. Dafür gibt es den Management-WireGuard.
- Weitergeleitet wird **nur in den Tunnel**. Mit „Zugriff aufs LAN: ja“ zusätzlich in lokale Netze, aber **nie direkt ins WAN** – auch nicht ohne Kill-Switch.
- Pakete an die WireGuard-Ports der Box (Road Warrior und Management) werden beim Eingang markiert, damit der strenge rp_filter im Capture-Modus Handshakes aus dem Internet nicht verwirft.

Voraussetzung für Internet über die Uplinks ist `tun.capture_default_route: true` (der übliche Betrieb). Ist es aus, erreichen die Geräte nur die Box; das Webinterface zeigt dann einen Hinweis.

## Einrichten (Webinterface)

Einstellungen → **Fernzugang** → Karte **Zugang für unterwegs**:

1. **Zugang für unterwegs: an**, öffentlichen Namen eintragen (DynDNS, z. B. `home.example.org`), Speichern – gilt sofort.
2. **Am Router UDP 51831 an die Box weiterleiten** (FRITZ!Box: Internet → Freigaben → Portfreigabe → Gerät = MPVPN-Box). Steckt der Anschluss hinter CGNAT (kein eigenes IPv4), geht das nicht – dann den Tailscale-Exit-Node nehmen.
3. **Gerät anlegen:** Name eingeben → „Gerät anlegen“. Handy: in der WireGuard-App „Aus QR-Code erstellen“. Laptop: „Datei herunterladen“ und importieren. Datei und QR-Code werden **nur jetzt** angezeigt (privater Schlüssel und PSK liegen danach nur auf dem Gerät; die Box behält den öffentlichen Schlüssel und den PSK verschlüsselt).
4. Tunnel auf dem Gerät einschalten. Die Spalte „Letzte Verbindung“ zeigt den Handshake.

Geräte-App: die offizielle WireGuard-App (iOS, Android, macOS, Windows, Linux) – PSK, MTU und DNS übernimmt sie aus der Datei.

## Von der Shell

```sh
mpvpn-pro -set rw_wg=yes -set rw_wg_endpoint=home.example.org   # einschalten
mpvpn-pro -rw-add iPhone > iphone.conf                          # Gerät anlegen, WireGuard-Datei ausgeben
qrencode -t ansiutf8 < iphone.conf                              # optional: QR-Code im Terminal
mpvpn-pro -rw-list                                              # Server und Geräte
mpvpn-pro -rw-remove iPhone                                     # Gerät entfernen (sofort gesperrt)
mpvpn-pro -set rw_wg_lan=yes                                    # Geräte dürfen auch ins LAN
mpvpn-pro -set rw_wg_mtu=1380 -set rw_wg_keepalive=0            # größere MTU, kein Keepalive
mpvpn-pro -set rw_wg_dns=9.9.9.9                                # anderer DNS in neuen Gerätedateien (box = wieder die Box)
```

Der laufende Dienst übernimmt alles sofort (SIGHUP).

## Konfiguration

```yaml
roadwarrior:
  enabled: false
  port: 51831            # UDP – am Router weiterleiten
  address: 10.255.78.1/24
  endpoint: ""           # öffentlicher Name[:Port] für die Gerätedateien
  mtu: 1280              # 1280–1420
  dns: ""                # leer = die Box (MPVPN-Resolver)
  keepalive: 25          # Sekunden, -1 = aus
  lan_access: false      # true: Geräte erreichen auch das LAN
```

Einstellungen (Webinterface/`-set`, überschreiben die Datei): `rw_wg`, `rw_wg_port`, `rw_wg_address`, `rw_wg_endpoint`, `rw_wg_mtu`, `rw_wg_dns`, `rw_wg_keepalive`, `rw_wg_lan`. Schlüssel der Box, Geräteliste und PSKs liegen in der Admin-Datenbank (Schlüssel und PSKs verschlüsselt). API: `GET/PUT /api/roadwarrior`, `POST /api/roadwarrior/devices` (`{"name"}` → Datei + QR), `DELETE /api/roadwarrior/devices?name=…`.

Netz und Port dürfen sich nicht mit dem Management-WireGuard überschneiden (wird beim Speichern und beim Start geprüft). MTU, DNS und Keepalive stehen in der Gerätedatei: nach einer Änderung das Gerät neu anlegen oder die Datei von Hand anpassen.

Voraussetzung: Admin-Datenbank (Webinterface), `/dev/net/tun`, iproute2, nftables. Läuft auch im RAM-Disk-Image.

## Tarnung

Der Zugang ist normales WireGuard über UDP: verschlüsselt, für Portscanner stumm (keine Antwort ohne gültigen Schlüssel), aber per DPI als WireGuard erkennbar. Eine Tarnung als echtes HTTPS ist als nächster Schritt geplant (siehe Roadmap); welche Variante, hängt davon ab, welche Handy-Apps sie können.

## Tests

- `internal/mgmtwg`: Gerätedatei (PSK, MTU, DNS, `0.0.0.0/0, ::/0`, Keepalive), PSK nur im verschlüsselten Speicher, getrennt von den Management-Geräten. Ende zu Ende mit echter TUN-Schnittstelle: Gerät mit PSK erreicht die Box über `mpvpn-rw` (MTU 1280), dasselbe Gerät **ohne** PSK bekommt keinen Handshake; Ausschalten entfernt die Schnittstelle.
- `internal/stack`: Regeln für `mpvpn-rw` (nur DNS/Ping auf der Box, vor der LAN-Freigabe; nur in den Tunnel bzw. mit LAN nie ins WAN; Eingangsmarke für die WireGuard-Ports), geprüft mit `nft -c`.
- `internal/web`: API mit Prüfung von MTU, privatem Netz, Überschneidung und Port; PSK erscheint nie in der Statusabfrage; DNS zurück auf die Box.
- UI-Test: Karte, Hinweis ohne Capture, Speichern, Gerät mit QR, PSK und Download, entfernen.
- Noch offen: Live-Test auf Alpine mit echtem Handy über Mobilfunk.
