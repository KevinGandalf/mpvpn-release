# VLANs, Routing je VLAN und Geräteübersicht (Netzwerk)

> Stand 10.11.2026. Ein Netz pro Zweck – IoT, Gäste, Büro – jedes mit eigenem VPN-Ausgang, eigenem DHCP und klarer Grenze, und eine Übersicht, welche Geräte wo sind.


## Was MPVPN macht

- **VLANs (802.1Q):** MPVPN legt die VLAN-Schnittstellen selbst an (`eth0.10`, `eth0.20` …), gibt sich darin eine Adresse (z. B. `10.10.0.1/24`) und ist dort Gateway und DNS-Server. Änderungen gelten sofort; Schnittstellen, die MPVPN nicht selbst angelegt hat, rührt es nie an.
- **Routing je VLAN:** Jedes VLAN kann eigene Uplinks haben – z. B. VLAN 10 nur über NordVPN, VLAN 20 nur über Mullvad. Der Balancer wählt dann nur unter diesen Uplinks. Fallen alle aus, wird der Verkehr **verworfen** (Standard) oder – mit „Ausweichen“ – über die übrigen Uplinks geschickt. `direct` als einziger Uplink heißt: das VLAN geht ohne VPN über den WAN-Anschluss.
- **DNS je VLAN:** Namensanfragen eines VLANs laufen ebenfalls nur über dessen Uplinks (der Resolver des Anbieters sieht nur die Anfragen „seines“ VLANs); der DNS-Cache ist je VLAN getrennt.
- **Regeln und Split DNS** gelten im VLAN nur, wenn ihr Ziel einer der Uplinks des VLANs ist; eine Regel kann ein VLAN nie über einen fremden Anbieter oder am VPN vorbei schicken. Neu: Regeln können auch nach **Client (Quelle)** filtern (Adresse oder Netz, z. B. `10.10.0.0/24`).
- **Admin-VLAN:** Sobald ein VLAN als Admin-VLAN markiert ist, antwortet das Webinterface **nur noch** aus Admin-VLANs (dazu über den Management-WireGuard und auf der Box selbst) – nicht mehr aus dem LAN oder anderen VLANs. Die Sperre ist eine nftables-Regel in `inet mpvpn_in`. Das Webinterface lässt keine Änderung zu, die den eigenen Browser aussperren würde, und wendet sie mit Rückfrage an (ohne Bestätigung nach 90 s zurück).
- **Isolieren:** Clients eines isolierten VLANs erreichen nur das Internet durch die Tunnel und MPVPNs DNS/DHCP – weder das LAN noch andere VLANs noch andere Dienste der Box (SSH, Webinterface). Umgekehrt erreicht auch aus dem LAN nichts das isolierte VLAN.
- **DHCP je VLAN:** Jedes VLAN kann einen eigenen DHCP-Server haben (Bereich, Lease-Dauer, DNS, Domain, feste Zuweisungen). Gateway und DNS sind MPVPNs Adresse im VLAN. Leases liegen in der Admin-Datenbank, getrennt vom LAN; Namen sind im ganzen Netz auflösbar (`kamera.lan`). Wie beim LAN-DHCP sucht MPVPN regelmäßig nach fremden DHCP-Servern im VLAN.

## Voraussetzungen

- **Switch mit VLAN-Unterstützung.** Der Port zur MPVPN-Box führt die VLANs **getaggt** (Trunk), die Ports der Geräte sind **untagged** Mitglied ihres VLANs. Bei WLAN: je VLAN eine SSID am Access Point, getaggt zum Switch.
- Der Kernel braucht 802.1Q (Modul `8021q`) – auf Alpine, Debian, Ubuntu, Alma/Rocky und im RAM-Disk-Image vorhanden (das Image lädt es beim Start).
- Das untagged LAN bleibt, wie es ist: MPVPN, Webinterface und Kill-Switch arbeiten dort unverändert weiter.

## Einrichten (Webinterface)

Menü **Netzwerk** → Bereich **VLANs** → **+ VLAN**:

1. **VLAN-ID** (wie am Switch, 1–4094) und ein **Name**.
2. **Schnittstelle (Trunk):** die Netzwerkkarte, an der der Trunk hängt (Standard: die der Standardroute).
3. **Adresse von MPVPN im VLAN**, z. B. `10.10.0.1/24` (wird beim Eintippen der ID vorgeschlagen). Das Netz darf sich mit keinem anderen Netz der Box überschneiden.
4. **Uplinks dieses VLANs** anhaken (keiner = alle). Optional „Ausweichen“, „Admin-VLAN“, „Isolieren“.
5. **DHCP-Server im VLAN**: Bereich (Vorschlag `.100`–`.199`), Lease-Dauer, DNS, Domain.
6. **Speichern** – Schnittstelle, Routing, Firewall und DHCP gelten sofort.

Die Tabelle zeigt je VLAN Schnittstelle, Zustand, Uplinks und DHCP (läuft, Zahl der Leases, Fehler).

## Konfigurationsdatei und Shell

```yaml
vlans:
  - id: 10
    name: IoT
    address: 10.10.0.1/24          # parent: eth0 (Standard: Schnittstelle der Standardroute)
    uplinks: [nord-de, nord-fr]    # leer = alle Uplinks; [direct] = ohne VPN
    isolate: true
    dhcp: {enabled: true, range_start: 10.10.0.100, range_end: 10.10.0.199, lease_time: 12h}
  - id: 20
    name: Büro
    address: 10.20.0.1/24
    uplinks: [mullvad-fra]
    fallback: true                 # alle Mullvad-Uplinks weg → andere Uplinks statt verwerfen
    admin: true                    # Webinterface nur noch aus VLAN 20 (+ Management-WireGuard)
    dhcp:
      enabled: true
      range_start: 10.20.0.100
      range_end: 10.20.0.150
      statics: [{mac: "aa:bb:cc:dd:ee:ff", ip: 10.20.0.10, hostname: drucker}]
clients:
  discovery: true                  # Geräteerkennung (Standard an)
  scan: true                       # aktiver Scan alle 5 min (Standard an)
  log: true                        # Verlauf (Standard an, aus mit logging.no_log)
```

Mit Admin-Datenbank: `mpvpn-pro -set vlans='[{"id":10,"address":"10.10.0.1/24","uplinks":["nord-de"]}]'` (JSON, ersetzt die Liste der Datei; `vlans=` leer = wieder die Datei), `mpvpn-pro -get` zeigt den Stand. `-set clients_discovery=no|yes`, `clients_scan`, `clients_log`. Alles gilt sofort (SIGHUP an den laufenden Dienst; ohne Admin-Datenbank liest `rc-service mpvpn reload` bzw. `systemctl reload mpvpn` die Datei neu). **Achtung:** Die Shell prüft nicht, ob du dich aus dem Webinterface aussperrst – über SSH und die Konsole kommst du immer heran.

## Netzwerk-Seite: alle Geräte

Menü **Netzwerk** → **Geräte** zeigt jedes Gerät im LAN und in den VLANs – als Karte (MPVPN → Netze → Geräte, wie die Uplink-Karte) oder als Tabelle, mit Filter. Klick auf ein Gerät zeigt Details.

Wie MPVPN Geräte findet:

| Quelle | Was sie liefert |
|---|---|
| Nachbartabelle (ARP) | jedes Gerät, mit dem die Box spricht: IP, MAC, Schnittstelle, ob es gerade erreichbar ist |
| DHCP-Leases (LAN und VLANs) | Name, den das Gerät selbst meldet, feste Zuweisungen |
| aktiver Scan (alle 5 min, abschaltbar) | ein kleines UDP-Paket an jede Adresse der privaten Netze bis /22 – auch stille Geräte landen so in der Nachbartabelle |
| mDNS (Bonjour/Avahi) und NetBIOS | Namen (`Wohnzimmer-TV`, `BUERO-PC`) und angebotene Dienste (`_ipp._tcp` = Drucker, `_googlecast._tcp` = Chromecast …) |
| Hersteller | aus dem MAC-Präfix (IEEE-Register, eingebaut, offline); zufällige MACs (private WLAN-Adresse) werden als solche markiert |
| Verbindungen | welche Uplinks ein Gerät benutzt hat (nur mit Verlauf) |

### Welches Gerät nutzt MPVPN, welches den Router als Gateway?

Ansicht **Gateways** (Stern: MPVPN und der Router als Mittelpunkte, jedes Gerät hängt an dem, den es als Gateway nutzt; Spalte „Gateway“ in der Tabelle). So findet MPVPN es heraus:

1. **Verkehr:** Kommen Verbindungen eines Geräts durch die Tunnel, ist MPVPN sein Gateway.
2. **Ping-Test** (bei jedem Scan): MPVPN pingt das Gerät zweimal – einmal ganz normal aus dem LAN, einmal mit seiner Tunnel-Adresse als Absender, die in keinem LAN liegt. Die zweite Antwort schickt das Gerät an seinen Gateway; nur wenn das MPVPN ist, kommt sie hier an. Antwort nur auf den ersten Ping → das Gerät nutzt einen anderen Gateway (den Router) und geht **am VPN vorbei**. Gar keine Antwort → unbekannt (das Gerät blockt Pings, z. B. die Windows-Firewall).

Der Router ist der Standard-Gateway der Box im jeweiligen Netz. Getestet mit `tests/gateway-netns.sh` (echte Netzwerk-Stacks: Gateway MPVPN, Router, Pings gesperrt).

Aus Diensten, Namen und Hersteller schätzt MPVPN den **Gerätetyp** (Smartphone, Computer, TV, Lautsprecher, Drucker, NAS, Smart Home, Konsole, Netzwerkgerät, Server).

Scans und Namensabfragen gehen nur an private Netze (RFC 1918) direkt angeschlossener Schnittstellen – nie ins Internet und nie in die Tunnel.

### Protokollierung abschalten

Drei Schalter oben auf der Seite (auch in der Datei und per `-set`):

- **Erkennung** aus: es wird nichts gesucht, nichts angezeigt, nichts gespeichert.
- **Aktiver Scan** aus: nur, was die Box ohnehin sieht (Nachbartabelle, DHCP); keine Pakete an fremde Adressen, keine Namensabfragen.
- **Verlauf** aus: nur Geräte, die **gerade** da sind. Keine Zeitstempel (zuerst/zuletzt gesehen), keine Offline-Geräte, keine Zähler, welche Uplinks ein Gerät benutzt hat. Der **No-Log-Modus** (`logging.no_log`) schaltet den Verlauf zwingend ab.

„Verlauf löschen“ entfernt Offline-Geräte, Zähler und Zeitstempel sofort. Alles liegt nur im Arbeitsspeicher – nichts auf Platte, nicht in Backups, nicht im Vault; nach einem Neustart ist es weg. Geräte, die 30 Tage nicht gesehen wurden, verschwinden von selbst.

## Technik

| Teil | Wo |
|---|---|
| Konfiguration, Prüfung (`vlans`, `clients`, `src_ip`) | `internal/config/vlan.go` |
| Policy (Client → VLAN → Uplink-Pool), VLAN-Schnittstellen (`ip link … type vlan`, Zustandsdatei `vlans.state`) | `internal/vlan` |
| Uplink-Wahl je VLAN (Verbindungen, Failover, ICMP) | `internal/stack/ingress.go`, `dial.go` |
| DNS je VLAN, getrennter Cache | `internal/dns/handler.go` |
| Admin-VLAN und Isolation (nftables `inet mpvpn_in`) | `internal/stack/firewall.go` |
| DHCP je VLAN (eigene Server, Leases getrennt in der DB) | `cmd/mpvpn/network.go`, `internal/dhcp/scope.go` |
| Geräteerkennung | `internal/clients` (OUI-Tabelle: `scripts/gen-oui.py`) |
| API | `GET/PUT /api/vlans`, `GET /api/vlans/leases?id=`, `GET /api/network`, `POST /api/network/scan`, `DELETE /api/network/history`, `PUT /api/network/settings` |

Der Verkehr eines VLAN-Clients nimmt denselben Weg wie der des LANs: weitergeleitet in `mpvpn0`, in gVisor angenommen, der Uplink wird nach der **Quelladresse** gewählt. Antworten gehen über die direkt angeschlossene VLAN-Route zurück. Kill-Switch, IPv6-Sperre, DoT/DoH-Sperre gelten unverändert auch in den VLANs.

## Tests

- Unit: `internal/vlan` (Pool, Fallback, Admin, Schnittstellen anlegen/ändern/entfernen, fremde VLANs bleiben), `internal/stack` (Uplink-Wahl je VLAN, Regeln außerhalb des Pools, Failover bleibt im Pool, nft-Syntax mit `nft -c`), `internal/dns` (Anfragen nur über die VLAN-Uplinks, getrennter Cache, VLAN ohne Uplinks fragt niemanden), `internal/clients`, `internal/web` (Aussperr-Schutz, Prüfungen), `uitest`.
- Live: `tests/vlan-live.sh` (root auf einer frischen VM, Kernel mit 8021q und WireGuard). Zwei Anbieter als Netzwerk-Namespaces mit eigenem WireGuard-Server, HTTP-Echo und DNS-Server unter derselben Zieladresse; ein Trunk mit untagged LAN, VLAN 10 (nur Anbieter A, isoliert) und VLAN 20 (nur Anbieter B, Admin-VLAN); ein von Hand angelegtes VLAN 99. Geprüft werden: Schnittstellen und 802.1Q-Tags, DHCP je VLAN (Adresse, Gateway, DNS), Ausgang je VLAN (immer A bzw. B, LAN beide), DNS je VLAN über den Resolver des eigenen Anbieters, Admin-Port nur aus VLAN 20, Isolation in beide Richtungen, Geräteerkennung (`-clients`: VLAN, mDNS-Name, Hersteller, Typ), Anbieter A weg → VLAN 10 offline statt umgeleitet, Neuladen der Datei (SIGHUP) mit Ausweichen und entferntem VLAN 20, fremdes VLAN bleibt, Kill-Switch nach dem Stopp.
  **Ergebnis 10.11.2026** (Alpine 3.24, Kernel 6.18 virt, KVM): **31/31 bestanden.**
