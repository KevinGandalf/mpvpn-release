# Tailscale / Headscale

> Stand 20.12.2026. Zwei unabhängige Funktionen, beide optional:
>
> 1. **Tailscale-Uplink** – die Box schickt Verkehr über einen **Exit-Node deines Tailnets** hinaus, wie über jeden anderen Uplink (Balancing, Failover, Regeln, Split DNS).
> 2. **Exit-Node** – die Box ist selbst Exit-Node (und auf Wunsch Subnet-Router) im Tailnet: Handy und Laptop schicken **von unterwegs ihren gesamten Verkehr durch MPVPN** und seine Uplinks.

Das Tailnet kann dein eigener **Headscale**-Server sein (`LoginServer`/`tailscale_server` = dessen URL) oder Tailscale selbst (leer lassen).

## Voraussetzungen

- Paket **tailscale** (Alpine community, BSD-3-Clause): `apk add tailscale`. Im RAM-Disk-Image ist es enthalten (ohne: `build-image.sh --without-tailscale`). Debian/Ubuntu/Alma: Paket von tailscale.com/download.
- MPVPN startet `tailscaled` **selbst** – den Dienst des Pakets (`/etc/init.d/tailscale`, `tailscaled.service`) nicht zusätzlich einschalten.
- Log-Uploads an Tailscale sind immer aus (`--no-logs-no-support`). MPVPN verlinkt keinen Tailscale-Code, es startet nur die Programme des Pakets.
- IPv6 bleibt aus: Die Box nutzt und vermittelt im Tailnet nur IPv4.
- Pre-Auth-Key (empfohlen): Headscale `headscale preauthkeys create --user <ID> --reusable --expiration 90d` (für RAM-Disk zusätzlich `--ephemeral`), Tailscale Admin-Konsole → Settings → Keys. Ohne Key zeigt MPVPN einen Anmelde-Link (Webinterface, `-tailscale-status`); bei Headscale steht dort der `headscale nodes register …`-Befehl.

## 1. Tailscale als Uplink

Pro Uplink startet MPVPN einen eigenen `tailscaled` im **Userspace-Modus** (keine Schnittstelle, keine Routen auf der Box) als unprivilegierter Benutzer **mpvpn-ts** (legt MPVPN bei Bedarf an). Er meldet sich im Tailnet an, nutzt den angegebenen Exit-Node und bietet auf `127.0.0.1` einen SOCKS5-Server an; der Uplink ist ein SOCKS5-Uplink dorthin (TCP und UDP über UDP ASSOCIATE).

```ini
[Tailscale]
LoginServer = https://hs.example.org   # leer = Tailscale
AuthKey     = hskey-auth-…             # optional, sobald angemeldet (Zustand bleibt erhalten)
ExitNode    = exit-fra                 # Pflicht: Name oder 100.x-Adresse des Exit-Nodes
Hostname    = mpvpn-fra                # optional, Standard mpvpn-<Uplink-Name>
Ephemeral   = no                       # yes: Zustand nur im RAM, Anmeldung bei jedem Start
UDP         = auto                     # auto, proxy, off
```

- **Webinterface:** Verbindung → Uplink hinzufügen → **Tailscale / Headscale**. Status, Exit-Node und ggf. Anmelde-Link stehen danach unter Uplinks.
- **Config-Datei:** als `conf` eines Eintrags unter `uplinks:` (kein `local_ip` nötig).
- **Der Exit-Node muss im Tailnet freigegeben sein** (Headscale: `headscale nodes approve-routes --identifier <ID> --routes 0.0.0.0/0`).
- Der AuthKey wird wie alle Uplink-Schlüssel verschlüsselt gespeichert und im Webinterface maskiert; an `tailscale up` geht er als Datei (0600, sofort gelöscht), nie auf der Kommandozeile.
- Zustand (Knoten-Schlüssel) in `/var/lib/mpvpn-tailscale/uplink-<Name>/` (Exit-Node: `…/exit/`); im RAM-Disk-Image immer nur im Speicher – dort einen wiederverwendbaren, kurzlebigen (ephemeral) Key nehmen.

**Sicherheit:** Fällt der Exit-Node aus, wählt `tailscaled` im Userspace-Modus Ziele außerhalb des Tailnets direkt von der Box aus an (so arbeitet Tailscale; der Ende-zu-Ende-Test hat das gezeigt). Deshalb zwei Sperren:

1. Der Uplink gilt erst als gesund und bekommt erst Verkehr, wenn `tailscaled` angemeldet **und der Exit-Node online und aktiv** ist.
2. Die Firewall-Tabelle `inet mpvpn_ts` lässt den Benutzer `mpvpn-ts` nur das erreichen, was `tailscaled` selbst braucht – UDP von den WireGuard-Ports der Uplinks (Peers, disco, STUN), den Koordinationsserver und die DERP-Relays (Adressen aus `tailscale debug derp-map`, laufend aktualisiert) – mit MPVPNs fwmark direkt ins WAN wie die WireGuard-Pakete der anderen Uplinks, dazu DNS an die Resolver aus `/etc/resolv.conf`. **Alles andere dieses Benutzers wird verworfen** (Zähler: `nft list chain inet mpvpn_ts guard`). Ein direktes Anwählen bei ausgefallenem Exit-Node kommt also nicht aus der Box, egal ob der Kill-Switch an ist.

Nach dem Panik-Knopf sind die Freigaben weg. Stirbt MPVPN, beendet der Kernel die `tailscaled`-Prozesse mit (Pdeathsig); ein Rest aus einem früheren Lauf wird beim Start beendet.

## 2. MPVPN als Exit-Node (unterwegs alles über MPVPN)

MPVPN startet einen `tailscaled` mit der Schnittstelle **tailscale0**, meldet die Box im Tailnet an und bietet sie als Exit-Node an. Wählst du die Box in der Tailscale-App als Exit-Node, kommt dein Verkehr über `tailscale0` an und folgt den Capture-Regeln in den Tunnel (`mpvpn0`) – also Balancing, Regeln (`src_ip` sieht die Tailnet-Adresse des Geräts, z. B. `100.64.0.5`), Kill-Switch.

Voraussetzung: **Capture-Modus** (`tun.capture_default_route: true`). Ohne ihn startet der Exit-Node nicht, weil der Verkehr sonst am Tunnel vorbei ginge.

Ohne Tailnet geht dasselbe mit dem eingebauten [Zugang für unterwegs](roadwarrior.md) (eigener WireGuard-Server, auf Wunsch als HTTPS getarnt). Der Exit-Node lohnt sich, wenn du schon Headscale/Tailscale nutzt oder am Anschluss der Box keinen Port weiterleiten kannst (Tailscale baut die Verbindung über NAT hinweg bzw. über DERP auf).

### Einrichten (Webinterface)

Einstellungen → **Fernzugang** → „Unterwegs über MPVPN: Exit-Node im Tailnet“:

1. Login-Server (Headscale-URL, leer = Tailscale), Name im Tailnet, **Exit-Node-Dienst: an**, speichern.
2. Pre-Auth-Key eintragen (oder den angezeigten Anmelde-Link öffnen).
3. Im Tailnet freigeben – Headscale: `headscale nodes list`, dann `headscale nodes approve-routes --identifier <ID> --routes 0.0.0.0/0` (plus Subnet-Routen); Tailscale: Admin-Konsole → Maschine → Edit route settings → Use as exit node.
4. Auf dem Handy/Laptop in der Tailscale-App die Box als Exit-Node wählen.

Optional:
- **LAN ins Tailnet** (Subnet-Router): z. B. `192.168.178.0/24`. Mit „SNAT“ (Standard) tragen die Zugriffe ins LAN die LAN-Adresse der Box, LAN-Geräte brauchen keine Rückroute.
- **Webinterface/SSH aus dem Tailnet**: Port 8443 und SSH antworten dann auch auf `tailscale0`.
- **UDP-Port** (Standard 41641) am Router weiterleiten: direkte Verbindungen statt über DERP-Relays.

### Von der Shell

```sh
mpvpn-pro -set tailscale_server=https://hs.example.org -set tailscale=yes
echo 'hskey-auth-…' | mpvpn-pro -tailscale-key -     # Pre-Auth-Key verschlüsselt speichern (none = entfernen)
mpvpn-pro -set tailscale_routes=192.168.178.0/24      # Subnet-Router (none = keine)
mpvpn-pro -set tailscale_admin=yes                    # Webinterface/SSH aus dem Tailnet
mpvpn-pro -tailscale-status                           # Exit-Node und alle Tailscale-Uplinks
mpvpn-pro -set tailscale=no                           # aus
```

Der laufende Dienst übernimmt alles sofort (SIGHUP).

### Konfiguration

```yaml
tailscale:
  enabled: false
  login_server: ""            # Headscale-URL; leer = Tailscale
  auth_key: ""                # besser: mpvpn-pro -tailscale-key (verschlüsselt in der Admin-Datenbank)
  hostname: mpvpn
  exit_node: true             # als Exit-Node anbieten
  advertise_routes: []        # z. B. [192.168.178.0/24]
  snat_routes: true
  port: 41641
  admin_access: false
  ephemeral: false            # im RAM-Disk-Image immer an
```

Einstellungen: `tailscale`, `tailscale_server` (`tailscale` = Standard), `tailscale_hostname`, `tailscale_exit_node`, `tailscale_routes` (`none` = keine), `tailscale_snat`, `tailscale_port`, `tailscale_admin`, `tailscale_ephemeral`. API: `GET/PUT /api/tailscale`, `POST /api/tailscale/key` (`{"key"}`), `POST /api/tailscale/logout`.

### Firewall

`tailscaled` läuft mit `--netfilter-mode=off`; MPVPN schreibt die Regeln selbst:

- `inet mpvpn_ts`: die eigenen Pakete von `tailscaled` (Markierung 0x80000) bekommen MPVPNs fwmark → direkt ins WAN, Antworten bestehen rp_filter.
- Kill-Switch (`inet mpvpn`): von `tailscale0` nur in den Tunnel oder ins LAN (`local4`), Antworten zurück ins Tailnet, die Box selbst darf ins Tailnet.
- `ip mpvpn_ts_nat`: SNAT Tailnet → LAN (nur mit Subnet-Routen und `snat_routes`).
- Eingangsschutz (`inet mpvpn_in`): Webinterface/SSH aus dem Tailnet nur mit `admin_access`.

## Grenzen

- Kein Post-Quantum: Tailscale nutzt WireGuard mit X25519. „PQ erforderlich“ geht für Tailscale-Uplinks nicht.
- Ein Tailscale-Uplink kann nicht als „Über“ (Via) für einen SOCKS5-Uplink mit UDP dienen (TCP geht).
- Ein gelöschter Uplink bleibt als Knoten im Tailnet stehen, bis du ihn dort entfernst (`headscale nodes delete`), außer er war ephemeral.

## Tests

- `internal/tailnet`: [Tailscale]-Profil, Argumente für `tailscale up` (Key nie auf der Kommandozeile), Status-JSON, Lebenszyklus mit nachgebildetem `tailscaled`, Systembenutzer.
- `internal/stack`: Firewall-Regeln für Uplinks, Exit-Node, SNAT, Admin-Zugang, Panik.
- `internal/config`, `internal/web`: Einstellungen, Config-Datei, API, Maskierung des AuthKey; `uitest`: Verbindung → Tailscale, Fernzugang → Exit-Node.
- Ende zu Ende (`tests/tailscale-e2e.sh`, root, `ip netns`, nft; `TS_BIN` = Verzeichnis mit headscale, tailscale, tailscaled – geprüft mit Headscale 0.29.8 und Tailscale 1.106.7): eigener Headscale in einem „Internet“-Namespace, getrennte Namespaces für Exit-Node, Box und Gerät.
  - Uplink: Kill-Switch geladen, die Box selbst erreicht das Ziel nicht mehr; TCP und UDP über den Uplink kommen mit der Adresse des Exit-Nodes an; Exit-Node beendet → keine Verbindung mehr, die Firewall verwirft die direkten Versuche von `tailscaled`.
  - Exit-Node: das echte `mpvpn-pro` im Capture-Modus mit einem SOCKS5-Uplink meldet sich als Exit-Node an; ein Tailnet-Gerät wählt die Box, seine Verbindung kommt mit der Adresse des Uplinks (nicht der Box) am Ziel an.
