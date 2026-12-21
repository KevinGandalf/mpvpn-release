# Mullvad-spezifisch

> **Stand 21.12.2026:** Mullvad ist im Assistenten wieder aktiv (Serverliste, Schlüsselanmeldung, Multihop, SOCKS5-Liste). Mullvad hatte einer Nutzung seiner API über MPVPN am 20.11.2026 nicht zugestimmt; MPVPN nutzt sie trotzdem, so wie Mullvads eigenes `mullvad-wg.sh`. Abschaltbar ist das jederzeit und sofort wirksam:
>
> - Webinterface: Einstellungen → Routing → „Mullvad im Anbieter-Assistenten“
> - Shell: `mpvpn-pro -set mullvad_api=no` (wieder an: `=yes`; leer = Wert aus der Konfigurationsdatei)
> - Konfigurationsdatei: `mullvad_api: false` (Standard `true`)
>
> Ausgeschaltet zeigt der Assistent für Mullvad nur einen Hinweis und ruft keine Mullvad-API auf. Mullvad-WireGuard läuft in beiden Fällen: bestehende Uplinks und unter **Verbindung** importierte Konfigurationen brauchen die API nicht.

> Stand 11.11.2026 · Quellen: öffentliche Relay-Liste `api.mullvad.net/www/relays/wireguard/`, [Mullvad: SOCKS5-Proxy](https://mullvad.net/de/help/socks5-proxy)

Was MPVPN über einen normalen WireGuard-Uplink hinaus für Mullvad kann.

| Methode | Stand | Wo |
|---|---|---|
| Post-Quanten-Schlüssel (Ephemeral Peer, ML-KEM) | fertig, automatisch (`pq_auto`) | jeder Mullvad-Uplink |
| SOCKS5-Ausgänge durch den Tunnel | **fertig** | Anbieter → Mullvad → SOCKS5-Ausgänge; Verbindung → SOCKS5-Proxy |
| Multihop über den Multihop-Port | **fertig** | Anbieter → Mullvad → Multihop-Eingang |
| Eigene Server zuerst (`owned`) | **fertig** | Serverliste des Assistenten |
| Shadowsocks/SOCKS5/HTTPS als Transport-Fallback | fertig (allgemein) | [transport-fallback.md](transport-fallback.md) |
| Mullvads eigene Shadowsocks-Verschleierung für WireGuard | offen | s. u. |
| LWO, QUIC/MASQUE | offen | s. u. |

## SOCKS5 durch den Tunnel (im gVisor-Stack)

Jeder Mullvad-WireGuard-Server betreibt einen SOCKS5-Proxy, erreichbar **nur durch einen Mullvad-Tunnel**:

- `10.64.0.1:1080` – Ausgang am selben Server wie der Tunnel,
- `<land>-<stadt>-wg-socks5-NNN.relays.mullvad.net:1080` (10.124.x.x) – Ausgang an *diesem* Server, von allen anderen Servern erreichbar.

MPVPN hat dafür den Uplink-Typ **SOCKS5-Proxy**. Er geht mit **Via** durch einen Tunnel-Uplink: die Verbindung zum Proxy entsteht im gVisor-Netzstack dieses Tunnels, nicht im Host – genau wie jede andere Tunnelverbindung (gleicher TCP-Fingerabdruck, Kill-Switch unberührt).

```ini
[SOCKS5]
Server = se-sto-wg-socks5-001.relays.mullvad.net:1080
Via    = mullvad-fra
# User / Password (optional), UDP = auto | proxy | via | off
```

Ergebnis: ein Tunnel nach Frankfurt, Ausgang in Stockholm – **Multihop ohne zweiten WireGuard-Schlüssel** (kein weiteres Gerät im Konto). Mehrere SOCKS5-Uplinks über denselben Tunnel ergeben mehrere Ausgänge, die MPVPN wie andere Uplinks verteilt (Regeln, Split DNS, Gewichte).

- **TCP:** SOCKS5 CONNECT.
- **UDP:** SOCKS5 UDP ASSOCIATE, der Socket liegt ebenfalls im Stack des Tunnels. Mullvad dokumentiert nicht, ob der Proxy UDP weiterleitet; kann er es nicht, merkt MPVPN das beim ersten Versuch und schickt UDP **durch den Tunnel selbst** (Ausgang dann am Tunnel-Server, Status `udp: via …`). `UDP = proxy` erzwingt den Proxy, `UDP = off` lehnt UDP ab.
- **Health:** TCP-Verbindung zum Prüfziel durch den Proxy.
- **Ohne Via:** derselbe Typ geht direkt über den WAN-Anschluss zu einem beliebigen SOCKS5-Anbieter (Sockets mit fwmark). Ein Proxy als Via ist nicht erlaubt (keine Ketten).
- Im Assistenten: **Anbieter → Mullvad → SOCKS5-Ausgänge**: Mullvad-Uplink wählen, Land/Stadt, Server anhaken – fertig (`POST /api/providers/mullvad/socks`).

## Multihop über den Multihop-Port

Die Relay-Liste nennt je Server einen `multihop_port`. Ein Tunnel zu *Eingang-IP : multihop_port des Ausgangs* mit dem *öffentlichen Schlüssel des Ausgangs* wird von Mullvad an den Ausgangsserver weitergereicht – derselbe Kontoschlüssel, kein zweites Gerät. Im Assistenten wählst du bei **Multihop-Eingang** ein Land oder eine Stadt; MPVPN nimmt dort einen aktiven Server (Mullvads eigene zuerst, nie den Ausgang selbst). Der Uplink heißt z. B. `mullvad-se-sto-wg-001-via-de-fra`; bei der Erneuerung bleibt der Eingang erhalten.

Unterschied zu SOCKS5: Multihop ist ein eigener WireGuard-Tunnel (alles, auch UDP, geht am Ausgang raus); SOCKS5 teilt sich einen Tunnel für viele Ausgänge.

## Noch offen

- **Mullvads Shadowsocks-Verschleierung für WireGuard:** Die Relay-Liste nennt `shadowsocks_port_ranges` (zurzeit 51900–51949) und `shadowsocks_extra_addr_in` je Server, aber nicht Verfahren und Ziel-Adresse für WireGuard-über-Shadowsocks. Ohne öffentliche Angabe (Lesen des GPL-Codes der App wollen wir vermeiden) bleibt das offen; der allgemeine Shadowsocks-Fallback funktioniert mit eigenen Servern.
- **LWO / QUIC (MASQUE):** Relay-Liste kennzeichnet `lwo`/`quic` je Server, das Protokoll ist aber nur im GPL-Code der App beschrieben – Bewertung in [mpvpn-full-kiro.md](https://github.com/KevinGandalf/mpvpn-roadmap/blob/main/docs/mpvpn-full-kiro.md) Punkt 4.
- **Live-Test** von SOCKS5-Ausgang und Multihop gegen echte Mullvad-Server: braucht einen angelegten Uplink auf der Box (Code und Abläufe sind im Prozess getestet).
