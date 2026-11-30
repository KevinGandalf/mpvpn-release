# Transport-Fallback: Shadowsocks, SOCKS5, HTTPS

> Stand 14.11.2026
>
Wird WireGuard (oder AmneziaWG) unterwegs gesperrt, kann ein Uplink seine verschlüsselten WireGuard-Pakete über andere Wege schicken. Konfiguriert wird das im Abschnitt `[Transport]` der Uplink-Datei – im Webinterface unter **Verbindung → WireGuard/AmneziaWG → Transport-Fallback**.

```ini
[Transport]
Order       = udp, shadowsocks, socks5, https
Shadowsocks = ss://chacha20-ietf-poly1305:geheim@203.0.113.7:8388
SOCKS5      = socks5://user:pass@198.51.100.2:1080
SwitchAfter = 15s
ProbeEvery  = 60s
```

| Schlüssel | Bedeutung |
|---|---|
| `Order` | Reihenfolge. Ein Eintrag = fest auf diesen Weg. Leer: `udp`, dann die eingetragenen |
| `Shadowsocks` | `ss://verfahren:passwort@host:port` oder SIP002 `ss://BASE64@host:port`; AEAD: aes-128/192/256-gcm, chacha20-ietf-poly1305 (kein Shadowsocks-2022, keine Plugins) |
| `SOCKS5` | `socks5://[user:pass@]host:port`, der Proxy muss UDP ASSOCIATE können |
| `https` | der TLS/WebSocket-Wrapper aus `[Obfuscation]` (Builds mit `-tags obfs`, alle Releases) |
| `SwitchAfter` | so lange ohne Antwort auf einen Handshake → nächster Weg (Standard 15 s) |
| `ProbeEvery` | auf einem Ausweichweg: so oft die besseren Wege wieder versuchen (Standard 60 s) |

Ablauf:

- Nur **Handshake-Initiationen** zählen (Daten dürfen unbeantwortet bleiben). AmneziaWG: erkannt an S1+H1, bei AWG 3 mit Header-Schutz am Sendestapel (Junk/I-Pakete mit der Initiation) bzw. an der genauen Länge.
- Kann ein Weg nicht öffnen oder senden, geht es sofort zum nächsten; nach dem letzten wieder von vorn.
- Auf einem Ausweichweg gehen Initiationen alle `ProbeEvery` auch über die besseren Wege; die erste Antwort dort schaltet zurück.
- Alle Sockets tragen die MPVPN-fwmark (gehen am Tunnel vorbei, passieren den Kill-Switch).
- Status: `transport`, `transports`, `transport_switches`, `handshake_age_s` in `/api/status`; das Dashboard zeigt Handshake und Weg.
- In der Bearbeiten-Ansicht sind die Passwörter in den URLs maskiert; Host und Verfahren bleiben sichtbar.
- Ein fehlerhafter `[Transport]`-Abschnitt wird beim Anlegen und beim Import abgelehnt.

Code: `internal/transport` (Config, Shadowsocks, SOCKS5, UDP), `internal/uplink/bind_chain.go`. Tests: Interop gegen go-shadowsocks2, SOCKS5 mit Login, Fallback Ende zu Ende (WireGuard→Shadowsocks, AmneziaWG→SOCKS5, AWG 3→Shadowsocks, UDP→HTTPS).

Abgrenzung: Der **SOCKS5-Uplink** ([mullvad-spezifisch.md](mullvad-spezifisch.md)) ist etwas anderes – dort laufen die *Verbindungen der Nutzer* über einen Proxy (TCP/UDP), hier die *WireGuard-Pakete* des Uplinks.
