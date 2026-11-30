# Mac-Client `mpvpn-obfs` – WireGuard als HTTPS von unterwegs

> Stand 08.11.2026. Gegenstück zum Obfuscation-Relay (Menü Obfuscation → Relay-Server) auf deinem VPS.

## Wozu

In Netzen, die VPN sperren oder erkennen (Hotel, Firma, manche Länder), kommt WireGuard (UDP) nicht durch. Dein VPS mit MPVPN nimmt WireGuard aber auch als gewöhnliches HTTPS (TLS/WebSocket auf Port 443) an. `mpvpn-obfs` macht das auf dem Mac:

```
WireGuard-App ──UDP──▶ mpvpn-obfs (127.0.0.1:51821) ══HTTPS :443══▶ Relay auf dem VPS ──▶ WireGuard-Server
```

Die offizielle WireGuard-App bleibt, wie sie ist; sie spricht nur mit `127.0.0.1` statt mit dem Server. Wer mitliest, sieht eine TLS-Verbindung zu deinem Server, keine WireGuard-Pakete.

Voraussetzungen: ein VPS mit MPVPN, Relay eingeschaltet und ein WireGuard-Server auf dem VPS, dazu ein WireGuard-Peer für den Mac. iPhone: noch kein eigener Client – unterwegs über die heimische MPVPN-Box gehen, die nach außen tarnt.

## Einrichten

1. **Programm laden:** aus dem aktuellen Release `mpvpn-obfs-darwin-arm64` (Apple Silicon) bzw. `-darwin-amd64` (Intel). Die SHA-256 steht im signierten `manifest.json`.
   ```sh
   chmod +x mpvpn-obfs-darwin-arm64 && sudo mv mpvpn-obfs-darwin-arm64 /usr/local/bin/mpvpn-obfs
   xattr -d com.apple.quarantine /usr/local/bin/mpvpn-obfs   # nicht notarisiert: Gatekeeper-Sperre aufheben
   ```
2. **Client-Abschnitt holen:** im Webinterface des VPS → Obfuscation → „Client-Abschnitt (Mac/Laptop mit mpvpn-obfs)“, öffentlichen Namen des VPS eintragen, „Abschnitt anzeigen“. Er sieht so aus (enthält den Token – nur für eigene Geräte):
   ```ini
   [Obfuscation]
   URL = wss://vps.example.com/geheimer-pfad
   Token = …
   Pin = …            # nur bei selbstsigniertem Zertifikat
   ```
3. **WireGuard-Datei des Macs** (vom WireGuard-Server auf dem VPS) als `~/mpvpn/mac.conf` speichern und den Abschnitt unten anhängen.
4. **Starten:**
   ```sh
   mpvpn-obfs -conf ~/mpvpn/mac.conf
   ```
   Es schreibt `~/mpvpn/mac-wireguard.conf` (Endpoint = `127.0.0.1:51821`, ohne `[Obfuscation]`) und meldet „relay connected“.
5. **WireGuard-App:** „Tunnel aus Datei importieren“ → `mac-wireguard.conf` → aktivieren. Fertig.

Reihenfolge: **erst `mpvpn-obfs`, dann den Tunnel** aktivieren. `mpvpn-obfs` merkt sich beim Start die Netzwerkschnittstelle (z. B. `en0`) und bindet seine Verbindung zum VPS daran (`IP_BOUND_IF`); so läuft sie nicht in den Tunnel, obwohl die App `0.0.0.0/0` routet. Ist schon ein VPN aktiv, bricht es mit einem Hinweis ab; `-iface en0` legt die Schnittstelle fest. Bei einem Wechsel von WLAN auf Ethernet `mpvpn-obfs` neu starten.

## Dauerhaft (launchd)

`~/Library/LaunchAgents/de.mpvpn.obfs.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>de.mpvpn.obfs</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/mpvpn-obfs</string><string>-conf</string><string>/Users/DEINNAME/mpvpn/mac.conf</string><string>-write</string><string>-</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/tmp/mpvpn-obfs.log</string>
</dict></plist>
```

`launchctl load ~/Library/LaunchAgents/de.mpvpn.obfs.plist` – startet beim Anmelden und nach Abstürzen neu.

## Optionen

| Option | Wirkung |
|---|---|
| `-conf DATEI` | WireGuard-Datei mit `[Obfuscation]` (URL, Token, Pin, SNI) |
| `-url wss://… -token … [-pin …] [-sni …]` | ohne Datei |
| `-listen 127.0.0.1:51821` | lokale Adresse für die App |
| `-write DATEI` / `-write -` | wohin die App-Datei geschrieben wird / gar nicht |
| `-iface auto\|en0\|none` | macOS: Schnittstelle für die Relay-Verbindung |
| `-mark 51820` | Linux: fwmark von wg-quick, damit die Verbindung am Tunnel vorbeigeht (root) |

Linux-Laptops: `mpvpn-obfs-linux-amd64`/`-arm64`, dann `wg-quick up` mit der geschriebenen Datei.

## Getestet

- Ende zu Ende auf einem Linux-Laptop (Alpine-VM, wg-quick mit `AllowedIPs = 0.0.0.0/0`, direkter UDP-Verkehr zum Server per Firewall gesperrt): Handshake über 127.0.0.1 → TLS/WebSocket → Relay → WireGuard-Server, Tunneladresse kommt beim Server an, Internet durch den Tunnel.
- Unit-Tests: Datenfluss in beide Richtungen, Wiederverbinden nach Abbruch, Erzeugen der App-Datei.
- macOS: gebaut und statisch geprüft (`IP_BOUND_IF`); ein Lauf auf einem echten Mac steht noch aus.
