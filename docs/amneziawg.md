# AmneziaWG-Uplinks

> Stand 11.11.2026

AmneziaWG ist WireGuard mit Tarnung gegen Sperren, die WireGuard am Paketmuster erkennen (Deep Packet Inspection). Kryptografie und Ablauf bleiben WireGuard; anders sind die Pakete auf der Leitung:

| Wert (`[Interface]`) | Wirkung | Version |
|---|---|---|
| `Jc`, `Jmin`, `Jmax` | `Jc` Junk-Pakete zufälliger Größe (`Jmin`–`Jmax`) vor jedem Handshake | 1.0 |
| `S1`, `S2` | Auffüllung von Handshake-Anfrage und -Antwort | 1.0 |
| `S3`, `S4` | Auffüllung von Cookie- und Datenpaketen | 2.0 |
| `H1`–`H4` | eigene Nachrichtentypen statt 1/2/3/4, als Zahl oder Bereich `a-b` | 1.0 / Bereich 2.0 |
| `I1`–`I5` | Imitationspakete vor dem Handshake (`<b 0x…>`, `<r n>`, `<rc n>`, `<rd n>`, `<t>`) | 1.5 / 2.0 |
| `HeaderProtectionKey` | verschlüsselt die Header-Felder (braucht `S1`–`S4` ≥ 12) | 3 |
| `ContentPaddingAddition`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`, `RandomTrailers`, `DisableCookies` | Auffüllung und Zeitverhalten | 3 |

Die serverseitigen Werte (`S…`, `H…`, `HeaderProtectionKey`) müssen exakt zum Server passen – sonst antwortet er nicht. Am einfachsten die Datei des Anbieters bzw. der Amnezia-App (Teilen → AmneziaWG-Format) übernehmen. Sind alle Werte 0, ist die Datei normales WireGuard und läuft als WireGuard-Uplink (mit Post-Quanten-Option, Obfuscation, Rotation).

`J1`–`J3` und `Itime` (AmneziaWG 1.5) hat das aktuelle Protokoll nicht mehr; MPVPN übergeht sie und meldet das (Import-Vorschau, Log).

## Einrichten

- **Webinterface:** Menü **Verbindung** → **Uplink hinzufügen** → **AmneziaWG**: Dateien auswählen (auch mehrere, mit Vorschau) oder von Hand einfügen. Eine AmneziaWG-Datei im WireGuard-Abschnitt (oder umgekehrt) wird mit Hinweis abgelehnt.
- **Konfigurationsdatei:** wie jeder WireGuard-Uplink unter `uplinks:` mit der Datei als `conf` (Beispiel in `config.example.yaml`).
- **API:** `POST /api/uplinks` mit `conf` (optional `"type":"amneziawg"` zur Prüfung), `POST /api/uplinks/import` erkennt den Typ `amneziawg`.

Vor dem Speichern prüft MPVPN Zahlen und Bereiche (`Jmin` ≤ `Jmax`, `H1`–`H4` als `a` oder `a-b`); den Rest (z. B. die Syntax von `I1`–`I5`) prüft der Tunnel beim Start und meldet Fehler am Uplink.

## Was dazu geht

AmneziaWG läuft im selben Uplink-Code wie WireGuard (seit dem Zusammenführen mit mpvpn-full-kiro): nur das Gerät ist amneziawg-go statt wireguard-go. Damit gelten für AmneziaWG-Uplinks:

- **Transport-Fallback** (`[Transport]`: Shadowsocks, SOCKS5, HTTPS) – [transport-fallback.md](transport-fallback.md). Mit AWG 3 (Header-Schutz) erkennt MPVPN den Handshake am Sendestapel (Junk/I-Pakete + Initiation) bzw. an der genauen Länge.
- **Rotation** und **Obfuscation** (`[Obfuscation]`) wie bei WireGuard.
- **Handshake-Health:** ist der letzte Handshake älter als 180 s, geht der Uplink beim ersten Fehlschlag auf DOWN.
- „PQ erforderlich“ ist technisch derselbe Pfad wie bei WireGuard, nützt aber nur gegen Mullvad-Server, die kein AmneziaWG anbieten.
- Nur IPv4, wie alle Uplinks.

## Technik

- `internal/wgquick`: liest die AWG-Werte aus `[Interface]` (`File.AWG`, `IsAmneziaWG`; Werte 0 = nicht gesetzt), schreibt sie als UAPI-Zeilen (`jc=4`, `h1=…`, `header_protection_key=<hex>`) vor den ersten Peer.
- `internal/uplink/wireguard.go`: `NewWGUplink` nimmt für AmneziaWG-Dateien amneziawg-go (`newAWGDevice` in `amneziawg.go`, Adapter für TUN und Bind); gVisor-Stack, Health, Selbstheilung, Transport, Rotation wie WireGuard.
- `third_party/amneziawg-go`: amneziawg-go v3.1.20260828 (MIT) als Kopie mit einem Patch: `device/timers.go` setzte `timer.duration` nach dem Entsperren zurück – ein Data Race mit `Mod`/`Del` (ein gleichzeitiges `Mod` ging verloren). Nachvollzogen und behalten; die Kopie fällt weg, sobald upstream das behebt (`MPVPN-PATCH.md`).
- Tests: `TestAmneziaWGEndToEnd`, `TestAmneziaWGMismatch` (Kiro), `TestAmneziaWG3EndToEnd` (Header-Schutz, anderer Schlüssel kommt nicht durch), `TestTransportFallback` (WireGuard→Shadowsocks, AmneziaWG→SOCKS5), `TestTransportFallbackAWG3`, `TestAmneziaZeroIsWireGuard`, Parser-, API-, Import- und UI-Tests.
