# MPVPN Lite für Windows

Leitet den Internetverkehr eines Windows-PCs über mehrere WireGuard- und OpenVPN-Tunnel
gleichzeitig. Die kleine Schwester von MPVPN: Sie schützt nur den PC, auf dem
sie läuft, und ist kein Gateway für andere Geräte.

**Stand: Prototyp.**

## Was geht

- bis zu 20 WireGuard-, AmneziaWG- oder OpenVPN-Dateien, auch gemischt, alle gleichzeitig verbunden
- Tunnel direkt vom Anbieter per Konto: Mullvad, IVPN, NordVPN, Private Internet Access,
  AirVPN, AzireVPN, Surfshark
- Verteilung je Webseite, nach Auslastung, nach Geschwindigkeit oder nur als Ersatz
- fällt ein Tunnel aus, übernehmen die anderen; antwortet keiner, geht nichts
  ungeschützt hinaus, solange das Programm läuft
- Kill-Switch: Nichts geht am Tunnel vorbei, auch nicht nach einem Absturz
- DNS läuft durch die Tunnel, Anfragen daran vorbei sind gesperrt
- IPv6 ist gesperrt, solange verbunden (die Tunnel nutzen nur IPv4)
- Symbol neben der Uhr: Farbe und Zeichen zeigen den Stand, Linksklick öffnet die
  Bedienseite, Rechtsklick das Menü (Verbinden, Trennen, Beenden)
- Leak-Test (Adresse, IPv6, DNS, WebRTC) und Systemprüfung (Webinterface,
  Windows-Firewall, DNS-Schutz)
- Werbeblocker über DNS mit fertigen und eigenen Listen (ab Werk aus)
- Split-Tunneling: Dienste, Domains, Adressen oder Programme ohne VPN oder über einen
  bestimmten Tunnel
- Autostart mit Windows (ab Werk aus)
- Updates auf Knopfdruck, mit geprüfter Signatur
- Geräte im eigenen Netz (Drucker, NAS) bleiben erreichbar

Nicht dabei: IPsec.

## Installieren

`MPVPN-Lite-Setup-….exe` starten (Windows 10 oder 11, 64 Bit, auch ARM). Der
Installer bringt alles mit, auch den Netzwerktreiber Wintun, und legt die Regeln
in der Windows-Firewall an. Er ist nicht signiert: Bei „Der Computer wurde durch
Windows geschützt“ auf „Weitere Informationen“ und „Trotzdem ausführen“ klicken.

Danach öffnet „MPVPN Lite“ im Startmenü die Bedienseite im Browser. Tunnel
hinzufügen, „Verbinden“ klicken.

Einstellungen und Protokoll liegen in `C:\ProgramData\MPVPN Lite`, lesbar nur für
Administratoren, denn dort stehen die privaten Schlüssel.

## Tunnel vom Anbieter

Derselbe Assistent wie in MPVPN (`docs/anbieter-assistent.md` dort): Zugang eintragen, Land,
Stadt und Server wählen. Alle Tunnel eines Kontos bei Mullvad, IVPN und AzireVPN teilen
sich einen Schlüssel und belegen dort einen Geräteplatz.

- Zugänge und Schlüssel stehen in `config.json`, lesbar nur für Administratoren. Die
  Bedienseite zeigt sie nie wieder an. „Zugang löschen“ vergisst sie; die Tunnel bleiben,
  das Gerät beim Anbieter entfernt man im Konto dort.
- Anfragen an den Anbieter laufen durch einen Tunnel. Nur wenn keiner steht, nimmt das
  Programm den normalen Anschluss, auch mit Kill-Switch: Sonst käme man nie an den ersten
  Tunnel oder an einen neuen Schlüssel. Nach „Internet sperren“ fragt es niemanden.
- Schlüssel, die ablaufen (Private Internet Access alle 12 Stunden, IVPN jede Woche), erneuert
  das Programm, solange es verbunden ist, und sofort, wenn der Tunnel nicht antwortet.
- Mullvad hat der Nutzung seiner Schnittstelle durch MPVPN nicht zugestimmt. Sie kann
  deshalb irgendwann ausfallen; Dateien aus dem Mullvad-Konto gehen immer.
- Windscribe und Proton VPN bieten keinen solchen Zugang: dort die Datei im Konto erzeugen.

## Kill-Switch

Er ist ab Werk an und gilt ab „Verbinden“. Regeln in der Windows-Filterplattform
sperren dann alles außer MPVPN Lite selbst, dem Verkehr durch die Tunnel, DHCP und,
wenn erlaubt, Geräten im eigenen Netz (private Adressen; DNS dorthin bleibt gesperrt).

- Stürzt das Programm ab oder wird es im Task-Manager beendet, bleibt die Sperre.
- Aufheben: „Trennen“, „Beenden“, „MPVPN Lite - Internet freigeben“ im Startmenü,
  Deinstallieren oder Windows **neu starten**. „Herunterfahren“ reicht durch den
  Windows-Schnellstart womöglich nicht.
- „Internet sperren“ (Bedienseite, Menü neben der Uhr) sperrt sofort und beendet die
  Tunnel, auch wenn der Kill-Switch ausgeschaltet ist.
- Ein Neustart von Windows hebt die Sperre auf. Mit Autostart kommt sie bei der
  Anmeldung zurück, wenn MPVPN Lite zuletzt verbunden oder von Hand gesperrt war.
  Zwischen Hochfahren und Programmstart ist der PC ohne Schutz.
- Nicht erfasst: virtuelle Maschinen, WSL und Docker nach einem Absturz. Ihren
  Verkehr leitet Windows weiter, ohne dass diese Regeln greifen.

## Autostart

Eine Aufgabe der Windows-Aufgabenplanung („MPVPN Lite“) startet das Programm bei der
Anmeldung mit Administratorrechten, ohne Nachfrage. Bei Konten ohne
Administratorrechte startet es nicht.

## Werbeblocker

Derselbe Filter wie in MPVPN (`docs/dns-sinkhole.md` dort). Er beantwortet DNS-Anfragen
nach gelisteten Namen mit `0.0.0.0`, auch wenn der Name erst über einen CNAME zu einem
Tracker führt.

- Voreingestellt ist „HaGeZi Normal“. Weitere Stärken, eigene Listen über eine
  https-Adresse, Ausnahmen und eigene Sperren stehen auf der Bedienseite.
- Die Listen werden einmal am Tag geladen, nur durch einen Tunnel. Sie liegen in
  `C:\ProgramData\MPVPN Lite\sinkhole` und gelten nach einem Neustart sofort.
- Die Statistik steht nur im Arbeitsspeicher.
- Grenzen: Werbung von der eigenen Adresse einer Seite (YouTube) bleibt. Browser mit
  eigenem „sicheren DNS“ umgehen den Blocker; Firefox lässt es bei der Voreinstellung
  weg, solange der Blocker an ist.

## Split-Tunneling

Fasst Regeln und Split DNS aus MPVPN in einer Liste zusammen. Eine Regel trifft auf
Dienste (dieselben Vorlagen wie in MPVPN), Domains, IPv4-Adressen und Programme zu und
schickt sie direkt ins Internet oder über einen bestimmten Tunnel. Die oberste passende
Regel gilt.

- „Direkt“ geht am VPN vorbei, auch mit Kill-Switch, und weicht nie auf einen Tunnel aus.
  Namen dafür fragt der DNS-Server des eigenen Netzes ab. Ist der Tunnel einer Regel
  ausgefallen, übernimmt ein anderer Tunnel.
- Domains erkennt das Programm an der DNS-Anfrage davor. Browser mit eigenem „sicheren
  DNS“ umgehen das. Teilen sich zwei Seiten eine Adresse, zählt der zuletzt abgefragte Name.
- Programme erkennt es an der Verbindungstabelle von Windows. Ihre DNS-Anfragen stellt der
  DNS-Dienst von Windows, sie laufen deshalb weiter durch die Tunnel.
- Die Regeln wirken, solange verbunden ist, und für neue Verbindungen. Ping und IPv6 bleiben
  außen vor.

## Updates

Das Programm sucht einmal am Tag (abschaltbar, von selbst nur durch einen Tunnel) im
Release `windows-lite` von mpvpn-release nach `manifest.json`. Das Manifest muss mit dem
Release-Schlüssel von MPVPN signiert sein, der Installer zur Prüfsumme darin passen. Erst
auf Knopfdruck lädt es den Installer und startet ihn mit `/S /UPDATE`. Der beendet das
Programm, tauscht es aus und startet es wieder. Was gesperrt war, bleibt dabei gesperrt.

## Veröffentlichen

Öffentlich liegt der Quelltext als Ordner `windows/` in mpvpn-release. Jede Änderung dort
baut GitHub, signiert das Manifest und ersetzt das Release `windows-lite`. Den obersten
Abschnitt von `CHANGELOG.md` zeigt das Programm als Neuerungen an.

## Aufbau

| Ordner | Inhalt |
|---|---|
| `cmd/mpvpn-lite` | Programmstart, Administratorrechte, Einzelstart, Protokoll |
| `internal/engine` | nimmt Verbindungen und DNS entgegen und verteilt sie |
| `internal/winnet` | Wintun-Karte, Adressen, Routen, Netzwerkwechsel |
| `internal/wfp` | Kill-Switch und DNS-Schutz über die Windows-Filterplattform |
| `internal/check` | Systemprüfung und Firewall-Regeln |
| `internal/tray` | Symbol neben der Uhr, Programm-Icon |
| `internal/split`, `internal/winsys` | Split-Tunneling; Programme zu Verbindungen finden |
| `internal/updater` | signierte Updates |
| `internal/autostart` | Start mit Windows |
| `internal/app`, `internal/web` | Ablauf, Einstellungen, Bedienseite |
| `internal/core` | aus mpvpn-full kopiert (`scripts/sync-core.sh`), nur `lite_*` gehört hierher |
| `third_party/wintun` | unveränderte, von WireGuard LLC signierte Treiberdateien |

Bauen auf Linux mit Go und `makensis`: `scripts/build.sh`. Tests: `go test ./...`

Die Tests spielen einen PC mit zwei Anbietern durch, mit echten
WireGuard-Verbindungen. Wintun, Routen und Kill-Switch lassen sich nur auf einem
echten Windows prüfen.
