# MPVPN Lite für Windows

> Für alle, die nur einen Windows-PC schützen wollen. English: [windows-lite-en.md](windows-lite-en.md). Stand: 30. Dezember 2026, **Vorabversion**.
>
> Verbinden mit WireGuard und OpenVPN, Werbeblocker, Split-Tunneling, Updates und Autostart sind auf einem echten Windows-PC getestet, das Sperren von Hand und das Holen der Tunnel vom Anbieter noch nicht.

MPVPN Lite leitet den Internetverkehr eines PCs über mehrere WireGuard- und OpenVPN-Tunnel gleichzeitig. Es ist kein Gateway für andere Geräte. Dafür gibt es [MPVPN selbst](installation.md).

## 1. Was du brauchst

- Windows 10 oder 11 mit 64 Bit, auch auf ARM
- ein Konto mit Administratorrechten
- ein Konto bei Mullvad, IVPN, NordVPN, Private Internet Access, AirVPN, AzireVPN oder Surfshark. Bei anderen Anbietern eine oder mehrere WireGuard-Dateien (`.conf`) oder OpenVPN-Dateien (`.ovpn`), auch gemischt. AmneziaWG-Dateien gehen auch, IPsec nicht. WireGuard ist meist schneller.
- für OpenVPN oft auch Benutzername und Passwort. Manche Anbieter geben dafür eigene Zugangsdaten aus, nicht die der Webseite.

## 2. Installieren

1. Öffne die [Download-Seite](https://github.com/KevinGandalf/mpvpn-release/releases/tag/windows-lite) und lade `MPVPN-Lite-Setup.exe`. Sperrt dein Browser den Download, nimm die `.zip` und entpacke sie.
2. Wenn du sichergehen willst, vergleiche die Prüfsumme in der PowerShell mit `SHA256SUMS`:

   ```powershell
   Get-FileHash .\MPVPN-Lite-Setup.exe
   ```

3. Starte den Installer. Er ist nicht signiert, deshalb warnt Windows: Klicke auf **Weitere Informationen**, dann auf **Trotzdem ausführen**.

Der Installer bringt alles mit, auch den Netzwerktreiber Wintun, und legt die Regeln in der Windows-Firewall an.

## 3. Verbinden

1. Öffne **MPVPN Lite** im Startmenü. Die Bedienseite erscheint im Browser. Sie ist nur von diesem PC aus erreichbar.
2. Füge Tunnel hinzu, auf einem der beiden Wege:
   - **Tunnel vom Anbieter holen:** Anbieter wählen, Zugang eintragen, **Anmelden**, Land wählen, **Tunnel anlegen**. Was du eintragen musst, steht unter [Zugang beim Anbieter](#zugang-beim-anbieter).
   - **Tunnel aus einer Datei hinzufügen:** Wähle deine Dateien aus, gern mehrere auf einmal. Liegen neben einer `.ovpn`-Datei noch Zertifikate (`.crt`, `.key`, `.pem`), wähle sie zusammen mit ihr aus. Braucht OpenVPN Zugangsdaten, erscheinen Felder dafür.
3. Klicke auf **Verbinden**.
4. Starte den **Leak-Test**. Er zeigt, ob Webseiten noch deine echte Adresse sehen.

Das Symbol neben der Uhr zeigt den Stand. Ein Linksklick öffnet die Bedienseite, ein Rechtsklick das Menü. Windows versteckt neue Symbole oft hinter dem Pfeil ^; zieh es von dort auf die Taskleiste.

Alle Bereiche der Bedienseite lassen sich mit einem Klick auf die Überschrift ein- und ausklappen.

### Zugang beim Anbieter

| Anbieter | Was du einträgst |
|---|---|
| Mullvad | die 16-stellige Kontonummer |
| IVPN | die Konto-ID (`i-…`), dazu den Zwei-Faktor-Code, wenn dein Konto einen verlangt |
| NordVPN | ein Zugangstoken: Nord Account → NordVPN → „NordVPN manuell einrichten“ → „Neuen Token generieren“ |
| Private Internet Access | Benutzername (`p…`) und Passwort |
| AirVPN | den API-Schlüssel aus der Client Area, Menü „API“ (dort erst einschalten) |
| AzireVPN | Benutzername und Passwort |
| Surfshark | aus „Manuelle Einrichtung“ im Konto: den privaten WireGuard-Schlüssel oder die Zugangsdaten für OpenVPN |

- Bei Mullvad, IVPN und AzireVPN belegt MPVPN Lite einen Geräteplatz, egal wie viele Tunnel du anlegst.
- Der Zugang bleibt auf deinem PC, lesbar nur für Administratoren.
- MPVPN Lite fragt den Anbieter durch einen Tunnel. Nur wenn keiner steht, nutzt es deinen normalen Anschluss, auch mit Kill-Switch.
- Mullvad hat der Nutzung seiner Schnittstelle durch MPVPN nicht zugestimmt. Geht es dort einmal nicht mehr, nimm die Dateien aus deinem Mullvad-Konto.
- Windscribe, Proton VPN und andere: Erzeuge die Datei in deinem Konto und füge sie hinzu.

## 4. Kill-Switch und Sperren von Hand

Der Kill-Switch ist ab Werk an. Ab **Verbinden** geht nichts mehr am Tunnel vorbei, auch dann nicht, wenn MPVPN Lite abstürzt.

- **Aufheben:** „Trennen“, „Beenden“, „MPVPN Lite - Internet freigeben“ im Startmenü oder Windows neu starten.
- **Internet sperren** (oben auf der Bedienseite und im Menü neben der Uhr) kappt sofort alles, auch ohne Tunnel. „Verbinden“ oder „Internet freigeben“ beendet die Sperre.
- Geräte im eigenen Netz wie Drucker und NAS bleiben erreichbar. Das lässt sich in den Einstellungen abschalten.
- Virtuelle Maschinen, WSL und Docker sind nach einem Absturz nicht geschützt.

## 5. Werbeblocker

Ab Werk aus. Mit dem Haken **Werbung und Tracker sperren** filtert MPVPN Lite die DNS-Anfragen aller Programme. Voreingestellt ist die Liste „HaGeZi Normal“; sie wird durch einen Tunnel geladen.

- Geht eine Seite nicht mehr, suche den Namen unter **Zuletzt gesperrt** und klicke auf **Erlauben**. Oder pausiere den Blocker für 5 Minuten und vergleiche.
- Unter **Listen** stellst du die Stärke ein und bindest eigene Listen ein.
- Werbung, die eine Seite von ihrer eigenen Adresse lädt, zum Beispiel bei YouTube, bleibt.
- Browser mit eigenem „sicheren DNS“ umgehen den Blocker. Schalte es im Browser aus.

## 6. Split-Tunneling

Manches soll nicht durch das VPN, etwa die Bank, die VPN-Adressen sperrt, oder ein Spiel. Lege dafür unter **Split-Tunneling** eine Regel an:

1. **Weg** wählen: „Direkt, ohne VPN“ oder ein bestimmter Tunnel.
2. Auswählen, was die Regel betrifft: Dienste aus den Vorlagen (Banking, Streaming, Spiele und mehr), Programme, Domains oder IP-Adressen. Laufende Programme stehen in der Auswahlliste.
3. **Regel speichern.** Sie gilt für neue Verbindungen. Starte ein betroffenes Programm am besten neu.

Passen mehrere Regeln, gilt die oberste.

> **Direkt heißt ohne Schutz:** Die Gegenseite sieht deine echte Adresse, und dein Internetanbieter sieht den Namen der Seite. Das gilt auch bei eingeschaltetem Kill-Switch.

- Domain-Regeln brauchen den DNS von MPVPN Lite. Schalte „sicheres DNS“ im Browser aus.
- Teilen sich zwei Seiten eine Adresse, können beide denselben Weg nehmen.

## 7. Mit Windows starten

Ab Werk aus. Mit dem Haken **Mit Windows starten** läuft MPVPN Lite nach der Anmeldung im Hintergrund, ohne Nachfrage. War es zuletzt verbunden, verbindet es sich wieder; mit Kill-Switch bleibt das Internet bis dahin gesperrt. Zwischen dem Hochfahren und dem Programmstart ist der PC ohne Schutz.

## 8. Aktualisieren und entfernen

- **Aktualisieren:** Unter **Updates** auf **Jetzt suchen** und dann auf **Installieren** klicken. Das Programm prüft die Signatur, startet neu und verbindet sich wieder. Tunnel und Einstellungen bleiben. Mit Kill-Switch bleibt das Internet solange gesperrt. Einmal am Tag sucht es von selbst, aber nur durch einen Tunnel; das lässt sich dort abschalten. Installiert wird nie ungefragt.
- **Von Version 2026.12.29.5 oder älter:** einmal den neuen Installer von Hand laden und starten.
- **Entfernen:** Windows-Einstellungen → Apps → MPVPN Lite. Der Deinstaller fragt, ob er auch die gespeicherten Tunnel löschen soll.

Einstellungen und Protokoll liegen in `C:\ProgramData\MPVPN Lite`, lesbar nur für Administratoren.

## 9. Wenn etwas nicht geht

| Problem | Lösung |
|---|---|
| Kein Internet, MPVPN Lite läuft nicht | „MPVPN Lite - Internet freigeben“ im Startmenü, sonst Windows neu starten (nicht nur herunterfahren) |
| Tunnel „wartet auf Antwort“ | Datei beim Anbieter neu erzeugen; manche Anbieter erlauben jede Datei nur auf einem Gerät |
| Der Leak-Test meldet „DNS im Browser“ | „sicheres DNS“ im Browser ausschalten |
| Die Bedienseite öffnet nicht | über das Startmenü öffnen, nicht über ein Lesezeichen |
| Etwas anderes | **Systemprüfung** starten und das **Protokoll** ansehen |
