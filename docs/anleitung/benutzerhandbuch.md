# MPVPN – Benutzerhandbuch

> Für alle, die MPVPN über das Webinterface bedienen: Uplinks einrichten, Verkehr verteilen, Dienste gezielt leiten, sichern und im Notfall abschalten. Stand: November 2026 (mpvpn-full `413de5d`).
>
> Installation (Schritt für Schritt: [Installationsanleitung](installation.md)), Konfigurationsdatei und Fehlersuche stehen im [Administratorhandbuch](administratorhandbuch.md).

**Inhalt**

1. [Was MPVPN macht](#1-was-mpvpn-macht)
2. [Erste Schritte](#2-erste-schritte)
3. [Dashboard](#3-dashboard)
4. [Uplinks](#4-uplinks)
4a. [Anbieter-Assistent](#4a-anbieter-assistent)
5. [Regeln](#5-regeln)
6. [Split DNS](#6-split-dns)
6a. [Werbeblocker](#6a-werbeblocker)
7. [DHCP](#7-dhcp)
7a. [Netzwerk: Geräte und VLANs](#7a-netzwerk-geräte-und-vlans)
7b. [Proxy](#7b-proxy)
7c. [Zertifikate](#7c-zertifikate)
7d. [Telegram](#7d-telegram)
8. [Backup](#8-backup)
9. [Einstellungen](#9-einstellungen)
10. [Notfall](#10-notfall)
11. [Die RAM-Disk-Box im Alltag](#11-die-ram-disk-box-im-alltag)
12. [Häufige Fragen](#12-häufige-fragen)

Die Bildschirmfotos stammen aus einer Testinstanz ohne echte VPN-Verbindungen – deshalb stehen die Uplinks dort auf „DOWN“.

---

## 1. Was MPVPN macht

MPVPN ist ein VPN-Gateway für dein Netz. Es baut gleichzeitig mehrere VPN-Verbindungen zu einem oder mehreren Anbietern auf – diese Verbindungen heißen **Uplinks** – und verteilt den Verkehr deiner Geräte darauf. Fällt ein Uplink aus, laufen neue Verbindungen über die übrigen weiter.

Drei Grundsätze bestimmen das Verhalten:

- **Nichts geht am VPN vorbei.** Der *Kill-Switch* lässt Verkehr nur durch die Tunnel hinaus, auch wenn MPVPN abstürzt oder neu startet. IPv6 ist komplett abgeschaltet, DNS-Anfragen beantwortet MPVPN selbst über die Tunnel.
- **Du entscheidest, was wohin geht.** Mit *Regeln* und *Split DNS* schickst du einzelne Dienste über einen bestimmten Uplink – oder bewusst direkt ins Internet („Direkt“).
- **Änderungen wirken sofort.** Was du im Webinterface speicherst, gilt ohne Neustart.

Uplinks können **WireGuard** oder **OpenVPN** sein. Die Profile deines Anbieters lädst du einfach hoch.

**Open Source:** MPVPN ist freie Software unter der GPL-3.0. Alle Funktionen – Webinterface, alle Verbindungsarten, RAM-Disk-Box, Obfuscation, Rotation, VLANs – sind enthalten; es gibt keine Editionen und keine Lizenzschlüssel.

## 2. Erste Schritte

> MPVPN ist für **Alpine Linux** gebaut (dort und auf der RAM-Disk alles zu 100 %). Läuft deine Box mit Debian, Ubuntu oder Alma/Rocky: Installation mit `install.sh` (Administratorhandbuch 2.2), danach einmal `sudo mpvpn-hostcheck --leaktest` – „All fine.“ heißt, auch die eigenen DNS-Anfragen der Box gehen durch den Tunnel.

### 2.1 Einrichtungsassistent

Beim allerersten Start gibt es noch keine Konfiguration. MPVPN startet dann einen einmaligen Assistenten auf Port **9090**. Adresse und PIN stehen auf der Konsole der Box, zum Beispiel:

```
  Setup (once-only)
  URL:   https://192.168.1.10:9090/?pin=AB3DK9PQ
  PIN:   AB3DK9PQ
  Cert:  SHA-256 4F:1A:…:9C
```

1. Öffne die URL im Browser. Der Browser warnt einmal vor dem selbst ausgestellten Zertifikat – vergleiche den angezeigten Fingerabdruck mit dem auf der Konsole, bevor du fortfährst.
2. **Vault-Passwort:** verschlüsselt die Konfiguration auf der Box. Lass es vom Generator erzeugen und speichere es zusätzlich in deinem Passwortmanager – die Box öffnet den Tresor danach beim Start allein.
3. **Admin-UI Passwort:** dein Login für das Webinterface (mindestens 8 Zeichen), getrennt vom Vault-Passwort.
4. Füge mindestens einen **Uplink** ein (den Inhalt der WireGuard-Datei deines Anbieters). Weitere Uplinks, auch OpenVPN, lädst du später bequem im Webinterface hoch.
5. Optional: **Default-Route über MPVPN** – dann geht der gesamte Verkehr der Box und der Geräte, die sie als Gateway nutzen, durch die Tunnel. Für den Einsatz als VPN-Gateway einschalten. Eine bestehende SSH-Verbindung kann dabei kurz abreißen.
6. **Verschlüsseln & speichern.** MPVPN startet neu im VPN-Betrieb. Der Assistent kommt danach nicht wieder, auch nicht nach einem Neustart.

### 2.2 Anmelden

Das Webinterface erreichst du unter `https://<IP der Box>:8443`. Es ist nur aus deinem lokalen Netz erreichbar.

![Anmeldung](bilder/01-anmeldung.png)

Hast du die Zwei-Faktor-Anmeldung eingerichtet (Kapitel 9.5), fragt MPVPN nach dem Passwort noch nach dem Code aus der Authenticator-App oder nach dem Sicherheitsschlüssel. Nach mehreren falschen Versuchen sperrt MPVPN die Anmeldung von deinem Gerät für 15 Minuten.

Oben rechts wählst du die Sprache (**DE**/**EN**) und meldest dich ab.

Unten rechts steht immer die installierte Version mit Commit und Build-Datum, zum Beispiel `MPVPN 2026.11.30.2 · 3c6d301 · 30.11.2026`. Ein Klick öffnet das passende Release auf GitHub (Quellcode, Prüfsummen, Änderungen).

### 2.3 Keine Aktivierung nötig

MPVPN braucht keinen Lizenzschlüssel und meldet sich bei keinem Lizenzserver an. Nach der Anmeldung stehen alle Funktionen sofort bereit.

## 3. Dashboard

![Dashboard](bilder/02-dashboard.png)

Das Dashboard aktualisiert sich alle drei Sekunden.

- **Gesamt:** gewählte Strategie (Kapitel 9.1), aktive Verbindungen, Anfragen, Datenmenge und Einträge im DNS-Cache.
- **Eine Karte pro Uplink:** Status (**UP** grün / **DOWN** rot), Gewicht, Antwortzeit (RTT), aktive Verbindungen, Datenmenge und *Selbstheilungen* (wie oft MPVPN den Tunnel von sich aus neu aufgebaut hat). Bei OpenVPN-Uplinks zeigt ein Abzeichen **PQ** oder **kein PQ**, ob die Verbindung quantensicher ausgehandelt wurde.
- **Leak-Test** ist jetzt ein eigener Menüpunkt (Kapitel 6.0), damit das Ergebnis nicht vom Aktualisieren des Dashboards überschrieben wird.
- **Werbeblocker:** wenn er an ist, Zahl und Verlauf der gesperrten Anfragen (Kapitel 6a).
- **Top-Domains:** die am häufigsten angefragten Seiten und welcher Uplink sie beantwortet hat. Mit „Zählung zurücksetzen“ beginnst du von vorn; abschalten kannst du die Zählung in den Einstellungen (Kapitel 9.3).

Auf der RAM-Disk-Box zeigt das Dashboard außerdem, ob deine Änderungen gespeichert werden (**persistent**) oder nach einem Neustart verloren gehen (**flüchtig**) – siehe Kapitel 11 – und ob das Boot-Medium beim Start geprüft wurde (**Image geprüft**, Kapitel 11.1).

Gibt es eine neue MPVPN-Version, steht oben ein **Banner** mit der Versionsnummer und den Änderungen. **Jetzt installieren …** führt zur Update-Karte in den Einstellungen (Kapitel 9.8).

## 4. Uplinks

![Uplinks](bilder/03-uplinks.png)

### 4.1 Traffic-Ziele

Oben siehst du live, über welchen Weg der Verkehr gerade hinausgeht: als Weltkarte (**Karte**), als Netzschema (**Netz**) oder als Tabelle mit Rohdaten (**Nerds**). Die Schaltflächen darüber blenden einzelne Wege ein und aus. Den Kartenstil wählst du im Auswahlfeld; mit dem Schalter links schaltest du die Karte ab, wenn du sie nicht brauchst.

„Direkt (WAN, ohne VPN)“ ist der Weg ohne Tunnel. Ihn nutzt nur Verkehr, den du per Regel oder Split DNS ausdrücklich auf „Direkt“ gelegt hast.

### 4.2 Uplinks hinzufügen: Menü „Verbindung“

Neue Uplinks legst du im Menü **Verbindung** an (unter **Uplinks** führt **+ Uplink hinzufügen** dorthin). Unter **Uplink hinzufügen** – zum Auf- und Zuklappen – steht je Verbindungstyp ein eigener Abschnitt; ein Klick klappt ihn auf, die anderen schließen sich:

| Abschnitt | wofür | was du brauchst |
|---|---|---|
| **WireGuard** | der Normalfall | `.conf` (wg-quick) des Anbieters |
| **OpenVPN** | Anbieter ohne WireGuard, TCP 443 durch strenge Firewalls | `.ovpn`, oft mit Benutzername/Passwort, bei manchen Anbietern dazu `ca.crt`, `client.crt`, `client.key` |
| **IPsec/IKEv2** | Router-Zugänge, z. B. AdGuard VPN | Server, Server-ID, Zugangsdaten oder PSK, ggf. Zertifikat |
| **AmneziaWG** | wo WireGuard per DPI gesperrt wird | `.conf` aus der Amnezia-App oder vom eigenen AmneziaWG-Server |
| **SOCKS5-Proxy** | Verbindungen über einen Proxy, z. B. Mullvads Proxy durch einen Mullvad-Tunnel (Ausgang an einem anderen Server) | Proxy-Adresse, optional „Über“ einen Tunnel-Uplink, Benutzer/Passwort |

In jedem Abschnitt gibt es zwei Wege:

**Dateien auswählen (optional):**

1. **Dateien auswählen** oder in das Feld ziehen – auch mehrere auf einmal. Das Feld nimmt nur Dateien dieses Typs an; bei IPsec wählst du das Zertifikat des Anbieters (`.crt`, `.cer`, `.der`, `.pem`) einfach mit aus, bei OpenVPN die Zertifikate und Schlüssel, die nicht im Profil stehen (siehe unten).
2. MPVPN zeigt eine Vorschau mit Typ, Server und einem vorgeschlagenen Namen. Namen kannst du ändern, einzelne Dateien abwählen. Eine Datei des falschen Typs (z. B. eine AmneziaWG-Datei im WireGuard-Abschnitt) wird markiert und nicht angelegt.
3. Verlangen OpenVPN-Profile eine Anmeldung, gibst du Benutzername und Passwort einmal für alle ein.
4. **Uplinks importieren.**

**Von Hand eingeben:** Name, Gewicht, (bei WireGuard/AmneziaWG optional) lokale IP und den Inhalt der Datei. Bei OpenVPN trägst du Benutzername und Passwort in die eigenen Felder ein – MPVPN setzt sie selbst ins Profil. Bei IPsec/IKEv2 die Felder unten.

**OpenVPN mit separaten Zertifikatsdateien (z. B. CyberGhost):** Manche Anbieter schreiben Zertifikate und Schlüssel nicht ins Profil, sondern liefern sie als eigene Dateien (`ca.crt`, `client.crt`, `client.key`, teils `ta.key`).

- **Neue Verbindung:** alle Dateien zusammen mit der `.ovpn` auswählen oder ins Feld ziehen. Fehlt eine, nennt die Vorschau ihren Namen und bietet an, sie nachzureichen. Bei der Eingabe von Hand gibt es dafür das Feld **Zertifikate und Schlüssel**.
- **Bestehende Verbindung:** **Uplinks** → **Bearbeiten** → **Zertifikate und Schlüssel**, neue Dateien wählen, **Speichern**. Sie ersetzen die bisherigen; Zertifikat und Schlüssel müssen zusammenpassen, also beide wählen.

MPVPN erkennt die Dateien am Namen im Profil oder am Inhalt (PEM oder DER) und speichert alles zusammen verschlüsselt im Profil. Schlüssel mit Passphrase und `.p12`-Dateien gehen nicht.

Vor dem Speichern prüft MPVPN das Format aller Zertifikate und Schlüssel, auch der direkt ins Profil eingefügten: BEGIN/END-Zeilen, ungültige Zeichen, abgeschnittene Blöcke, vertauschte Dateien und ob Zertifikat und Schlüssel zusammengehören. Die Meldung nennt Datei und Zeile. Harmlose Kopierfehler (Einrückungen, verlorene Zeilenumbrüche, vom Editor geänderte Bindestriche) behebt MPVPN selbst; ein abgelaufenes Zertifikat gibt nur eine Warnung.

Nach dem Anlegen wechselt die Seite zu **Uplinks**: Dort stehen die neuen Uplinks mit ihrem Typ, und dort bearbeitest, schaltest und löschst du sie. Sie starten sofort.

Gut zu wissen:

- Es wird nur IPv4 übernommen; IPv6-Zeilen im Profil werden ignoriert.
- Schlüssel und Passwörter speichert MPVPN verschlüsselt. In der Bearbeiten-Ansicht sind sie maskiert; „Schlüssel anzeigen“ blendet sie bei Bedarf ein (das wird im Protokoll vermerkt).
- OpenVPN unterstützt die gängigen Anbieterprofile: `tls-crypt`, `tls-crypt-v2`, `tls-auth`, AES-GCM, ChaCha20, ältere AES-CBC-Profile, UDP und TCP, bei TCP auch über einen HTTP- oder SOCKS5-Proxy. Profile mit Kompression oder statischem Schlüssel (`secret`) lehnt MPVPN mit einer Meldung ab, weil sie unsicher sind.

**IPsec/IKEv2:** Manche Anbieter geben kein WireGuard heraus, aber IPsec/IKEv2-Zugänge für Router – zum Beispiel AdGuard VPN (Konto → Router konfigurieren → Protokoll IPsec/IKEv2). Im Abschnitt **IPsec/IKEv2** trägst du ein:

| Feld | bei AdGuard |
|---|---|
| Server | „IP-Adresse“ |
| ID des Servers | „ID des externen Servers“ |
| Benutzername, Passwort | „Benutzername“, „Passwort“ |
| CA-Zertifikat | die Datei „Zertifikat“ (z. B. `comodo.crt`) |

Mit **Verbindung testen** prüfst du die Angaben, ohne etwas zu speichern: MPVPN verbindet einmal und zeigt die Tunnel-Adresse oder den Grund, warum es nicht geklappt hat (z. B. falsches Passwort, Zertifikat passt nicht zur Server-ID). Danach **Uplink hinzufügen**. IPsec läuft wie WireGuard und OpenVPN komplett in MPVPN, ohne Zusatzprogramme. Details: [docs/ipsec-ikev2.md](../ipsec-ikev2.md).

**Preshared Key erzeugen (WireGuard, AmneziaWG):** Für einen Uplink zu deinem **eigenen** WireGuard-Server setzt der Knopf unter dem Konfigurationsfeld einen zufälligen Preshared Key (256 Bit) in den Abschnitt `[Peer]` und zeigt die Zeile an, die du auch auf dem Server eintragen musst. Bei Anbietern gilt der Schlüssel aus deren Datei. Beim **Zugang für unterwegs** erzeugt MPVPN den Preshared Key je Gerät von selbst.

**Transport-Fallback (WireGuard, AmneziaWG):** Unter „Transport-Fallback“ trägst du optional einen Shadowsocks- und/oder SOCKS5-Server ein. Kommt per UDP kein Handshake zustande (z. B. WireGuard gesperrt), wechselt der Uplink nach „Wechsel nach“ (Standard 15 s) auf den nächsten Weg und prüft regelmäßig, ob UDP wieder geht. Details: [docs/transport-fallback.md](../transport-fallback.md).

**SOCKS5-Proxy:** Ein SOCKS5-Uplink schickt seine Verbindungen über einen Proxy. Mit **Über** einem Tunnel-Uplink erreicht MPVPN den Proxy durch diesen Tunnel – so nutzt du Mullvads Proxys: `10.64.0.1:1080` (Ausgang am selben Server) oder `<server>-wg-socks5-NNN.relays.mullvad.net:1080` (Ausgang an diesem Server, Multihop ohne zweiten Schlüssel). Bequemer: **Anbieter → Mullvad → SOCKS5-Ausgänge**. UDP läuft über den Proxy, wenn er es kann, sonst durch den Tunnel. Details: [docs/mullvad-spezifisch.md](../mullvad-spezifisch.md).

**AmneziaWG:** AmneziaWG ist WireGuard mit Tarnung gegen Sperren, die WireGuard am Paketmuster erkennen (DPI). Die Datei sieht aus wie eine WireGuard-Datei, im `[Interface]` stehen zusätzlich die Tarn-Werte des Servers: `Jc`, `Jmin`, `Jmax` (Junk-Pakete vor jedem Handshake), `S1`–`S4` (Auffüllung der Nachrichten), `H1`–`H4` (eigene Header, auch als Bereich `a-b`), `I1`–`I5` (Imitationspakete) und bei AmneziaWG 3 `HeaderProtectionKey`. Diese Werte müssen genau zum Server passen – übernimm am besten die Datei der Amnezia-App (Teilen → AmneziaWG-Format) oder deines Servers. Sind alle Werte 0, ist es normales WireGuard. Unterstützt werden AmneziaWG 1.0, 2.0 und 3; die 1.5-Werte `J1`–`J3` und `Itime` gibt es im aktuellen Protokoll nicht mehr, MPVPN übergeht sie mit einem Hinweis. Details: [docs/amneziawg.md](../amneziawg.md).

### 4.3 Uplinks verwalten

In der Tabelle unten stehen alle Uplinks mit Typ (WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG), Tunnel-IP, Gewicht, MTU und Status.

- **Gewicht (1–100):** Wie viel Verkehr ein Uplink im Verhältnis zu den anderen bekommt. Ein Uplink mit Gewicht 100 trägt etwa doppelt so viel wie einer mit 50.
- **Bearbeiten:** Name, Gewicht, MTU, Konfiguration und die Post-Quantum-Option ändern. Ein geänderter Tunnel wird erst ersetzt, wenn der neue steht; klappt der neue nicht, läuft der alte weiter und du bekommst eine Fehlermeldung.
- **Löschen:** entfernt den Uplink und seine Schlüssel.

**Post-Quantum – automatisch:** MPVPN nutzt Post-Quantum, wo der Server es anbietet, ohne dass du etwas einschalten musst:

- *OpenVPN* bietet immer zuerst den hybriden Schlüsseltausch X25519MLKEM768 an. Kann der Server ihn (OpenVPN mit OpenSSL ≥ 3.5, z. B. dein eigener Server), wird er genommen; sonst X25519. Das Abzeichen **PQ**/**kein PQ** im Dashboard zeigt, was ausgehandelt wurde.
- *IPsec/IKEv2* bietet zusätzlich zu X25519 einen ML-KEM-Schlüsseltausch an (ML-KEM-768, RFC 9370). Kann der Server ihn (z. B. strongSwan ab 6.0 auf deinem eigenen Server), wird die IKE-SA hybrid; sonst bleibt sie klassisch. Abzeichen wie bei OpenVPN (Tooltip z. B. `x25519+mlkem768`). Pro Uplink abschaltbar mit `PQ = off` im Profil – [ipsec-ikev2.md](../ipsec-ikev2.md#post-quantum-hybrider-schlüsseltausch).
- *WireGuard*: Uplinks zu **Mullvad** werden erkannt (Tunneladresse 10.64.0.0/10 bzw. DNS 10.64.0.1), MPVPN handelt den zusätzlichen Schlüssel (ML-KEM-1024) von selbst aus. Der Uplink wartet darauf bis zu 30 Sekunden; klappt es bis dahin nicht, läuft er klassisch und verhandelt im Hintergrund weiter. Andere Anbieter bieten das derzeit nicht an – dort bleibt WireGuard klassisch und es wird nichts angefragt.
- Abschalten: Einstellungen → Routing → „Post-Quantum automatisch (WireGuard)“ bzw. `mpvpn-pro -set pq_auto=no` (gilt nach einem Dienst-Neustart).

**Post-Quantum erzwingen:** Mit diesem Schalter nutzt MPVPN einen Uplink nur, wenn die Verbindung quantensicher ist – nie klassisch.

- *OpenVPN:* nur Verbindungen mit hybridem Schlüsselaustausch (X25519MLKEM768). Bietet der Server das nicht an, kommt keine Verbindung zustande.
- *IPsec/IKEv2:* nur mit hybrider IKE-SA (X25519 + ML-KEM); entspricht `PQ = require` im Profil. Ohne ML-KEM beim Server keine Verbindung (Fehlermeldung nennt den Grund).
- *WireGuard:* ein zusätzlicher Schlüssel per ML-KEM-1024 über den Dienst des Servers – derzeit nur bei **Mullvad**. Ohne erfolgreiche Aushandlung wird der Uplink nicht benutzt.

### Von unterwegs aufs Webinterface (Fernzugang)

Einstellungen → **Fernzugang**: Management-WireGuard einschalten, öffentlichen Namen eintragen, am Router den UDP-Port (51830) an die Box weiterleiten, dann „Gerät anlegen“ – QR-Code mit der WireGuard-App auf dem Handy scannen bzw. die Datei auf dem Mac importieren. Mit aktivem Tunnel erreichst du das Webinterface unter `https://10.255.77.1:8443/`. Anleitung: [docs/management-wireguard.md](../management-wireguard.md).

Unterwegs über die Box ins Internet: Einstellungen → **Fernzugang** → **Zugang für unterwegs** einschalten, UDP 51831 am Router weiterleiten, „Gerät anlegen“ und den QR-Code mit der WireGuard-App scannen. Danach läuft der gesamte Verkehr des Handys über die MPVPN-Uplinks. Anleitung: [docs/roadwarrior.md](../roadwarrior.md).

### AdGuard VPN, NordWhisper und andere Anbieter-Apps

Manche Anbieter haben eigene Protokolle, die es nur in ihrer App gibt. MPVPN kann die offizielle Linux-App des Anbieters abgeschottet starten und deren Tunnel wie einen normalen Uplink nutzen: Verbindung → **Anbieter-Client**, Anbieter (AdGuard VPN, NordVPN, Surfshark) und Ort wählen, bei NordVPN das Access-Token, bei Surfshark die Dienst-Zugangsdaten eintragen, **Hinzufügen**. Die App lädt MPVPN dabei selbst herunter und prüft sie. AdGuard meldest du danach auf der **Übersicht** mit **Anmelden** an: Es erscheint ein Link, den du im Browser öffnest. Die Karte des Uplinks zeigt dann „verbunden“ und den Ausgang (IP und Ort). Mehr: [docs/fremd-client.md](../fremd-client.md).

### Unterwegs den ganzen Verkehr über MPVPN (Tailscale/Headscale)

Einstellungen → **Fernzugang** → „Exit-Node im Tailnet“: Headscale-URL (oder leer für Tailscale) eintragen, einschalten, Pre-Auth-Key speichern, die Box im Tailnet als Exit-Node freigeben. Dann in der Tailscale-App auf Handy oder Laptop die Box als Exit-Node wählen – alles läuft durch MPVPN und seine Uplinks. Umgekehrt kann die Box über einen Exit-Node deines Tailnets hinausgehen: Verbindung → **Tailscale / Headscale**. Anleitung: [docs/tailscale.md](../tailscale.md).

## 4a. Anbieter-Assistent

Im Menü **Anbieter** legst du Uplinks direkt beim VPN-Anbieter an – ohne Dateien herunterzuladen. Die Anbieter stehen untereinander; ein Klick klappt die Felder auf.

1. Anbieter aufklappen: NordVPN, Private Internet Access, Mullvad, IVPN, AzireVPN, AirVPN, Surfshark – oder einen der Import-Anbieter (Proton VPN, Windscribe, ExpressVPN, PureVPN).
2. **Zugang** eintragen und **Prüfen und speichern**:
   - NordVPN: Access-Token (Nord Account → NordVPN → „NordVPN manuell einrichten“ → Token generieren).
   - PIA, AzireVPN: Benutzername und Passwort.
   - AirVPN: den API-Schlüssel (Client Area → API, Zugriff aktivieren), optional ein Gerät aus Client Area → Geräte; WireGuard oder OpenVPN UDP/TCP.
   - Mullvad: die 16-stellige Kontonummer (abschaltbar unter Einstellungen → Routing → „Mullvad im Anbieter-Assistenten“ bzw. `mpvpn-pro -set mullvad_api=no`; dann Mullvad-Konfigurationen selbst erzeugen und unter **Verbindung** importieren). IVPN: die Konto-ID `i-XXXX-XXXX-XXXX`; die Uplinks bekommen einen Post-Quantum-Zusatzschlüssel (Badge „PQ“), Zugänge aus älteren Versionen dafür einmal neu speichern. MPVPN meldet dafür einen WireGuard-Schlüssel an (ein Gerät im Konto) und nutzt ihn für alle Uplinks.
   - Surfshark: hier gibt es drei eigene Abschnitte **WireGuard**, **OpenVPN** und **IPsec/IKEv2** zum Aufklappen, jeder mit seinen Feldern, seiner Server-Auswahl und seinen Uplinks. WireGuard braucht den Privatschlüssel (my.surfshark.com → VPN → Manuelle Einrichtung → Schlüsselpaar erzeugen), OpenVPN und IPsec die Dienst-Zugangsdaten von dort (nicht E-Mail/Passwort), IPsec optional das Zertifikat `surfshark_ikev2.crt`. Richte nur ein, was du brauchst; leere Passwortfelder behalten den gespeicherten Wert.
   MPVPN prüft den Zugang (soweit der Anbieter das erlaubt) und speichert ihn verschlüsselt.
3. **Land**, **Stadt** und – bei NordVPN und Surfshark – das **Protokoll** wählen (WireGuard, OpenVPN UDP/TCP, bei Surfshark auch IPsec/IKEv2). Die Serverliste zeigt die Auslastung, wo der Anbieter sie liefert. Server anhaken oder nur die Anzahl setzen (dann die am wenigsten ausgelasteten).
4. **Uplinks anlegen** – sie sind sofort aktiv. In der Tabelle darunter steht bei OpenVPN/IPsec-Uplinks das Protokoll.

**Mullvad extra:** Unter **Multihop-Eingang** wählst du optional Land oder Stadt, über die der Tunnel hineingeht – heraus kommt er am gewählten Server (derselbe Schlüssel). Unter **SOCKS5-Ausgänge** legst du Ausgänge an anderen Mullvad-Servern durch einen bestehenden Mullvad-Uplink an. Details: [docs/mullvad-spezifisch.md](../mullvad-spezifisch.md).

PIA-Uplinks erneuert MPVPN selbst (Standard alle 12 Stunden und sofort, wenn einer ausfällt); das Intervall stellst du in der Tabelle unten ein.

**Zertifikate für IPsec/IKEv2:** Wo IKEv2 eingerichtet wird, kannst du das Zertifikat des Anbieters als Datei laden (`.crt`, `.cer`, `.der`, `.pem`) – im Surfshark-Abschnitt über „Datei laden“, beim Import einfach zusammen mit den Profilen auswählen.

**Import-Anbieter:** Proton VPN, Windscribe, ExpressVPN und PureVPN geben Konfigurationen nur im Kundenkonto heraus. Der Abschnitt zeigt die Schritte und den Link dorthin; die heruntergeladenen Dateien legst du ab, bei OpenVPN-Dateien mit Benutzername und Passwort, und klickst **Importieren**. ExpressVPN bietet nur OpenVPN (Lightway gibt es nur in der App); PureVPN-WireGuard-Dateien laufen nach der dort gewählten Zeit ab. Details: [docs/anbieter-assistent.md](../anbieter-assistent.md).

## 5. Regeln

![Regeln](bilder/04-rules.png)

Eine Regel schickt Verbindungen zu einer Domain oder IP über einen bestimmten Uplink. **Regeln haben Vorrang vor Split DNS.**

1. **Client (Quelle):** optional – nur Verbindungen dieser Geräte, als Adresse oder Netz (zum Beispiel `192.168.178.40` für den Fernseher oder `10.10.0.0/24` für ein ganzes VLAN). Leer = alle Geräte.
1. **Domain:** zum Beispiel `*.netflix.com` (der Stern steht für beliebige Subdomains). Leer lassen, wenn die Regel nach IP gehen soll.
2. **Dst IP / CIDR:** eine Zieladresse oder ein Netz, zum Beispiel `8.8.8.0/24`.
3. **Port:** nur Verbindungen zu diesem Port; `0` heißt alle.
4. **Uplink:** der gewünschte Uplink – oder **Direkt (WAN, ohne VPN)**, wenn das Ziel bewusst am VPN vorbei soll (zum Beispiel deine Bank, die VPN-Adressen sperrt).
5. **Prio:** `0` ist die höchste Priorität; bei mehreren passenden Regeln gewinnt die niedrigste Zahl.

Ist der gewählte Uplink gerade ausgefallen, nimmt MPVPN den nächsten gesunden – außer bei „Direkt“: Diese Verbindungen gehen nie stattdessen durch einen Tunnel.

> **Wichtig:** Domain-Regeln greifen nur, wenn deine Geräte MPVPN als DNS-Server benutzen. Das ist automatisch so, wenn MPVPN das Netz per DHCP verwaltet (Kapitel 7) oder als Gateway mit DNS-Umleitung läuft.

## 6. Split DNS

![Split DNS](bilder/05-lists.png)

Split DNS ist die bequeme Form von Regeln für ganze Dienstgruppen. Statt jede Domain einzeln einzutragen, wählst du eine **Vorlage**: Streaming Deutschland, Streaming USA, Banking & Bezahlen, KI-Assistenten, Gaming, Mail & Cloud und weitere.

1. Vorlage anklicken (oder **Leere Liste**, um selbst zusammenzustellen).
2. **Name** vergeben und das **Ziel** wählen – einen Uplink oder „Direkt“.
3. **Liste anlegen.**

Eine angelegte Liste klappst du auf, um sie anzupassen:

- **Dienste** entfernen oder über **+ Dienst aus Vorlagen…** ergänzen.
- **Eigene Domains** hinzufügen.
- **Umleitungen:** einzelne Dienste oder Domains der Liste über einen anderen Uplink schicken als den Rest (zum Beispiel alle Streamingdienste über Frankfurt, aber BBC iPlayer über einen britischen Uplink).
- **IP-Bereiche** (eine pro Zeile) für Dienste, die feste Adressen benutzen.

Die Vorlagen pflegt das MPVPN-Projekt zentral; MPVPN holt einmal täglich neue Fassungen (oder sofort mit **Vorlagen aktualisieren**). Listen, die einer Vorlage folgen, bekommen neue Dienste und Domains automatisch. Ohne Internet nutzt MPVPN die zuletzt geladene oder die eingebaute Fassung.

### 6.0 Leak-Test

Der Menüpunkt **Leak-Test** prüft auf Knopfdruck, ob wirklich der gesamte Verkehr durch einen Tunnel geht: Er ermittelt die WAN-IP und die Austritts-IP jedes Uplinks; keine darf der WAN-IP entsprechen. Dazu Kill-Switch und Tunnel-DNS. Das Ergebnis bleibt stehen, bis du den Test erneut startest.

Drei mögliche Ergebnisse je Uplink:
- **OK** (grün): Austritts-IP ermittelt und nicht die WAN-IP.
- **Leak** (rot): Austritts-IP gleich der WAN-IP – der Verkehr geht nicht durch den Tunnel.
- **unbestimmt** (gelb): Kein IP-Dienst hat geantwortet. Das passiert bei VPN-Anbietern, deren Austritts-IP sich sehr viele Nutzer teilen (z. B. AdGuard): Die Dienste begrenzen dann die Anfragen pro IP (HTTP 429). MPVPN fragt nacheinander ipinfo.io, ipapi.co, ifconfig.co und zuletzt reine IP-Dienste (ipify, my-ip.io). „unbestimmt“ ist **kein** Hinweis auf ein Leck – die Anfrage ging durch den Tunnel. Später erneut testen.

Tipp zum Nachprüfen: Ein Mitschnitt auf dem WAN-Port 53 kann OpenVPN- oder WireGuard-Verkehr zeigen, wenn ein Anbieter-Server auf Port 53 lauscht (z. B. NordVPN `…:53`). Das ist verschlüsselter Tunnelverkehr, kein DNS.

**IPv6 am Tunnel vorbei:** MPVPN tunnelt nur IPv4. Verteilt dein Router (z. B. eine FRITZ!Box) IPv6, gehen Geräte im selben Netz damit direkt ins Internet, und MPVPN kann das nicht verhindern. Es hört deshalb mit und warnt hier und auf dem Dashboard. **Jetzt prüfen** fragt die Router sofort. Abhilfe: IPv6 im Router ausschalten oder die Geräte in ein VLAN hinter MPVPN legen. Betrifft es dich nicht (z. B. ein Netz ohne Geräte), blende die Warnung für diesen Router aus.

**Leak-Test pro Gerät:** Öffne `https://IP-DER-BOX:8443/leaktest` auf dem Handy, Fernseher oder PC, den du prüfen willst, und tippe auf **Test starten**. Eine Anmeldung ist nicht nötig. Der Test zeigt für diesen Browser:
- **IPv6:** Kommt das Gerät über IPv6 direkt ins Internet?
- **DNS:** Fragt es MPVPN oder jemand anderen (Router, „sicheres DNS“ im Browser)?
- **WebRTC:** Welche Adresse erfahren Webseiten – die des VPN oder deine echte?

Die letzten Ergebnisse stehen im Menüpunkt **Leak-Test** (nur im Arbeitsspeicher, bei „No-Log“ gar nicht). Beides gibt es auf der RAM-Disk noch nicht. Einzelheiten: [docs/leak-schutz.md](../leak-schutz.md).

### 6.1 Obfuscation

Der Menüpunkt **Obfuscation** tarnt WireGuard-Uplinks als gewöhnlichen HTTPS-Verkehr (WebSocket oder TLS auf Port 443) – für Netze, die VPN blockieren oder erkennen. Dafür brauchst du einen eigenen Relay-Server, z. B. einen VPS mit MPVPN.

- **Uplinks tarnen:** Bei jedem WireGuard-Uplink **Tarnen …** klicken, Relay-URL (`wss://relay.example.com/geheimer-pfad` oder `tls://relay.example.com:443`), Token und Modus eintragen. **auto** nutzt normales UDP und schaltet nur um, wenn UDP blockiert ist; **always** geht immer über HTTPS. Gilt sofort; die Spalte „Transport“ zeigt UDP oder HTTPS. **Tarnung entfernen** schaltet zurück.
- **Relay-Server:** Nur auf der Box, die selbst das Relay ist (der VPS). Lauschen (`:443`), Ziel (der WireGuard-Port), geheimer Pfad, optional Domain für ein Let’s-Encrypt-Zertifikat und eine Tarn-Webseite. Wird nach einem Neustart des Dienstes aktiv.
- OpenVPN-Uplinks haben eigene TCP-/Proxy-Optionen im Profil; auch das RAM-Disk-Image enthält die Obfuscation.

- **Client-Abschnitt (Mac/Laptop):** Auf dem Relay-Server den öffentlichen Namen eintragen und „Abschnitt anzeigen“ – den `[Obfuscation]`-Abschnitt an die WireGuard-Datei des Macs hängen und dort `mpvpn-obfs -conf mac.conf` starten. Anleitung: [docs/obfuscation-mac.md](../obfuscation-mac.md).

Dieselben Einstellungen gehen auch in Dateien: Abschnitt `[Obfuscation]` im WireGuard-Profil und `obfuscation:` in der Konfiguration.

### 6.2 Rotation

Der Menüpunkt **Rotation** wechselt regelmäßig, über welche VPN-Verbindungen die Box nach außen geht – damit ein Beobachter nicht dauerhaft dieselben Server sieht.

- **Pool und Anzahl:** Häkchen bei den Uplinks, die wechseln dürfen (nach Anbietern gruppiert, Häkchen auch für die ganze Gruppe), und wie viele davon gleichzeitig aktiv sind – die übrigen *ruhen* bis zum nächsten Wechsel. **0 = alle aktiv lassen**, nur die Server wechseln (Multipath bleibt). Nicht angehakte Uplinks bleiben unverändert.
- **Wechseln nach:** einzelnen Uplinks oder ganzen Anbietern (alle Uplinks eines Anbieters gemeinsam).
- **Betrieb:** *von Hand* (Knopf **Jetzt rotieren**) oder *automatisch* im gewählten Abstand (z. B. `6h`, mit etwas Zufall). Reihenfolge zufällig oder der Reihe nach.
- **Alternative Server:** Bei WireGuard-Uplinks weitere Server desselben Anbieters eintragen (eine Zeile: öffentlicher Schlüssel, Adresse:Port). Mit „Server mitwechseln“ nutzt jede Rotation den nächsten.
- Der **Verlauf** zeigt die letzten Wechsel. Alles gilt sofort; der Kill-Switch bleibt beim Wechsel zu.

Von der Shell: `mpvpn-pro -rotate`, Einstellungen mit `-set rotation=…`, Server mit `-rotation-servers NAME < datei`; Details in [docs/rotation.md](../rotation.md).

## 6a. Werbeblocker

Der Werbeblocker sperrt Werbung, Tracker und Schadsoftware für alle Geräte im Netz, ohne dass du auf ihnen etwas installierst. Nach der Installation ist er aus: Menü **Werbeblocker** öffnen und den Haken setzen.

- **Statistik:** wie viel wann gesperrt wurde, die häufigsten Namen, welches Gerät und welche Liste. Ein Klick auf ein Gerät zeigt nur dessen gesperrte Namen. Die Zahlen stehen nur im Arbeitsspeicher.
- **Blocklisten:** eine Vorauswahl von „Light“ bis „Pro++“ zum Anhaken; „Normal“ ist voreingestellt und reicht meistens. Mit **Eigene Liste hinzufügen** gibst du eine https-Adresse an oder fügst Domains als Text ein.
- **Geräte, Subnetze und VLANs:** eigene Listen für einzelne Geräte oder Netze, zum Beispiel strengere für das Tablet der Kinder und gar keine im Gäste-VLAN. Der genaueste Eintrag gilt.
- **Ausnahmen und eigene Sperren:** Domains, die nie oder immer gesperrt werden.

**Eine Seite geht nicht mehr?** Unter **Zuletzt gesperrt** nachsehen und **Erlauben** anklicken, oder den Blocker für 5 Minuten pausieren und vergleichen.

Werbung vom selben Server wie der Inhalt, etwa bei YouTube, lässt sich so nicht sperren. Mehr dazu: [docs/dns-sinkhole.md](../dns-sinkhole.md).

## 7. DHCP

![DHCP](bilder/06-dhcp.png)

MPVPN kann die Adressen in deinem Netz selbst vergeben. Jedes Gerät bekommt dann automatisch MPVPN als Gateway und DNS-Server – kein Gerät muss mehr von Hand umgestellt werden.

> **Es darf nur einen DHCP-Server im Netz geben.** Schalte den deines Routers ab, **bevor** du den von MPVPN einschaltest. Bei einer FRITZ!Box: Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv4-Einstellungen → „DHCP-Server aktivieren“ aus. MPVPN warnt dich, wenn es einen zweiten DHCP-Server findet; mit „Netz nach DHCP-Servern durchsuchen“ prüfst du das jederzeit.

- **Einstellungen:** LAN-Schnittstelle, Adressbereich, Lease-Dauer, lokale Domain (zum Beispiel `lan`), optional eigene DNS-/NTP-Server und zusätzliche Routen. Gateway und DNS sind standardmäßig MPVPN selbst.
- **Vergebene Adressen:** live aktualisiert. Mit **fest machen** bekommt ein Gerät immer dieselbe Adresse, **freigeben** gibt eine Adresse zurück.
- **Feste Zuweisungen:** MAC-Adresse → IP und Name. Der Name ist im Netz auflösbar, zum Beispiel `nas.lan`.

## 7a. Netzwerk: Geräte und VLANs

Das Menü **Netzwerk** zeigt alle Geräte in deinem Netz und verwaltet die VLANs.

### Geräte

Als **Karte**, als **Tabelle** oder als **Gateways**: Die Stern-Ansicht zeigt MPVPN und deinen Router als Mittelpunkte; jedes Gerät hängt an dem, den es als Gateway benutzt. Geräte am Router gehen **am VPN vorbei** – dort lohnt es sich, Gateway/DNS auf MPVPN umzustellen (oder den DHCP von MPVPN zu nutzen). MPVPN erkennt den Gateway am Verkehr durch die Tunnel und mit einem Ping-Test; Geräte, die Pings blocken, stehen unter „unbekannt“.

Ansicht **Karte** (MPVPN → deine Netze → die Geräte darin) oder als **Tabelle**. Grün umrandet = gerade online, blass = offline (nur mit Verlauf). Dein eigenes Gerät ist hervorgehoben. Ein Klick auf ein Gerät zeigt Details: Name, IP, MAC, Hersteller, Gerätetyp, angebotene Dienste (zum Beispiel AirPlay, Drucker), woher MPVPN es kennt und – mit Verlauf – wann es zuerst und zuletzt da war und über welche Uplinks seine Verbindungen liefen. Mit dem **Filter** suchst du nach Name, IP, MAC oder Hersteller; **Jetzt suchen** startet sofort einen Scan.

MPVPN findet Geräte über die Nachbartabelle der Box, die DHCP-Leases, einen kurzen Scan alle fünf Minuten und die Namen, die Geräte selbst nennen (Bonjour/mDNS, Windows-Namen). Der Hersteller kommt aus dem Anfang der MAC-Adresse; Handys mit „privater WLAN-Adresse“ sind als **zufällige MAC** markiert.

**Datenschutz – drei Schalter oben auf der Seite:**

- **Erkennung** aus: MPVPN sucht keine Geräte und zeigt keine an.
- **Aktiver Scan** aus: nur, was die Box ohnehin sieht; keine Pakete an andere Geräte.
- **Verlauf** aus: nur Geräte, die gerade da sind – keine Zeitstempel, keine Offline-Geräte, keine Zähler. Im No-Log-Modus ist der Verlauf immer aus.

**Verlauf löschen** entfernt Offline-Geräte und Zähler sofort. Alles liegt nur im Arbeitsspeicher und ist nach einem Neustart weg.

**Ein Gerät immer über einen bestimmten Uplink:** Gerät anklicken → **Uplink für dieses Gerät** wählen, zum Beispiel den Fernseher immer über den Uplink in Deutschland. MPVPN legt dafür eine Regel an (siehe Tab **Regeln**); „automatisch“ nimmt sie wieder weg. Regeln für bestimmte Seiten (etwa die Bank direkt) gelten weiterhin vorrangig. Die Regel hängt an der IP-Adresse – gib dem Gerät im Tab **DHCP** eine feste Adresse, sonst warnt die Seite.

**Neue Geräte melden:** Schalter **Neue Geräte melden** einschalten (geht nur mit Verlauf). Alle Geräte, die in dem Moment da sind, gelten als bekannt. Kommt danach ein fremdes Gerät ins Netz, erscheint oben ein gelber Kasten, am Menüpunkt **Netzwerk** eine Zahl und auf der Übersicht ein Hinweis. Mit **bekannt** bestätigst du ein Gerät. Wer die Meldung aufs Handy möchte, trägt eine **Push-URL** ein, zum Beispiel ein eigenes Thema bei ntfy (`https://ntfy.sh/ein-langes-zufaelliges-thema`) und abonniert es in der ntfy-App. Die Nachricht geht durch das VPN. Gespeichert wird dafür nur die Liste der bekannten MAC-Adressen.

### VLANs

Mit VLANs teilst du dein Netz auf, zum Beispiel: VLAN 10 für Kameras und Smart Home (nur über NordVPN, vom übrigen Netz getrennt), VLAN 20 fürs Büro (über Mullvad, nur von hier aus darf jemand ins Webinterface). Dafür brauchst du einen Switch (oder Access Point) mit VLAN-Unterstützung: Der Port zur MPVPN-Box führt alle VLANs **getaggt**, die Geräte-Ports gehören **untagged** zu ihrem VLAN.

**+ VLAN** öffnet das Formular:

- **VLAN-ID** wie am Switch, **Name**, **Schnittstelle** (die Netzwerkkarte mit dem Trunk; Standard passt meistens).
- **Adresse von MPVPN im VLAN**, zum Beispiel `10.10.0.1/24` – wird beim Eintippen der ID vorgeschlagen. Das ist Gateway und DNS-Server der Geräte im VLAN.
- **Uplinks dieses VLANs:** anhaken, worüber das VLAN ins Internet geht. Nichts angehakt = alle Uplinks. Fallen alle angehakten aus, ist das VLAN offline – außer du erlaubst **Ausweichen** auf andere Uplinks. Regeln und Split DNS gelten im VLAN nur mit Zielen unter diesen Uplinks.
- **Admin-VLAN:** Sobald ein VLAN Admin-VLAN ist, erreichst du das Webinterface **nur noch** von dort (und über den Fernzugang). MPVPN lässt das nur zu, wenn du gerade selbst aus diesem VLAN verbunden bist, und fragt nach dem Speichern nach: Bestätigst du nicht innerhalb von 90 Sekunden, wird die Änderung zurückgenommen.
- **Isolieren:** Geräte im VLAN kommen nur ins Internet (durch die Tunnel), nicht an andere Geräte im LAN oder in anderen VLANs und nicht an die Box selbst (außer DNS und DHCP). Gut für Gäste und Kameras.
- **DHCP-Server im VLAN:** vergibt Adressen im VLAN (Bereich wird vorgeschlagen, `.100`–`.199`).

Die Tabelle zeigt für jedes VLAN die Schnittstelle, ob sie aktiv ist, die Uplinks und den DHCP-Server mit der Zahl der vergebenen Adressen.

## 7b. Proxy

MPVPN hat einen eigenen Web-Proxy für die Geräte in deinen Netzen. Geräte, die MPVPN schon als Gateway benutzen, brauchen ihn nicht. Nützlich ist er für Geräte, deren Gateway noch der Router ist: Ihr Web-Verkehr läuft über den Proxy trotzdem durch die Tunnel.

1. Menü **Proxy** öffnen und **Web-Proxy** einschalten.
2. Unter **Einstellungen** die Netze wählen, die ihn benutzen dürfen.
3. Geräte einrichten: Unter **Adressen** steht je Netz der Proxy und die PAC-Adresse zum Eintragen.

**Per DHCP verteilen** gibt die Einstellung automatisch mit, wenn MPVPN der DHCP-Server ist. Geräte übernehmen sie nur, wenn bei ihnen die automatische Proxy-Suche eingeschaltet ist; Android unterstützt das nicht.

HTTPS-Seiten laufen als verschlüsselter Tunnel durch, MPVPN kann nicht hineinsehen. Der **Zwischenspeicher** wirkt deshalb nur bei HTTP. Er liegt im Arbeitsspeicher und ist im No-Log-Modus aus. Regeln, Split DNS und die Uplinks je VLAN gelten auch über den Proxy; Adressen im eigenen Netz sind darüber nicht erreichbar. Einzelheiten: [docs/proxy.md](../proxy.md).

## 7c. Zertifikate

Im Menü **Zertifikate** holt sich die Box echte Zertifikate von Let's Encrypt und erneuert sie von selbst. Damit verschwindet die Browser-Warnung beim Webinterface.

1. Du brauchst eine eigene Domain oder einen kostenlosen Namen, z. B. bei deSEC (`meinebox.dedyn.io`) oder DuckDNS.
2. Domain eintragen, bei **Prüfung** „per DNS“ lassen, DNS-Anbieter wählen und dessen API-Token einfügen.
3. **Webinterface** angehakt lassen und auf **Zertifikat ausstellen** klicken. Nach ein bis drei Minuten steht dort „gültig“.
4. Der Name muss im Heimnetz auf die LAN-Adresse der Box zeigen. Danach das Webinterface über den Namen öffnen, z. B. `https://meinebox.dedyn.io:8443`. Über die IP-Adresse warnt der Browser weiterhin.

Schlägt etwas fehl, steht der Grund beim Zertifikat, und die Box versucht es später noch einmal. Mit **Nur testen** kannst du die Einrichtung ausprobieren. Einzelheiten: [docs/zertifikate.md](../zertifikate.md).

## 7d. Telegram

Im Menü **Telegram** betreibst du einen eigenen Telegram-Proxy. Er erreicht nur Telegram und geht immer durch deine VPN-Tunnel. Ab Werk ist er aus.

| Betriebsart | Für wen |
|---|---|
| **Nur über VPN** | deine eigenen Geräte mit WireGuard-Profil dieser Box. Aus dem Internet ist nichts sichtbar. |
| **Von außen** | Personen ohne VPN-App, mit einem persönlichen Link. Nötig sind eine eigene Domain und der HTTP/3-Zugang auf Port 443. |
| **Beides** | beide Wege zugleich |

**Nur über VPN:** WireGuard auf dem Gerät verbinden, dann den QR-Code unter **Proxy in Telegram eintragen** scannen. Unter **Gerät nur für Telegram** bekommst du ein Profil, durch das nur Telegram läuft.

**Von außen:** Unter **Zugänge** einen Namen eintragen, auf Wunsch eine Gültigkeit wählen und **Zugang erstellen**. Link und QR-Code erscheinen nur einmal. **Sperren** beendet den Zugang dieser Person sofort, alle anderen bleiben verbunden.

**Tunnel:** Für jeden Weg wählst du die Tunnel getrennt. Ohne Auswahl benutzt er alle. Fallen die gewählten aus, hält der Proxy an, außer du erlaubst andere VPN-Tunnel. Direkt ins Internet geht er nie.

Anrufe laufen über Telegram-Proxys nicht verlässlich. Dafür das normale WireGuard-Profil benutzen. Einzelheiten: [docs/telegram-proxy.md](../telegram-proxy.md).

## 8. Backup

![Backup](bilder/07-backup.png)

Ein Backup enthält alles, was im Webinterface eingestellt ist: Uplinks samt Schlüsseln, Regeln, Split-DNS-Listen, DHCP, Einstellungen und die Konfigurationsdatei. Das Admin-Passwort ist **nicht** enthalten. Jedes Backup ist verschlüsselt (age-Format).

**Backup erstellen** – wähle, womit es verschlüsselt wird:

- **Passphrase:** mindestens 12 Zeichen; „Sichere Passphrase erzeugen“ schlägt eine vor. Ohne die Passphrase lässt sich das Backup nicht öffnen – notiere sie sofort.
- **Öffentlicher Schlüssel:** „Schlüsselpaar erzeugen“ legt ein quantensicheres Schlüsselpaar an. Den privaten Schlüssel siehst du **nur jetzt**; speichere ihn offline (Passwortmanager, USB-Stick). Auf der Box bleibt nichts, womit man das Backup öffnen könnte.

Dann **Backup herunterladen** oder **Auf dem Gateway speichern**.

**Automatische Backups** (täglich oder wöchentlich, die letzten *n* werden aufbewahrt) funktionieren nur mit öffentlichen Schlüsseln – aus demselben Grund.

**Wiederherstellen:** Backup-Datei wählen (bei Schlüssel-Backups dazu den privaten Schlüssel), **Backup prüfen**. MPVPN zeigt, was enthalten ist, und ändert erst etwas, wenn du **Jetzt wiederherstellen** bestätigst. Das ersetzt Uplinks, Regeln, Listen, feste DHCP-Zuweisungen und Einstellungen; Admin-Passwort und Zwei-Faktor-Anmeldung bleiben die der Box. Erstellen und Wiederherstellen fragen zur Sicherheit noch einmal nach dem Admin-Passwort.

## 9. Einstellungen

![Einstellungen](bilder/08-settings.png)

Die Einstellungen sind nach Themen in aufklappbare Gruppen geteilt: Routing & Strategie, DNS, Datenschutz, Zugang, Sicherheit (Passwort & 2FA), Updates, Notfall (Totmannschalter & Paranoid-Modus) und Protokoll. Ein Klick auf die Überschrift klappt eine Gruppe auf oder zu; der Browser merkt sich, welche offen sind. **Speichern** übernimmt alle Felder der oberen vier Gruppen; die Karten darunter haben eigene Knöpfe.

### 9.1 Verkehr verteilen

**Strategie** – wie MPVPN neue Verbindungen auf die gesunden Uplinks verteilt. Der kleine **i**-Knopf neben dem Feld blendet dieselbe Erklärung direkt im Webinterface ein:

| Strategie | Verhalten | Gut für |
|---|---|---|
| `sticky` | Jedes Gerät bleibt fest auf einem Uplink; fällt er aus, wandern nur dessen Geräte um und kommen danach zurück | Dienste, die eine gleichbleibende IP erwarten (Banking, Logins) |
| `wrr` | reihum, nach Gewicht | gleichmäßige Verteilung |
| `leastconn` | Uplink mit den wenigsten aktiven Verbindungen (im Verhältnis zum Gewicht) | viele gleichzeitige Verbindungen |
| `lowest-rtt` | Uplink mit der kürzesten Antwortzeit | Gaming, Videokonferenzen |
| `failover` | immer der erste gesunde Uplink, die anderen nur als Reserve | ein Haupt- und Ersatzanbieter |
| `bandwidth` | Uplink mit der geringsten Auslastung | große Downloads |

**Health-Probe** und **Health-Intervall:** woran und wie oft MPVPN prüft, ob ein Uplink funktioniert (Standard: `1.1.1.1:443` alle 5 Sekunden).

### 9.2 DNS

- **DNS Tunnel:** der Resolver, den MPVPN über die Tunnel fragt, wenn der Anbieter keinen eigenen mitliefert.
- **DNS für Direkt (WAN):** nur für Domains, die du auf „Direkt“ gelegt hast. Die Vorlagen (Quad9, Cloudflare, Mullvad, dns0.eu) verschlüsseln diese Anfragen per DoT/DoH.

Felder mit „(nach Neustart)“ wirken erst beim nächsten Start von MPVPN.

### 9.3 Spuren & Speicher

- **No-Log-Modus:** keine Top-Domains-Statistik, keine anfragebezogenen Protokollzeilen.
- **Top-Domains zählen:** die Statistik auf dem Dashboard an oder aus.

### 9.4 Zugriff: Webinterface & SSH

Adresse des Webinterfaces, SSH-Port, Anmeldung per Passwort oder nur per Schlüssel, öffentliche SSH-Schlüssel. Weil du dich mit diesen Einstellungen aussperren könntest, gilt eine **Rückfall-Frist**: Nach dem Speichern erscheint „Änderung übernommen – bitte bestätigen, sonst wird nach 90 Sekunden wieder zurückgesetzt“. Erreichst du das Webinterface unter der neuen Einstellung, klickst du **Beibehalten**. Klickst du nicht, nimmt MPVPN die Änderung von selbst zurück.

### 9.5 Admin-Passwort und Zwei-Faktor-Anmeldung

![Zwei-Faktor-Anmeldung](bilder/12-zwei-faktor.png)

- **Admin-Passwort ändern:** aktuelles und neues Passwort. Alle anderen angemeldeten Sitzungen werden danach abgemeldet.
- **Authenticator-App (TOTP) → Einrichten:** QR-Code mit der App scannen (zum Beispiel Aegis, 2FAS, Google Authenticator), dann einen Code zur Bestätigung eingeben. Erst nach der Bestätigung ist die Zwei-Faktor-Anmeldung aktiv.
- **Sicherheitsschlüssel → Schlüssel hinzufügen:** YubiKey, Passkey im Handy oder Rechner. Funktioniert nur, wenn du das Webinterface über einen Hostnamen (nicht nur eine IP) und HTTPS aufrufst.
- **Entfernen** eines zweiten Faktors fragt noch einmal nach dem Admin-Passwort. Ein Code der App gilt nur einmal.

### 9.6 Protokoll (RAM)

**Laden** zeigt die letzten Protokollzeilen von MPVPN. Sie liegen nur im Arbeitsspeicher und sind nach einem Neustart weg. Der Reiter **Protokoll** oben in der Navigation zeigt dagegen, was im Webinterface geändert wurde (wer, wann, was) – ebenfalls nur im Arbeitsspeicher, die letzten 500 Einträge.

### 9.7 Updates

Die Karte zeigt die installierte und die neueste Version, wann zuletzt geprüft wurde, wie installiert wird und die Liste der Änderungen.

- **Jetzt prüfen** fragt sofort nach; sonst prüft MPVPN alle sechs Stunden von selbst.
- **Jetzt installieren** – zweimal klicken (der erste Klick fragt nach). Die Karte zeigt den Fortschritt: herunterladen, Signatur und Prüfsumme prüfen, installieren. Auf einer normalen Installation startet MPVPN danach neu; das Webinterface ist nach wenigen Sekunden wieder da. Auf der RAM-Disk-Box wird das neue Image auf den Boot-Stick geschrieben und ist **nach dem nächsten Neustart** aktiv.
- **Nach Updates suchen** / **Automatisch installieren**: an oder aus, mit **Übernehmen** sofort gültig. Automatisch heißt: neue Versionen werden ohne Rückfrage eingespielt (die RAM-Disk-Box startet dafür nicht von selbst neu).
- Steht dort „nur Hinweis“, kann die Box sich nicht selbst aktualisieren (z. B. Start von CD oder über das Netz) – der Grund steht daneben.

MPVPN lädt Updates aus den öffentlichen, signierten Releases des Projekts (GitHub) – ohne Konto und ohne Geräte-ID. Jede Datei ist signiert; was nicht passt, wird nicht installiert.

#### Betriebssystem

Die Karte **Betriebssystem** darunter kümmert sich um die Pakete des Systems, auf dem MPVPN läuft (Kernel, OpenSSL, SSH …).

- **Jetzt prüfen** / **Jetzt einspielen** (zweimal klicken). Die Liste zeigt jedes Paket mit alter und neuer Version, bei Debian, Ubuntu und AlmaLinux auch, was ein Sicherheitsupdate ist.
- **Zeitplan**: aus, nur melden (Standard, prüft täglich) oder automatisch einspielen – täglich, an Wochentagen oder an Monatstagen, zu einer Uhrzeit. **Neustart danach** steht auf „nie“; „wenn nötig“ startet die Box nach dem Update neu, falls Kernel oder Bibliotheken das verlangen.
- **Einmalig planen**: ein Termin für genau einen Lauf, auch wenn der Zeitplan aus ist.
- **Neustart nötig** erscheint, wenn noch alte Programmteile im Speicher laufen. Erst nach dem Neustart wirkt das Update ganz.
- Alle Zeiten gelten nach der **Uhr der Box** (steht in der Karte).
- RAM-Disk-Box: Das System gehört zum MPVPN-Image. Es wird mit MPVPN-Updates erneuert, einen Zeitplan gibt es dort nicht.

## 10. Notfall

![Notfall](bilder/11-notfall.png)

Die Notfall-Karte steht **oben im Dashboard**: der Panik-Knopf und darunter der Stand des Totmannschalters und des Paranoid-Modus. Zusätzlich gibt es auf jeder Seite oben rechts neben „Abmelden“ den roten **P**-Knopf: Er öffnet ein Fenster, das erklärt, was passiert, und erst nach **Ja, jetzt kappen** auslöst (Abbrechen oder Esc schließt es). Totmannschalter und Paranoid-Modus stellst du unter Einstellungen → Notfall ein.

### 10.1 Panik-Knopf

**Panik: Verkehr sofort kappen** (Dashboard) trennt alle Uplinks und schließt den Kill-Switch hart. Danach geht kein Byte mehr ins Internet – auch nicht am VPN vorbei. Der erste Klick schaltet den Knopf scharf, ein zweiter Klick innerhalb von fünf Sekunden löst aus.

- Das Webinterface bleibt aus dem lokalen Netz erreichbar, das Dashboard zeigt „panic“.
- Auch Einstellungen speichern baut keine Tunnel wieder auf.
- **Zurück zum Normalbetrieb:** MPVPN neu starten (oder die Box neu booten).
- Auf der RAM-Disk-Box löscht der Knopf zusätzlich alle Schlüssel aus dem Arbeitsspeicher und schaltet das Gerät aus (Kapitel 11.4).

### 10.2 Totmannschalter

Ein „Totmannschalter“ löst aus, wenn sich niemand mehr meldet. Hier: Hat X Tage lang niemand **eingecheckt**, löst MPVPN den Notfall selbst aus – genau wie der Panik-Knopf. Gedacht für den Fall, dass du nicht mehr an die Box kommst, etwa weil sie entwendet oder beschlagnahmt wurde.

- **Einschalten:** Einstellungen → Totmannschalter, Anzahl Tage eintragen, **Übernehmen**. Gilt sofort; die Frist beginnt in diesem Moment. **0** schaltet ihn aus.
- **Einchecken:** im Dashboard steht „Totmannschalter: löst aus in 6 T 23 h (am …)“ mit dem Knopf **Einchecken**. Ein Klick setzt die Frist zurück. Auf der Konsole geht es mit `mpvpn-deadman --checkin`.
- Ein Neustart setzt die Frist **nicht** zurück. Vergisst du das Einchecken, sperrt MPVPN das Netz wie beim Panik-Knopf; nach dem Einchecken und einem Neustart läuft alles wieder.

### 10.3 Paranoid-Modus

Ein Totmannschalter mit kurzer Frist (Minuten bis Tage), den du **aus der Ferne** am Leben hältst. Ein Cronjob auf deinem Server oder Handy „klopft“ regelmäßig an: `mpvpn-pro -knock imaps://deine-box`. Für Beobachter ist das ein fehlgeschlagener Mail-Login oder eine DNS-Anfrage. Bleibt das Anklopfen aus, legt sich die Box still wie beim Panik-Knopf.

1. Einstellungen → **Paranoid-Modus** → **Neuen Schlüssel erzeugen**. Die Karte zeigt den Schlüssel und den passenden Befehl samt Cron-Zeile.
2. Frist (z. B. `6h`), Anlaufzeit nach Neustart und Protokolle wählen (Standard: IMAPS und Submission), am Router den Port an die Box weiterleiten.
3. Klopfen einmal testen, dann **An** und **Übernehmen**.

Im Dashboard steht in der Notfall-Karte, wann das nächste Lebenszeichen fällig ist und woher das letzte kam. Ausführlich: [docs/paranoid.md](../paranoid.md).

## 11. Die RAM-Disk-Box im Alltag

Die RAM-Disk-Box startet ein komplettes System in den Arbeitsspeicher und schreibt nichts auf eine Festplatte. Deine Einstellungen liegen verschlüsselt auf einem **USB-Schlüssel** (oder einer zweiten virtuellen Platte). Ohne den Schlüssel startet die Box „leer“.

### 11.1 Einschalten

1. USB-Schlüssel einstecken, Box einschalten.
2. Auf der Konsole fragt die Box nach der **Passphrase des USB-Schlüssels** und danach nach der **Master-Passphrase** deiner Einstellungen. Die Abfrage erscheint auf allen angeschlossenen Konsolen gleichzeitig; ohne Eingabe startet die Box nach zwei Minuten ohne Einstellungen.
3. Die Box kopiert die Einstellungen in den Arbeitsspeicher und schließt den Schlüssel sofort wieder.

Vorher prüft die Box, ob ihr Boot-Medium unverändert ist (signierte Prüfsummen von Kernel, Startdateien und Bootmenü). Auf der Konsole und im Dashboard steht dann **Image geprüft**. Meldet sie **Image verändert!**, gibt sie deinen USB-Schlüssel nicht frei und startet ohne Einstellungen – dann den Stick nicht weiter benutzen, sondern ein frisches Image vom Administrator holen.

### 11.2 Speichern: persistent oder flüchtig

Das Dashboard zeigt, ob Änderungen auf den Schlüssel gelangen:

- **persistent:** MPVPN speichert alle 15 Minuten, wenn sich etwas geändert hat, und beim Herunterfahren. Den Schlüssel öffnet es dafür nur für einen Augenblick.
- **flüchtig:** Änderungen gehen beim Neustart verloren. Der Grund steht daneben, zum Beispiel „kein USB-Schlüssel beim Start“ oder „Passphrase falsch“. War die Passphrase falsch, überschreibt die Box den Schlüssel nie – deine gespeicherten Einstellungen bleiben unangetastet.

Sofort speichern: auf der Konsole `mpvpn-vault-sync`.

### 11.3 Ausschalten

Normal herunterfahren (Netztaster kurz drücken oder `poweroff`): MPVPN speichert vorher. Einfach den Strom ziehen verliert die Änderungen seit dem letzten Speichern.

### 11.4 Notfallfunktionen der Box

Diese Funktionen richtet der Administrator ein; hier steht, was sie für dich bedeuten:

- **USB-Schlüssel abziehen:** Ist die Funktion aktiv, löscht die Box beim Abziehen des Schlüssels sofort alle Schlüssel und Einstellungen aus dem Arbeitsspeicher und schaltet sich aus. Der Schlüssel selbst bleibt unverändert – beim nächsten Start mit Schlüssel ist alles wieder da.
- **Duress-Passphrase:** Eine zweite Passphrase, die du unter Zwang statt der echten eingeben kannst. Die Box zeigt nichts Auffälliges an, öffnet die Einstellungen aber nicht, löscht alles aus dem Arbeitsspeicher und verhält sich danach wie eine Box ohne USB-Schlüssel.
- **Panik-Knopf und Totmannschalter** wirken wie in Kapitel 10, löschen auf der Box aber zusätzlich die Schlüssel aus dem Arbeitsspeicher und schalten aus.

## 12. Häufige Fragen

**Ein Uplink steht dauerhaft auf DOWN.**
Bei OpenVPN-Uplinks und Uplinks mit „Post-Quantum erzwingen“ steht die letzte Fehlermeldung auf der Karte im Dashboard; bei WireGuard findest du sie unter Einstellungen → Protokoll (RAM) → Laden. Häufige Ursachen: abgelaufene Zugangsdaten beim Anbieter, falsche Uhrzeit auf der Box, gesperrter oder abgeschalteter Server. Ein frisch heruntergeladenes Profil des Anbieters hilft oft (alten Uplink löschen, neues Profil importieren).

**Eine Seite lädt nicht, seit sie über einen bestimmten Uplink läuft.**
Manche Dienste sperren VPN-Adressen. Lege den Dienst per Regel oder Split DNS auf einen anderen Uplink oder – wenn es ohne VPN gehen soll – auf „Direkt“.

**Meine Bank verlangt ständig eine neue Anmeldung.**
Wechselnde Austritts-IPs stören manche Logins. Nimm die Strategie `sticky` oder lege die Bank per Split-DNS-Vorlage „Banking & Bezahlen“ auf einen festen Uplink.

**Der Browser umgeht MPVPNs DNS (DNS over HTTPS).**
MPVPN sperrt die bekannten DoH-Dienste für Geräte im Netz; Firefox und Chrome fallen dann von selbst auf MPVPN zurück. Es ist nichts einzustellen.

**Ich habe mich ausgesperrt.**
Hast du eine Zugriffseinstellung geändert und nicht auf **Beibehalten** geklickt, setzt MPVPN sie nach 90 Sekunden von selbst zurück. Ansonsten hilft der Administrator über die Konsole (Administratorhandbuch, Fehlersuche).

**Nach dem Panik-Knopf geht nichts mehr.**
So soll es sein. MPVPN neu starten bringt den Normalbetrieb zurück.
