# Anbieter-Assistent

> Stand 21.12.2026. Uplinks direkt beim VPN-Anbieter anlegen – anmelden, Land, Stadt, Protokoll und Server wählen, fertig. Keine Skripte: Die Anbieter-APIs sind in Go eingebaut (`internal/providers`).

Teil des Webinterfaces. Die Shell-Befehle laufen auch ohne Webinterface, brauchen aber die Admin-Datenbank.

## Was er macht

Menü **Anbieter**, die Anbieter untereinander, ein Klick klappt die Felder eines Anbieters auf (die anderen schließen sich):

1. **Zugang** – die Zugangsdaten eintragen, MPVPN prüft sie sofort beim Anbieter und speichert sie verschlüsselt in der Admin-Datenbank (wie die Uplink-Schlüssel). Sie werden nie wieder angezeigt; „Ändern“ und „Zugang entfernen“ jederzeit.
2. **Server wählen** – Land (Namen in der Sprache der Oberfläche), Stadt bzw. Region, **Protokoll** (wo der Anbieter mehrere bietet: WireGuard, OpenVPN UDP/TCP, IPsec/IKEv2), dazu die Serverliste mit Auslastung (wo der Anbieter sie liefert). Server anhaken oder „Anzahl“ setzen (dann die am wenigsten ausgelasteten), **Uplinks anlegen**. Die Uplinks sind ganz normale Uplinks (Name z. B. `nord-de1562`, `nord-de1562-udp`, `mullvad-de-fra-wg-001`, `surfshark-de-fra-ipsec`) und gelten sofort. OpenVPN und IPsec erscheinen nur, wenn die Lizenz sie enthält (Pro/General).
3. **Uplinks dieses Anbieters** – Zustand, letzte Erneuerung, Fehler; „Jetzt erneuern“, Erneuerungs-Intervall, „nicht mehr verwalten“ (der Uplink bleibt).

Die Anfragen an den Anbieter laufen durch die vorhandenen Tunnel; gibt es noch keinen (neue Box), direkt über den WAN-Anschluss – wie bei der App des Anbieters.

## Übersicht

| Anbieter | Zugang | Protokolle | Art |
|---|---|---|---|
| NordVPN | Access-Token | WireGuard, OpenVPN UDP/TCP | voll (API) |
| Private Internet Access | Benutzername + Passwort | WireGuard (erneuert sich) | voll (API) |
| Mullvad | Kontonummer | WireGuard | voll (API) |
| IVPN | Konto-ID | WireGuard | voll (API) |
| AzireVPN | Benutzername + Passwort | WireGuard | voll (API) |
| AirVPN | API-Schlüssel (+ Gerät) | WireGuard, OpenVPN UDP/TCP | voll (offizielle API) |
| Surfshark | WireGuard-Privatschlüssel und/oder Dienst-Zugangsdaten | WireGuard, OpenVPN UDP/TCP, IPsec/IKEv2 | halb (Kontodaten aus „Manuelle Einrichtung“, Rest per API) |
| Proton VPN, Windscribe, ExpressVPN, PureVPN | – | was die Dateien enthalten | Import (geführte Anleitung, Dateien ablegen) |

Bei Mullvad, IVPN und AzireVPN meldet MPVPN **einen** WireGuard-Schlüssel für das Konto an (ein Gerät beim Anbieter) und nutzt ihn für alle Uplinks dieses Anbieters – so wie die App des Anbieters. Der Schlüssel liegt verschlüsselt in der Admin-Datenbank (`provider_<id>__wgkey`, Adresse `provider_<id>__addr`, bei IVPN auch `__psk` und `__session`). Erneutes Speichern desselben Zugangs meldet kein weiteres Gerät an (Ausnahme: IVPN-Zugänge ohne Sitzung, siehe dort); ein anderer Zugang bekommt einen eigenen Schlüssel. „Zugang entfernen“ vergisst den Schlüssel (das Gerät beim Anbieter bleibt, im Konto entfernen).

## NordVPN

- **Zugang:** Access-Token aus dem Nord Account (NordVPN → „NordVPN manuell einrichten“ → „Neuen Token generieren“).
- **WireGuard:** MPVPN holt mit dem Token den NordLynx-Schlüssel (`/v1/users/services/credentials`), die Server mit ihrem WireGuard-Schlüssel kommen aus der öffentlichen Server-API (`/v1/servers/countries`, `/v1/servers/recommendations` gefiltert auf Technik, Land und Stadt, sortiert nach Auslastung). Profil: `Address 10.5.0.2/32`, DNS `103.86.96.100, 103.86.99.100`, Port 51820.
- **OpenVPN UDP/TCP:** dieselbe API liefert die Dienst-Zugangsdaten (Benutzername/Passwort für OpenVPN/IKEv2), die Server werden auf `openvpn_udp` bzw. `openvpn_tcp` gefiltert, das Profil kommt von `downloads.nordcdn.com/configs/files/ovpn_<udp|tcp>/servers/<host>.<udp|tcp>.ovpn`; MPVPN setzt die Zugangsdaten inline ein (`<auth-user-pass>`). Live geprüft: die echten Profile laufen durch MPVPNs OpenVPN-Parser.
- Schlüssel und Zugangsdaten laufen nicht ab – keine Erneuerung nötig.
- Umsetzung von [Get-NordVPN-Wireguard-Config](https://github.com/KevinGandalf/Get-NordVPN-Wireguard-Config) in Go (jetzt mit Länder- und Städteauswahl statt fest Deutschland).

## Private Internet Access (PIA)

- **Zugang:** Benutzername (`p…`) und Passwort.
- Ablauf wie in PIAs eigenem [manual-connections](https://github.com/pia-foss/manual-connections) (MIT): Token holen (`/api/client/v2/token`, gilt 24 h) → Server aus der Serverliste (`serverlist.piaservers.net/vpninfo/servers/v6`, Regionen je Land) → **eigenen WireGuard-Schlüssel** des Uplinks am Server anmelden (`https://<Server-IP>:1337/addKey`, TLS gegen PIAs CA, Name = CN des Servers; die CA ist eingebaut) → Profil mit der zugeteilten Adresse, dem Server-Schlüssel und PIAs DNS.
- **Erneuerung:** PIA hält die Anmeldung nicht dauerhaft. MPVPN erneuert jeden PIA-Uplink im eingestellten Intervall (Standard **12 Stunden**, je Uplink änderbar, 0 = nie) und **sofort**, wenn der Uplink zwei Prüfungen (je 5 min) lang down ist (höchstens alle 10 min). Dabei bleibt der Schlüssel gleich; nur wenn PIA eine neue Adresse oder einen neuen Server-Schlüssel vergibt, wird das Profil geändert und live übernommen. Antwortet der Server gar nicht mehr, nimmt MPVPN einen anderen Server derselben Region.

## Mullvad

> **Stand 21.12.2026:** Mullvad ist im Assistenten wieder aktiv (Serverliste, Schlüsselanmeldung, Multihop, SOCKS5-Liste). Mullvad hatte einer Nutzung seiner API über MPVPN am 20.11.2026 nicht zugestimmt; MPVPN nutzt sie trotzdem, so wie Mullvads eigenes `mullvad-wg.sh`. Abschaltbar ist das jederzeit und sofort wirksam:
>
> - Webinterface: Einstellungen → Routing → „Mullvad im Anbieter-Assistenten“
> - Shell: `mpvpn-pro -set mullvad_api=no` (wieder an: `=yes`; leer = Wert aus der Konfigurationsdatei)
> - Konfigurationsdatei: `mullvad_api: false` (Standard `true`)
>
> Ausgeschaltet zeigt der Assistent für Mullvad nur einen Hinweis und ruft keine Mullvad-API auf. Mullvad-WireGuard läuft in beiden Fällen: bestehende Uplinks und unter **Verbindung** importierte Konfigurationen brauchen die API nicht.

- **Zugang:** die 16-stellige Kontonummer (Leerzeichen egal). Wie [mullvad-wg.sh](https://github.com/mullvad/mullvad-wg.sh) (nachgebaut, nicht kopiert – das Skript ist GPLv2): `POST api.mullvad.net/wg` mit Kontonummer und öffentlichem Schlüssel → Tunnel-Adresse aus 10.64.0.0/10. Höchstens 5 Geräte je Konto; ist das Konto voll, meldet Mullvad das und man entfernt ein Gerät im Konto.
- Relays aus der öffentlichen Liste `api.mullvad.net/public/relays/wireguard/v1/` (Länder, Städte, Server-Schlüssel). Profil: DNS `10.64.0.1`, Port 51820.
- Die Adressen liegen in 10.64.0.0/10 – MPVPNs Post-Quanten-Schlüsselaustausch für Mullvad (`pq_auto`) greift damit automatisch.

## IVPN

- **Zugang:** Konto-ID `i-XXXX-XXXX-XXXX` (oder alt `ivpnXXXXXXXX`). Wie der IVPN-Dienst der [Desktop-App](https://github.com/ivpn/desktop-app) bei der Anmeldung (nachgebaut, die App ist GPL): `POST api.ivpn.net/v5/session/new` mit Konto-ID und öffentlichem WireGuard-Schlüssel → Tunnel-Adresse und Sitzungs-Token.
- **Post-Quantum:** Mit dem WireGuard-Schlüssel geht ein ML-KEM-1024-Schlüssel mit (Go-Standardbibliothek, keine neue Abhängigkeit). IVPN antwortet mit einem Chiffrat; SHA-256 des entkapselten Geheimnisses ist der PresharedKey für alle IVPN-Server. Im Profil steht darüber `# PQ-KEM: ML-KEM-1024`, der Uplink zeigt dann das Badge „PQ“. Bietet IVPN den Austausch nicht an, verbindet der Uplink klassisch (Warnung im Protokoll, kein Badge). Die IVPN-Apps nutzen zusätzlich ein zweites Verfahren (Classic McEliece bzw. HQC), MPVPN nicht.
- **Schlüsselwechsel:** neue Uplinks alle 168 Stunden (einstellbar, 0 = nie) oder mit „Jetzt erneuern“, über `POST /v5/session/wg/set` ohne neues Gerät. Der Schlüssel gilt für das ganze Konto: Alle IVPN-Uplinks wechseln gemeinsam und verbinden sich kurz neu, auch solche mit 0 Stunden und nicht mehr verwaltete. Schlägt der Wechsel fehl, bleibt der bisherige Schlüssel. Ist nur ein Uplink ausgefallen, wird der Schlüssel nicht getauscht.
- **Zugänge aus älteren Versionen** haben kein Sitzungs-Token und keinen PSK. Sie laufen weiter; einmal neu speichern meldet ein neues Gerät mit PSK an und stellt alle IVPN-Uplinks um. Das alte Gerät danach im IVPN-Konto entfernen.
- Klare Meldungen für: unbekannte Konto-ID, zu viele angemeldete Geräte (im IVPN-Konto eins abmelden).
- **Zwei-Faktor-Anmeldung und Captcha:** Verlangt IVPN beim Speichern einen Code oder ein Captcha, fragt die Weboberfläche danach und meldet sich damit erneut an. Beides wird nicht gespeichert und für den Schlüsselwechsel nicht gebraucht. In der Shell den Code als Zeile `otp=123456` neben `account=…` mitgeben; ein Captcha geht nur in der Weboberfläche.
- Server aus `api.ivpn.net/v5/servers.json` (mit Schlüsseln und Auslastung, sortiert). Profil: DNS `172.16.0.1`, Port 2049.

## AzireVPN

- **Zugang:** Benutzername und Passwort. Wie [azirevpn-cli](https://github.com/AzireVPN/azirevpn-cli): `POST /v3/tokens` → Token, `POST /v3/ips` mit dem öffentlichen Schlüssel → Adresse und DNS.
- Standorte aus `api.azirevpn.com/v3/locations` (ein Pool-Host mit Schlüssel je Standort). Profil: Endpoint `<standort>.azirevpn.net:51820`, DNS vom Anbieter.

## AirVPN

- **Zugang:** der API-Schlüssel aus der AirVPN Client Area (Menü **API**, Zugriff ist opt-in und muss dort erst aktiviert werden), dazu optional der Name eines **Geräts** aus Client Area → Geräte (leer = `default`). Jedes Gerät hat bei AirVPN einen eigenen WireGuard-Schlüssel; MPVPN erzeugt keinen Schlüssel, sondern holt das fertige Profil. Für mehrere AirVPN-Uplinks gleichzeitig am besten je Uplink ein eigenes Gerät anlegen (Zugang dafür ändern). Geprüft wird der Schlüssel mit dem Dienst `userinfo`.
- **Server:** aus der öffentlichen Liste `airvpn.org/api/status/` (Land, Stadt, Auslastung, Zustand). Nur Server mit Zustand `ok`, am wenigsten ausgelastete zuerst; die Liste wird 10 Minuten zwischengespeichert.
- **Profil:** vom Config-Generator `airvpn.org/api/generator/` (Kopfzeile `API-KEY`) für genau einen Server: WireGuard über Eingangs-IP 1, Port 1637 (`wireguard_1_udp_1637`); OpenVPN über Port 443 (`openvpn_1_udp_443`, `openvpn_1_tcp_443`) mit Client-Zertifikat im Profil, ohne Passwort. Immer nur IPv4 (`iplayer_entry=ipv4`, `iplayer_exit=ipv4`, `resolve=on`); IPv6-Reste in Address, DNS und AllowedIPs entfernt MPVPN zusätzlich.
- **Grenzen:** AirVPN sperrt IPs mit mehr als 600 API-Anfragen in 10 Minuten – der Assistent stellt eine Anfrage je Uplink und hält die Server-Liste im Speicher. Post-Quanten bietet AirVPN derzeit nicht an.
- **Uplink-Namen:** `air-<server>` bzw. `air-<server>-udp` / `-tcp`, z. B. `air-adhil`.
- **Shell:** `printf 'api_key=…\ndevice=mpvpn\n' | mpvpn-pro -provider-add airvpn/DE/de-frankfurt -provider-proto openvpn_udp` (siehe unten).

## Surfshark

Surfshark hat für Kontodaten keine API außerhalb der eigenen Apps; die Server-Liste (`api.surfshark.com/v4/server/clusters/generic`, mit Auslastung und WireGuard-Server-Schlüssel) und alle OpenVPN-Profile (`my.surfshark.com/vpn/api/v1/server/configurations`, ein ZIP) sind aber öffentlich. Deshalb:

- **Oberfläche:** unter Surfshark drei eigene, aufklappbare Abschnitte **WireGuard**, **OpenVPN** (UDP/TCP wählbar) und **IPsec/IKEv2** – je mit den Feldern, die genau dieses Protokoll braucht, eigener Server-Auswahl und den Uplinks dieses Protokolls. Im Kopf: „eingerichtet“ bzw. „kein Zugang“ und die Zahl der Uplinks. Ein Abschnitt speichert nur seine Felder; die der anderen bleiben.
- **Zugang** – jeder Teil optional, einer genügt; fehlende Teile später ergänzen (leere geheime Felder und ein leeres Zertifikatsfeld behalten den gespeicherten Wert). Alles aus my.surfshark.com → VPN → *Manuelle Einrichtung*:
  - **WireGuard-Privatschlüssel**: dort „Schlüsselpaar erzeugen“, den privaten Schlüssel einfügen (Surfshark kennt den öffentlichen).
  - **Dienst-Zugangsdaten** (Benutzername/Passwort für OpenVPN und IKEv2 – nicht E-Mail/Passwort).
  - **IKEv2-Zertifikat** (optional): Inhalt von `surfshark_ikev2.crt`; leer = System-Zertifikate.
- **WireGuard:** `Address 10.14.0.2/16`, DNS `162.252.172.57, 149.154.159.92`, Endpoint `<host>:51820`. Nur Server mit WireGuard-Schlüssel werden angeboten.
- **OpenVPN UDP/TCP:** Profil `<host>_<udp|tcp>.ovpn` aus dem ZIP (6 h zwischengespeichert), Zugangsdaten inline. Live geprüft: alle 284 Profile laufen durch MPVPNs OpenVPN-Parser.
- **IPsec/IKEv2:** MPVPN baut ein `[IKEv2]`-Profil (Server und Server-ID = Host, EAP-MSCHAPv2 mit den Dienst-Zugangsdaten, CA wie oben) – läuft über den eingebauten IPsec-Client ([ipsec-ikev2.md](ipsec-ikev2.md)). Gegen echte Surfshark-Server noch nicht live getestet (dafür braucht es ein Konto); scheitert die Prüfung mit „signed by unknown authority“, das Zertifikat eintragen.
- Kontodaten können nicht online geprüft werden; MPVPN prüft nur das Format. Falsche Zugangsdaten zeigen sich am Uplink (Zustand/Fehler).
- **Warum keine Anmeldung mit E-Mail/Passwort?** [openwrt-surfshark-wireguard](https://github.com/yazdan/openwrt-surfshark-wireguard) (MIT) meldet sich an `api.surfshark.com/v1/auth/login` an und registriert dann selbst einen Schlüssel (`/v1/account/users/public-keys`, Schlüssel mit Ablaufdatum, Prüfung über `…/validate`). Geprüft am 11.11.2026: Der Login-Endpunkt steht hinter einer Cloudflare-Sperre und antwortet Programmen außerhalb der Surfshark-Apps mit „Sorry, you have been blocked“ (HTTP 403) – aus dem Rechenzentrum wie aus dem Heimnetz, mit jeder ehrlichen Kennung. Umgehen hieße, sich als Browser/App auszugeben; das macht MPVPN nicht. Die übrigen Endpunkte (Schlüssel, Prüfung, Token-Erneuerung, Dienst-Zugangsdaten `…/users/credentials`) sind erreichbar und verlangen nur ein Token. Gibt Surfshark den Login frei oder ein Token für Router heraus, wird daraus eine volle Integration: anmelden, Schlüssel selbst registrieren und erneuern, Dienst-Zugangsdaten automatisch holen.

## Proton VPN

Proton lässt an die Server-API nur die eigenen Proton-Apps (sie melden sich mit einer registrierten App-Kennung an, die Anmeldung läuft über SRP, oft mit 2FA und Captcha). MPVPN gibt sich nicht als Proton-App aus. Stattdessen nutzt der Reiter Protons eigenen Weg für Router:

1. [account.proton.me/vpn/WireGuard](https://account.proton.me/vpn/WireGuard): Gerätename, Plattform „Router“, Optionen (NetShield, VPN Accelerator, Moderate NAT), Land oder Server wählen, „Erstellen“, `.conf` herunterladen.
2. Die Dateien im Reiter ablegen → **Importieren**. Die Uplinks heißen `proton-…`; die Schlüssel gelten so lange, wie bei Proton gewählt.

Sobald Proton eine offizielle API für Router/Drittanbieter anbietet (oder eine App-Kennung für MPVPN vergibt), kann der Reiter wie bei NordVPN und PIA Server direkt anlegen. Die [proton-vpn-cli](https://github.com/ProtonVPN/proton-vpn-cli) ist keine Alternative: laut eigener Beschreibung nicht für Headless-Betrieb, sie braucht NetworkManager/D-Bus und Kernel-WireGuard (an gVisor vorbei), die Pakete liegen nicht auf PyPI.

## Windscribe, ExpressVPN, PureVPN (Import)

Geprüft am 11.11.2026: keiner der drei bietet eine öffentliche API für Konfigurationen; alle erzeugen Dateien im Kundenkonto. Der Assistent zeigt je Anbieter die Schritte, nimmt die Dateien entgegen und importiert sie (Name mit Anbieter-Präfix, bei OpenVPN die Zugangsdaten inline):

| Anbieter | Im Konto | Protokolle | Hinweis |
|---|---|---|---|
| Windscribe | [Konfigurationsgeneratoren](https://windscribe.com/features/config-generators) (Pro-Konto) | WireGuard (`.conf`), OpenVPN (`.ovpn` + „Zugangsdaten erhalten“) | IKEv2 auch, aber ohne Datei |
| ExpressVPN | Einrichtung → [Manuelle Konfiguration](https://www.expressvpn.com/support/manage-account/find-manual-configuration-credentials/) → OpenVPN | nur OpenVPN (`.ovpn` + Benutzername/Passwort) | Lightway nur in der App, kein WireGuard |
| PureVPN | Mitgliederbereich → Manuelle Konfiguration ([WireGuard](https://purevpn2.helpjuice.com/en_US/account/how-to-add-wireguard-via-member-area)) | WireGuard (`.conf`, je Server erzeugt, begrenzte Laufzeit), OpenVPN (`.ovpn` + VPN-Zugangsdaten) | WireGuard-Dateien laufen ab – dann neu erzeugen |

## Shell

```sh
mpvpn-pro -provider-locations pia                       # Länder, Städte/Regionen mit ID
mpvpn-pro -provider-servers nordvpn/DE                   # Server eines Landes (…/DE/2181458 = Berlin)
printf 'token=…\n' | mpvpn-pro -provider-add nordvpn/DE/2181458 -provider-count 2
printf 'username=p1234567\npassword=…\n' | mpvpn-pro -provider-add pia/DE/de_berlin
mpvpn-pro -provider-add nordvpn/DE -provider-proto openvpn_tcp -provider-count 2   # Token schon gespeichert
printf 'account=1234567890123456\n' | mpvpn-pro -provider-add mullvad/DE/fra -provider-count 3
printf 'api_key=…\n' | mpvpn-pro -provider-add airvpn/DE/de-frankfurt -provider-count 2   # Stadt-ID: land-stadt
printf 'username=…\npassword=…\nikev2_ca=@surfshark_ikev2.crt\n' | mpvpn-pro -provider-add surfshark/DE -provider-proto ipsec
mpvpn-pro -provider-add pia/DE/de_frankfurt -provider-pick Server-12729-4a   # Zugang schon gespeichert
mpvpn-pro -provider-refresh pia-server-12585-4a          # jetzt erneuern
```

Der laufende Dienst übernimmt neue und geänderte Uplinks sofort (SIGHUP). Zugangsdaten nur über stdin, nie als Argument (sonst stünden sie in `ps` und in der Shell-History). `feld=@datei` liest den Wert aus einer Datei; nicht angegebene Felder behalten ihren gespeicherten Wert. `-provider-proto` (`wireguard`, `openvpn_udp`, `openvpn_tcp`, `ipsec`) gilt für `-provider-servers` und `-provider-add`.

## Technik

| Teil | Wo |
|---|---|
| Anbieter, Schlüssel, Profile | `internal/providers` (`nordvpn.go`, `pia.go` + PIA-CA `pia-ca.crt`, `mullvad.go`, `ivpn.go`, `azirevpn.go`, `surfshark.go`) |
| Zugänge (verschlüsselte Secrets `provider_<id>_<feld>`), verwaltete Uplinks (Einstellung `provider_uplinks`), Erneuerung | `internal/providers/manager.go` |
| API | `GET /api/providers`, `PUT/DELETE /api/providers/account`, `GET /api/providers/locations`, `GET /api/providers/servers`, `POST /api/providers/uplinks`, `POST /api/providers/refresh`, `PUT/DELETE /api/providers/managed` |
| Tests | Unit mit nachgebauten APIs (NordVPN WireGuard + OpenVPN, PIA inkl. addKey über TLS mit eigener CA, Mullvad, IVPN mit Fehlerfällen, AzireVPN, AirVPN (Zustand-Filter, Auslastung, Schlüssel-Prüfung, WireGuard ohne IPv6, OpenVPN mit Zertifikat), Surfshark alle vier Protokolle, ein Konto-Schlüssel für viele Uplinks, Erneuerung behält das Protokoll), Web-API (Teile ergänzen, interne Schlüssel nicht von außen, Protokolle nach Lizenz), `MPVPN_PROVIDER_LIVE=1` gegen die echten Server-Listen aller sieben, echte OpenVPN-Profile (NordVPN, alle Surfshark-Profile), Ablehnung erfundener Konten bei Mullvad/IVPN/AzireVPN, `uitest` |

## Vorschläge: weitere Anbieter

Geordnet nach Aufwand und Nutzen. Die Wege sind der Stand meiner Kenntnis und vor der Umsetzung je Anbieter zu prüfen (APIs ändern sich; Nutzungsbedingungen). „Voll“ = wie NordVPN/PIA (anmelden, Server wählen, fertig); „halb“ = Anbieter erzeugt Schlüssel/Konfigs im Kundenkonto, MPVPN übernimmt sie gezielt.

| Anbieter | Weg | Art | Bemerkung |
|---|---|---|---|
| ~~Mullvad, IVPN, AzireVPN, Surfshark, Windscribe, ExpressVPN, PureVPN~~ | | | **umgesetzt** (siehe oben) |
| **AirVPN** | offizielle Client-Area-API mit API-Schlüssel (Konfig-Generator, Serverstatus mit Last) | voll | API ist ausdrücklich für Drittprogramme gedacht |
| **CyberGhost**, **hide.me**, **OVPN**, **Perfect Privacy** | Router-/Geräte-Konfigs im Konto (WireGuard oder OpenVPN) | halb | Import mit anbieterspezifischen Namen |
| **AdGuard VPN** | IPsec/IKEv2-Router-Zugang (bereits unterstützt) | halb | Assistent füllt Server-ID und CA vor |
| **Eigener VPS** | MPVPN richtet per SSH WireGuard auf dem VPS ein (Schlüssel, Firewall, PQ-PSK-Dienst) | voll | eigener Ausgang ohne Anbieter |

Nicht sinnvoll: alles, was nur mit vorgetäuschter App-Kennung ginge (Proton-API, Surfshark-Login, Lightway von ExpressVPN, AdGuard-VPN-API, s. u.), und Mullvad-OpenVPN (von Mullvad eingestellt).

## AdGuard VPN und TrustTunnel (geprüft 11.11.2026)

Frage: Kommen wir über die API der [Browser-Erweiterung](https://github.com/AdguardTeam/AdGuardVPNExtension/tree/master/src/background) (GPLv3) an eine Verbindung, die MPVPN als [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel) (Apache-2.0) nutzen kann?

- **Was die Erweiterung macht:** Anmeldung per OAuth im Browser (`/oauth/authorize`, `response_type=token`, feste Client-ID der Erweiterung, Rücksprung auf `extension-login.adguard.io`) → VPN-Token. Damit `v2/locations/extension` (je Standort Endpunkte mit `domain_name`, `ipv4_address`, `public_key`, dazu `ipsec_domain_name`/`ipsec_remote_identifier`) und `v1/proxy_credentials` (befristetes Passwort). Die Erweiterung setzt dann nur einen **HTTPS-Proxy** im Browser (PAC-Skript auf `domain_name:443`), Anmeldung als Proxy-Basic-Auth mit Benutzer = VPN-Token, Passwort = Proxy-Credentials.
- **Passt das zu TrustTunnel?** Technisch sehr nah: TrustTunnel ist HTTP/2 (ALPN h2) oder HTTP/3 mit `CONNECT`, Anmeldung ebenfalls `proxy-authorization: Basic …` auf jeder Anfrage, TCP je Stream, UDP gebündelt über `CONNECT _udp2`, ICMP über `_icmp`, Gesundheitsprüfung `_check` (407 = Anmeldung falsch). Ein TrustTunnel-Client mit den Erweiterungs-Zugangsdaten gegen die AdGuard-Endpunkte dürfte funktionieren – das ist aber nicht geprüft und nicht dokumentiert.
- **Warum nicht so:** Token und Proxy-Credentials gibt es nur mit der Client-ID und App-Kennung der Erweiterung. MPVPN müsste sich als AdGuard-Erweiterung ausgeben – dieselbe Grenze wie bei Proton. Die AdGuard-Router-Zugänge („Router hinzufügen“ im Konto) sind für IPsec gedacht; ob sie auch an den TrustTunnel-Endpunkten gelten, sagt AdGuard nicht.
- **Was sinnvoll ist:**
  1. **TrustTunnel als eigener Uplink-Typ** in MPVPN (Go, HTTP/2 + HTTP/3, TCP/UDP/ICMP in den Uplink-Netzwerkstack) – für eigene TrustTunnel-Server auf einem VPS (offizieller Server, Apache-2.0) und für jeden Anbieter, der TrustTunnel-Zugänge herausgibt. Gut gegen Sperren, weil es wie normales HTTPS aussieht.
  2. Bei AdGuard anfragen, ob Router-/Drittanbieter-Zugänge für TrustTunnel vorgesehen sind (oder eine Client-ID für MPVPN). Dann ließe sich AdGuard VPN wie NordVPN integrieren.
  3. Bis dahin bleibt AdGuard VPN über den IPsec/IKEv2-Router-Zugang angebunden (läuft auf der .36).
