# Zugang für unterwegs (Road Warrior)

> Stand 30.12.2026. Handy oder Laptop über 4G/5G (oder ein fremdes WLAN) mit der eigenen Box verbinden – der gesamte Verkehr läuft über die MPVPN-Uplinks.

## Idee

Die Verschlüsselung des Mobilfunknetzes selbst lässt sich nicht beeinflussen. Was zählt, ist der Tunnel vom Gerät bis zur Box:

- Die Box betreibt einen eigenen WireGuard-Server, Schnittstelle `mpvpn-rw`, Netz `10.255.78.0/24` (Box = `.1`), Standard-Port **UDP 51831**. Er läuft neben dem [Management-WireGuard](management-wireguard.md) (`mpvpn-mgmt`), mit eigenem Schlüssel, eigenem Netz und eigenen Geräten.
- Jedes Gerät bekommt einen **eigenen Schlüssel und einen eigenen Preshared Key** (PSK). Der PSK geht zusätzlich in den Handshake ein: Wer heute mitschneidet, kann den Verkehr auch mit einem späteren Quantenrechner nicht entschlüsseln (X25519 allein wäre dann angreifbar).
- **MTU 1280**: passt auch bei Mobilfunk mit zusätzlichen Headern (GTP, IPv6-Transport, DS-Lite/PPPoE beim Router) ohne Fragmentierung.
- **Voller Tunnel**: `AllowedIPs = 0.0.0.0/0, ::/0`. IPv6 bleibt auf der Box aus; `::/0` steht nur in der Gerätedatei, damit das Handy IPv6 in den Tunnel schickt (wo es verworfen wird) statt am Tunnel vorbei ins Mobilfunknetz.
- **DNS**: Standard ist die Box selbst (`10.255.78.1`), also MPVPNs Resolver mit Split DNS, DoT/DoH-Sperre usw.
- Zellwechsel und IP-Wechsel unterwegs laufen nahtlos (WireGuard bindet nicht an die Quelladresse). `PersistentKeepalive = 25` hält NAT-Einträge im Mobilfunk offen; `0` spart Akku.

Der Verkehr der Geräte wird von der Box in den MPVPN-Tunnel (`mpvpn0`) weitergeleitet und geht dann wie der eines LAN-Geräts über Balancer, Regeln und Uplinks hinaus. Die Firewall (Tabelle `inet mpvpn_in`) sorgt dafür:

- Die Geräte erreichen auf der Box nur **DNS (53), Ping und den PSK-Dienst** – kein Webinterface, kein SSH. Dafür gibt es den Management-WireGuard.
- Weitergeleitet wird **nur in den Tunnel**. Mit „Zugriff aufs LAN: ja“ zusätzlich in lokale Netze, aber **nie direkt ins WAN** – auch nicht ohne Kill-Switch.
- Pakete an die WireGuard-Ports der Box (Road Warrior und Management) werden beim Eingang markiert, damit der strenge rp_filter im Capture-Modus Handshakes aus dem Internet nicht verwirft.

Ohne diese Regeln startet der Zugang nicht: Kann der Kernel sie nicht laden, bleibt er aus, der Rest der Firewall (Kill-Switch) lädt trotzdem, und das Webinterface nennt den Grund. Häufigste Ursache: Das Betriebssystem hat einen neuen Kernel installiert, die Box läuft aber noch mit dem alten, dessen Module gelöscht sind. Dann die Box neu starten.

Voraussetzung für Internet über die Uplinks ist `tun.capture_default_route: true` (der übliche Betrieb). Ist es aus, erreichen die Geräte nur die Box; das Webinterface zeigt dann einen Hinweis.

## Einrichten (Webinterface)

Einstellungen → **Fernzugang** → Karte **Zugang für unterwegs**:

1. **Zugang für unterwegs: an**, öffentlichen Namen eintragen (DynDNS, z. B. `home.example.org`), Speichern – gilt sofort.
2. **Am Router UDP 51831 an die Box weiterleiten** (FRITZ!Box: Internet → Freigaben → Portfreigabe → Gerät = MPVPN-Box). Steckt der Anschluss hinter CGNAT (kein eigenes IPv4), geht das nicht – dann den Tailscale-Exit-Node nehmen.
3. **Gerät anlegen:** Name eingeben → „Gerät anlegen“. Handy: in der WireGuard-App „Aus QR-Code erstellen“. Laptop: „Datei herunterladen“ und importieren. Datei und QR-Code werden **nur jetzt** angezeigt (privater Schlüssel und PSK liegen danach nur auf dem Gerät; die Box behält den öffentlichen Schlüssel und den PSK verschlüsselt).
4. Tunnel auf dem Gerät einschalten. Die Spalte „Letzte Verbindung“ zeigt den Handshake.

Geräte-App: die offizielle WireGuard-App (iOS, Android, macOS, Windows, Linux) – PSK, MTU und DNS übernimmt sie aus der Datei.

## Von der Shell

```sh
mpvpn-pro -set rw_wg=yes -set rw_wg_endpoint=home.example.org   # einschalten
mpvpn-pro -rw-add iPhone > iphone.conf                          # Gerät anlegen, WireGuard-Datei ausgeben
qrencode -t ansiutf8 < iphone.conf                              # optional: QR-Code im Terminal
mpvpn-pro -rw-list                                              # Server und Geräte
mpvpn-pro -rw-remove iPhone                                     # Gerät entfernen (sofort gesperrt)
mpvpn-pro -set rw_wg_lan=yes                                    # Geräte dürfen auch ins LAN
mpvpn-pro -set rw_wg_mtu=1380 -set rw_wg_keepalive=0            # größere MTU, kein Keepalive
mpvpn-pro -set rw_wg_dns=9.9.9.9                                # anderer DNS in neuen Gerätedateien (box = wieder die Box)
```

Der laufende Dienst übernimmt alles sofort (SIGHUP).

## PSK-Dienst (wechselnde Schlüssel)

Die Box betreibt im Tunnel einen eigenen PSK-Dienst nach dem Prinzip von ExpressVPN und Windscribe: Ein verbundenes Gerät holt sich über **TLS 1.3 mit X25519MLKEM768** einen zufälligen neuen Preshared Key und meldet dabei einen neuen, kurzlebigen WireGuard-Schlüssel an. Das passiert nach dem Verbinden und dann **jede Stunde**.

**Wer das kann:**

| Client | PSK |
|---|---|
| MPVPN (die Gerätedatei als WireGuard-Uplink importiert) | wechselt stündlich, von selbst |
| MPVPN Lite für Windows | ebenso, ab der Version, die den Client enthält |
| WireGuard-App (iOS, Android, macOS, Windows, Linux) | **fest**, aus der Gerätedatei |

**Was es bringt:** Gegen „heute mitschneiden, später mit dem Quantenrechner entschlüsseln“ schützt schon der feste PSK. Er schützt aber nur, solange er geheim bleibt: Wer später an die Gerätedatei kommt (Backup, Mail, verlorenes Handy), könnte mit Quantenrechner auch alte Mitschnitte lesen. Mit dem Dienst nützt die Datei dafür nichts mehr, denn die benutzten PSKs standen nie auf einer Festplatte. Mit der WireGuard-App ändert sich nichts.

**Ablauf und Sicherungen**

- Der Dienst hört nur auf der Tunneladresse der Box (TCP, gleiche Portnummer wie WireGuard, also `10.255.78.1:51831`). Am Router ist **nichts** freizugeben; die Firewall lässt nur `mpvpn-rw` heran.
- In der Gerätedatei steht eine Kommentarzeile `# MPVPN-PSK = <Adresse> <Pin>`. Andere Apps überlesen sie. **Dateien von vor diesem Update haben sie nicht:** Gerät neu anlegen, damit es den Dienst nutzt.
- Die Box prüft Absenderadresse (WireGuard), Geräteschlüssel und einen HMAC über den festen PSK, gebunden an die TLS-Verbindung. Das Gerät prüft den Pin des Dienstes und denselben HMAC. Klassisches X25519 und TLS 1.2 werden abgelehnt.
- Schlüssel und PSK aus der Datei bleiben gültig, damit sich niemand aussperrt: Startet Gerät oder Box neu, verbindet sich das Gerät mit der Datei und holt neue Schlüssel. Ist der Dienst aus oder nicht erreichbar, läuft der Tunnel mit dem festen PSK weiter.
- Beim Wechsel können einzelne Pakete verloren gehen; eine Verbindung, die genau dann beginnt, braucht bis zu einer Sekunde länger.
- Das Webinterface zeigt je Gerät „fest (Datei)“ oder „PSK-Dienst, seit …“; auf der Seite des Clients steht am Uplink das Zeichen PQ mit `X25519MLKEM768`.

```sh
mpvpn-pro -set rw_wg_psk=no      # Dienst aus (Standard: an)
mpvpn-pro -set pq_auto=no        # auf dem Client: Schlüssel nicht automatisch holen
```

## Konfiguration

```yaml
roadwarrior:
  enabled: false
  port: 51831            # UDP – am Router weiterleiten
  address: 10.255.78.1/24
  endpoint: ""           # öffentlicher Name[:Port] für die Gerätedateien
  mtu: 1280              # 1280–1420
  dns: ""                # leer = die Box (MPVPN-Resolver)
  keepalive: 25          # Sekunden, -1 = aus
  lan_access: false      # true: Geräte erreichen auch das LAN
  psk_service: true      # PSK-Dienst im Tunnel (siehe oben)
```

Einstellungen (Webinterface/`-set`, überschreiben die Datei): `rw_wg`, `rw_wg_port`, `rw_wg_address`, `rw_wg_endpoint`, `rw_wg_mtu`, `rw_wg_dns`, `rw_wg_keepalive`, `rw_wg_lan`, `rw_wg_psk`. Schlüssel der Box, Geräteliste und PSKs liegen in der Admin-Datenbank (Schlüssel und PSKs verschlüsselt). API: `GET/PUT /api/roadwarrior`, `POST /api/roadwarrior/devices` (`{"name"}` → Datei + QR), `DELETE /api/roadwarrior/devices?name=…`.

Netz und Port dürfen sich nicht mit dem Management-WireGuard überschneiden (wird beim Speichern und beim Start geprüft). MTU, DNS und Keepalive stehen in der Gerätedatei: nach einer Änderung das Gerät neu anlegen oder die Datei von Hand anpassen.

Voraussetzung: Admin-Datenbank (Webinterface), `/dev/net/tun`, iproute2, nftables. Läuft auch im RAM-Disk-Image.

## Tarnung als HTTPS (HTTP/3 auf 443)

Normales WireGuard ist verschlüsselt und für Portscanner stumm, per DPI aber als WireGuard erkennbar. Für Netze, die das drosseln oder sperren (Hotel, Firma, manche Länder), gibt es denselben Zugang zusätzlich **getarnt als Webseite mit HTTP/3**:

- Die Box spricht auf **UDP 443 QUIC/HTTP/3** und auf **TCP 443 HTTPS** – wie jede moderne Webseite (mit `Alt-Svc: h3`).
- **Echtes Zertifikat** von Let's Encrypt für deine Domain (DynDNS-Name der Box). Ohne Domain: selbst signiert, die Links tragen dann den Zertifikats-Pin.
- **Fallback-Webseite gegen aktives Probing:** Wer sich nicht anmeldet – Browser, Scanner, die Sonde eines Zensors, auch mit falschem Passwort –, bekommt nur die Webseite: eine eingebaute Seite, ein eigenes Verzeichnis oder eine **echte Webseite, die durchgereicht wird** (am überzeugendsten).
- Protokoll **Hysteria-2-kompatibel** (eigene Implementierung in `internal/hy2`): TCP über QUIC-Streams, UDP über QUIC-Datagramme. Kein TCP-über-TCP, Netzwechsel überlebt QUIC per Connection-Migration.
- Die Verbindungen öffnet die Box selbst; im Capture-Modus gehen sie in den MPVPN-Tunnel und über die Uplinks. Private Ziele (LAN) nur mit „Zugriff aufs LAN: ja“; Loopback, Link-Local und Multicast nie.
- Ohne die Freigabe „LAN“ erreicht ein Gerät auch die Box selbst nicht, weder über die LAN- noch über ihre öffentliche Adresse. Je Verbindung sind 512 gleichzeitige UDP-Sitzungen möglich (alle Geräte zusammen 2048); danach endet die, die am längsten still war.
- Jedes Gerät des Zugangs für unterwegs bekommt zusätzlich ein **eigenes Passwort** (128 Bit, auf der Box nur als SHA-256). Der Link wird einmal angezeigt; „Neuen HTTP/3-Link erzeugen“ macht den alten ungültig.

**Apps:** sing-box (iOS, Android, macOS, Windows, Linux), Shadowrocket und Stash (iOS), Hiddify, v2rayNG/NekoBox (Android), die offizielle Hysteria-App. Link oder QR-Code importieren (`hysteria2://passwort@host:443/?sni=…#Name`). Die WireGuard-App kann das nicht – dafür bleibt der normale Zugang.

**Router:** UDP **und** TCP 443 an die Box weiterleiten (TCP für die Webseite und die Let's-Encrypt-Prüfung per TLS-ALPN). Steht schon ein Webserver auf 443, einen anderen Port wählen (dann sieht es weniger nach Webseite aus) und das Zertifikat per HTTP oder DNS prüfen lassen (siehe unten).

Einrichten: Einstellungen → Fernzugang → Zugang für unterwegs → **Tarnung als HTTPS**: an, Domain, Webseite, Speichern. Neue Geräte zeigen dann neben dem WireGuard-QR-Code auch den HTTP/3-QR-Code; bestehende Geräte über „Neuen HTTP/3-Link erzeugen“.

```sh
mpvpn-pro -set rw_h3=yes -set rw_h3_domain=home.example.org -set rw_h3_masquerade=https://www.example.org
mpvpn-pro -rw-link iPhone            # neues Passwort, hysteria2://-Link ausgeben
mpvpn-pro -rw-link iPhone | qrencode -t ansiutf8
mpvpn-pro -set rw_h3_domain=none     # selbst signiert (Link mit Pin)
mpvpn-pro -set rw_h3_masquerade=builtin
```

```yaml
roadwarrior:
  http3:
    enabled: false
    port: 443            # UDP (QUIC) und TCP (HTTPS)
    domain: ""           # Let's-Encrypt-Name; leer = selbst signiert
    masquerade: ""       # leer = eingebaute Seite, https://… = durchreichen, /pfad = Verzeichnis
    https: true          # Webseite auch über TCP (für TLS-ALPN nötig)
    acme: ""             # tls-alpn | http | dns; leer = tls-alpn auf 443, sonst http
    email: ""            # optional (Let's Encrypt verschickt keine Ablauf-Hinweise mehr)
    staging: false       # Testzertifikate (zum Ausprobieren)
    dns_provider: ""     # bei acme: dns – cloudflare | desec | duckdns | hook
    dns_token_file: ""   # Datei mit dem API-Token (oder verschlüsselt: -set rw_h3_dns_token=…)
    dns_hook: ""         # Skript für dns_provider: hook
    cert_file: ""        # eigenes Zertifikat (z. B. von certbot) statt Let's Encrypt
    key_file: ""
    error_page: ""       # eigene Fehlerseite (HTML); leer = wie nginx
    server_header: ""    # leer = nginx, "-" = keine Server-Kopfzeile
```

Einstellungen: `rw_h3`, `rw_h3_port`, `rw_h3_domain` (`none` = leer), `rw_h3_masquerade` (`builtin` = leer), `rw_h3_https`, `rw_h3_acme` (`auto`), `rw_h3_email`, `rw_h3_staging`, `rw_h3_dns`, `rw_h3_dns_hook`, `rw_h3_cert`, `rw_h3_key`, `rw_h3_error_page` (Pfade: `none` = leer), `rw_h3_server` (`nginx` = Standard, `-` = keine); dazu das Geheimnis `rw_h3_dns_token` (nur schreibbar, verschlüsselt gespeichert, `none` löscht). API: `POST /api/roadwarrior/h3link` (`{"name"}` → Link + QR). Zertifikate und ACME-Konto liegen unter `<Statusverzeichnis>/h3`. Die Firewall markiert eingehende Verbindungen auf UDP/TCP 443 (bei der HTTP-Prüfung auch TCP 80), damit die Antworten über das WAN statt in den Tunnel gehen.

### Echtes Zertifikat (Let's Encrypt)

> Einfacher geht es über das Menü **Zertifikate** ([zertifikate.md](zertifikate.md)): ein Zertifikat für mehrere Dienste, auch mit `*.`-Namen. Ist dort eines für die „Tarnung als HTTPS“ angehakt, das zur Domain passt, gilt es statt der Einstellungen hier.

Voraussetzung: ein Name, der auf die öffentliche Adresse zeigt (DynDNS, z. B. `home.example.org` oder `meinebox.duckdns.org`), eingetragen als **Domain**. Die Box holt das Zertifikat beim Start selbst, zeigt Aussteller und Ablaufdatum an (Webinterface und `-rw-list`) und erneuert es rechtzeitig (30 Tage vor Ablauf). Schlägt es fehl, steht der Grund im Status, und die Box versucht es mit wachsendem Abstand erneut (5 Minuten bis 1 Stunde); bis zum ersten Zertifikat kommen keine TLS-Verbindungen zustande.

Wie Let's Encrypt prüft, dass dir der Name gehört (**Prüfung durch Let's Encrypt** bzw. `rw_h3_acme`):

| Prüfweg | Was offen sein muss | Wann |
|---|---|---|
| `tls-alpn` | TCP 443 → Box | Standard, wenn der Zugang auf Port 443 läuft |
| `http` | TCP 80 → Box | anderer Port als 443 oder TCP 443 belegt; die Box beantwortet auf Port 80 nur die Prüfung und leitet sonst auf https um |
| `dns` | **nichts** | hinter **CGNAT/DS-Lite**, ohne TCP-Weiterleitung, oder wenn nur UDP 443 offen sein soll |

**DNS-Prüfung:** Die Box legt den TXT-Eintrag `_acme-challenge.<domain>` selbst an und entfernt ihn danach. Unterstützt:

- **Cloudflare** – API-Token mit Recht „Zone → DNS → Bearbeiten“ für die Zone.
- **deSEC** (`desec.io`, kostenlos, auch DynDNS unter `dedyn.io`) – Token aus dem Konto.
- **DuckDNS** (`*.duckdns.org`) – der Konto-Token.
- **Eigenes Skript** (`hook`) für jeden anderen Anbieter: wird als `skript present _acme-challenge.<domain> <wert>` und `skript cleanup …` aufgerufen; Exit-Code 0 = ok.

```sh
# DynDNS bei deSEC, nichts am Router freigeben außer UDP 443:
mpvpn-pro -set rw_h3_domain=meinebox.dedyn.io -set rw_h3_acme=dns -set rw_h3_dns=desec
mpvpn-pro -set rw_h3_dns_token=DEIN_TOKEN      # verschlüsselt gespeichert, nie wieder angezeigt
mpvpn-pro -set rw_h3_email=ich@example.org     # optional
mpvpn-pro -rw-list                             # zeigt: certificate: letsencrypt (dns), …, valid until …

# Zum Ausprobieren erst mit Testzertifikaten (keine Limits), danach wieder aus:
mpvpn-pro -set rw_h3_staging=yes
mpvpn-pro -set rw_h3_staging=no

# Eigenes Zertifikat (z. B. von certbot auf einem anderen Rechner); wird bei Änderung neu geladen:
mpvpn-pro -set rw_h3_cert=/etc/ssl/fullchain.pem -set rw_h3_key=/etc/ssl/privkey.pem
```

Nach einem Wechsel auf das echte Zertifikat die HTTP/3-Links der Geräte **neu erzeugen** – die alten tragen den Pin des selbst signierten Zertifikats.

### Keine Spuren von MPVPN

Wer die Adresse im Browser öffnet, scannt oder sich mit falschem Passwort anzumelden versucht, sieht eine gewöhnliche nginx-Webseite:

- **Eingebaute Seite** = die Standardseite „Welcome to nginx!“, Kopfzeile `Server: nginx`; andere Methoden als GET/HEAD → 405 wie bei nginx.
- **Fehlerseiten** (404, 405, 502 …) im nginx-Stil – oder deine **eigene Fehlerseite**: eine HTML-Datei (`rw_h3_error_page`), `{{status}}` wird durch den Code ersetzt. Gilt für die eingebaute Seite und für ein Verzeichnis; bei einer durchgereichten Webseite kommen deren eigene Fehlerseiten, nur wenn sie nicht erreichbar ist, die eigene 502.
- **Verzeichnis als Webseite:** keine Verzeichnislisten, Verzeichnisse ohne `index.html` → 404.
- **Server-Kopfzeile** frei wählbar (`rw_h3_server`, z. B. `Apache`, oder `-` für keine).
- **Anmeldung:** ein falsches Passwort wird genau wie eine normale Anfrage an die Webseite beantwortet – nicht von „kein Passwort“ unterscheidbar.
- **Zertifikat:** das echte von Let's Encrypt; das selbst signierte enthält nur den öffentlichen Namen (kein „MPVPN“, kein Hostname, keine LAN-Adressen, zufälliges Ausstellungsdatum). Ältere selbst signierte Zertifikate mit solchen Angaben werden beim Start automatisch ersetzt (dann Links neu erzeugen). Dasselbe gilt für neu erzeugte Zertifikate des Obfuscation-Relays.

Was bleibt: Wer sehr genau hinsieht, kann am TLS- und QUIC-Verhalten erkennen, dass ein Go-Programm antwortet (wie bei Caddy oder anderen Go-Webservern) – nicht aber, dass es MPVPN ist.

Grenzen: Netze, die UDP/QUIC ganz sperren, lassen nur noch TCP 443 durch – dort gibt es bisher nur die Webseite, keinen Tunnel (Ausweichweg über TCP ist ein offener Roadmap-Punkt). Für Laptops gibt es zusätzlich `mpvpn-obfs` ([obfuscation-mac.md](obfuscation-mac.md)).

## Telegram über diesen Zugang

Die Box kann im Tunnel einen Proxy nur für Telegram anbieten, auf Wunsch mit einem Geräteprofil, das sonst nichts umleitet, und hinter der Tarn-Webseite einen Zugang für Telegram ohne VPN-App: [telegram-proxy.md](telegram-proxy.md).

## Tests

- `internal/mgmtwg`: Gerätedatei (PSK, MTU, DNS, `0.0.0.0/0, ::/0`, Keepalive), PSK nur im verschlüsselten Speicher, getrennt von den Management-Geräten. Ende zu Ende mit echter TUN-Schnittstelle: Gerät mit PSK erreicht die Box über `mpvpn-rw` (MTU 1280), dasselbe Gerät **ohne** PSK bekommt keinen Handshake; Ausschalten entfernt die Schnittstelle.
- PSK-Dienst (`internal/mgmtwg/psk_test.go`, Ende zu Ende mit echter TUN-Schnittstelle): MPVPN-Uplink mit der Gerätedatei holt den Schlüssel, Neustart von Gerät und Box, Erneuerung, neues Gerät stört bestehende Sitzungen nicht; abgelehnt werden falscher PSK, fremde Geräteidentität, schon benutzter Schlüssel, falscher Pin, X25519 ohne ML-KEM und TLS 1.2; entferntes Gerät ist auch mit kurzlebigem Schlüssel gesperrt.
- `internal/stack`: Regeln für `mpvpn-rw` (nur DNS/Ping auf der Box, vor der LAN-Freigabe; nur in den Tunnel bzw. mit LAN nie ins WAN; Eingangsmarke für die WireGuard-Ports), geprüft mit `nft -c`.
- `internal/web`: API mit Prüfung von MTU, privatem Netz, Überschneidung und Port; PSK erscheint nie in der Statusabfrage; DNS zurück auf die Box.
- UI-Test: Karte, Hinweis ohne Capture, Speichern, Gerät mit QR, PSK und Download, entfernen.
- `internal/hy2`: Varint, TCP-Anfrage, UDP-Fragmente (auch ungeordnet); Ende zu Ende mit eigenem Client: Webseite über HTTPS (mit Alt-Svc) und HTTP/3, falsches Passwort sieht nur die Webseite, TCP vor der Anmeldung wird nicht weitergeleitet, Anmeldung (233), TCP-Echo, LAN-Ziel abgewiesen, UDP-Echo mit 3000 Bytes (fragmentiert in beide Richtungen).
- Interop (20.12.2026) mit dem offiziellen Client `github.com/apernet/hysteria/core/v2` v2.14.1: Anmeldung, TCP-Echo, UDP 3000 Bytes fragmentiert – alles ok; falsches Passwort → „authentication error, HTTP 404“ (also nur die Webseite). Manuell: `HY2_INTEROP=1 go test -run TestRunServer ./internal/hy2`.
- `internal/hy2` Tarnung: keine Antwort (eingebaute Seite, Verzeichnis mit eigener Fehlerseite, falsches Passwort über HTTP/3) enthält „mpvpn“, „hysteria“, Go-Fehlertexte oder den Hostnamen; Fehler im nginx-Stil, keine Verzeichnisliste, POST → 405; das selbst signierte Zertifikat enthält nur den Namen; alte Zertifikate werden ersetzt.
- Let's Encrypt gegen den ACME-Testserver Pebble (21.12.2026): TLS-ALPN, HTTP und DNS (über ein Hook-Skript) stellen jeweils ein Zertifikat aus. Manuell: `HY2_PEBBLE=<pebble-bin> HY2_PEBBLE_SRC=<pebble-quelle> go test -run ACMEPebble ./internal/hy2`.
- Noch offen: Live-Test auf Alpine mit echtem Handy über Mobilfunk (WireGuard-App und sing-box).
