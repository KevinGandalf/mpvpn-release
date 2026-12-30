# Zertifikate von Let's Encrypt

> Stand 30.12.2026. `internal/certs`, Menü **Zertifikate**.

Die Box stellt Zertifikate aus, erneuert sie von selbst und setzt sie ohne Neustart ein für

| Dienst | `use` | Hinweis |
|---|---|---|
| Webinterface | `admin` | gilt beim Aufruf über einen Namen aus dem Zertifikat; über IP-Adresse oder andere Namen kommt weiter das bisherige Zertifikat |
| Tarnung als HTTPS (HTTP/3) | `h3` | passt die Domain des Zugangs nicht zum Zertifikat, wird sie auf dessen ersten Namen gesetzt; HTTP/3-Links danach neu erzeugen |
| Obfuscation-Relay | `obfs` | ebenso mit `obfs_domain`; ein Wechsel der Domain wirkt nach einem Neustart des Dienstes, Geräte brauchen den neuen Client-Abschnitt (ohne `Pin`) |

Ohne Zertifikat ändert sich nichts: Das Webinterface nutzt sein selbst erstelltes, HTTP/3-Zugang und Relay ihre eigenen Einstellungen.

## Prüfung

| | Was nötig ist | Namen mit `*.` |
|---|---|---|
| `dns` | API-Token des DNS-Anbieters; kein offener Port, geht hinter CGNAT und nur im LAN | ja |
| `http` | TCP 80 muss die Box aus dem Internet erreichen. Der Port ist nur während der Prüfung offen; unter OpenWrt belegt ihn meist `uhttpd` | nein |

DNS-Anbieter:

- **Cloudflare**: API-Token mit „Zone → DNS → Bearbeiten“.
- **Hetzner**: API-Token eines Projekts der Hetzner Console (Lesen & Schreiben). Die alte DNS Console wird nicht unterstützt.
- **deSEC**, **DuckDNS** (nur ein Name je Zertifikat).
- **Eigenes Skript** (`hook`): `skript present|cleanup _acme-challenge.<domain> <wert>`, Exit-Code 0 = ok. Bei `example.org` zusammen mit `*.example.org` wird es zweimal mit demselben Namen und verschiedenen Werten aufgerufen; beide müssen gleichzeitig bestehen.

**Anbieter ohne API (Alias):** Einmalig einen CNAME anlegen, die Prüfung läuft dann über eine zweite Domain bei einem unterstützten Anbieter:

```
_acme-challenge.box.example.org.  CNAME  _acme-challenge.meinebox.dedyn.io.
```

Im Formular unter „DNS-Anbieter nicht in der Liste?“ `meinebox.dedyn.io` eintragen, als Anbieter deSEC mit dessen Token.

## Webinterface im Heimnetz

Der Name muss auf die LAN-Adresse der Box zeigen, etwa als A-Eintrag `box.example.org → 192.168.178.36` beim DNS-Anbieter oder als Eintrag im Router. Manche Router (FRITZ!Box) unterdrücken Antworten mit privaten Adressen; dort den Namen beim DNS-Rebind-Schutz als Ausnahme eintragen. Das Webinterface bleibt durch die Firewall auf lokale Netze beschränkt.

Sicherheitsschlüssel (FIDO2) sind an den Namen gebunden und müssen unter dem neuen Namen noch einmal angelegt werden. Alle Namen im Zertifikat stehen öffentlich in den Certificate-Transparency-Logs; mit `*.example.org` bleibt der einzelne Name verborgen.

## Erneuerung

- Nach zwei Dritteln der Laufzeit: bei 90 Tagen 30 Tage vor Ablauf. Let's Encrypt stellt ab dem 10.02.2027 auf 64 Tage um und 2028 auf 45; die Box richtet sich nach dem jeweiligen Zertifikat.
- Schlägt sie fehl, bleibt das alte Zertifikat in Betrieb. Neue Versuche folgen nach 5, 10, 20 … Minuten, höchstens alle 12 Stunden, auch über Neustarts hinweg. Der Grund steht im Menü und in `-cert-list`.
- „Jetzt erneuern“ geht frühestens einen Tag nach der letzten Ausstellung (Mengengrenzen von Let's Encrypt).
- **Nur testen** holt ein Testzertifikat. Es wird nie eingesetzt und lässt sich danach mit einem Klick durch das echte ersetzen.

## Shell

```sh
mpvpn-pro -cert-add 'domains=box.example.org dns=desec use=admin' < token.txt
mpvpn-pro -cert-add 'domains=box.example.org dns=desec alias=meinebox.dedyn.io use=admin,h3' < token.txt
mpvpn-pro -cert-add 'domains=vpn.example.org use=h3'          # Prüfung per HTTP
mpvpn-pro -cert-add 'domains=vpn.example.org hook=/etc/mpvpn/dns-hook.sh use=h3 test=yes'
mpvpn-pro -cert-list
mpvpn-pro -cert-renew ID
mpvpn-pro -cert-remove ID
```

## Speicherung und API

Schlüssel, API-Tokens und das ACME-Konto liegen verschlüsselt in der Admin-Datenbank und sind Teil der Backups. Die API gibt Token und Schlüssel nie aus. `GET/POST/DELETE /api/certificates`, `POST /api/certificates/renew`. Anfragen an Let's Encrypt und den DNS-Anbieter gehen durch die Tunnel; ist keiner aktiv, über das WAN.

## Tests

- `internal/certs`: Namen, Anbieter-Anfragen, Auswahl je Dienst und Name, Erneuerungszeitpunkt (45 und 90 Tage), wachsende Pausen auch nach Neustart, Geheimnisse.
- Gegen Pebble, die Test-CA von Let's Encrypt (30.12.2026): Name + `*.` per DNS, Prüfung über einen CNAME-Alias, HTTP mit zwei Namen, selbsttätige Erneuerung. Manuell: `HY2_PEBBLE=<bin> HY2_PEBBLE_SRC=<quelle> go test -run Pebble ./internal/certs`.
- Offen: echtes Let's-Encrypt-Zertifikat auf einer Box, echte API von Cloudflare, Hetzner, deSEC und DuckDNS.
