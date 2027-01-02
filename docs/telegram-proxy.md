# Telegram-Proxy

> Stand 02.01.2027. Eigener Proxy in Go (`internal/tgproxy`), ohne fremden Dienst und ohne öffentliche Proxys.

Die Box stellt einen eigenen Proxy für Telegram bereit. Er erreicht **nur die Server von Telegram** und geht **immer durch VPN-Tunnel** hinaus. Ab Werk ist er aus.

## Zwei Wege, einzeln oder zugleich

| | Nur über VPN | Von außen |
|---|---|---|
| `tg_mode` | `vpn` | `web` (beides: `both`) |
| Wer kommt hin | Geräte, die per WireGuard mit der Box verbunden sind ([Zugang für unterwegs](roadwarrior.md)), auf Wunsch auch das Heimnetz | jeder mit einem persönlichen Link, ohne VPN-App |
| Technik | SOCKS5 auf `10.255.78.1:1080`, im Tunnel | Telegrams Proxy-Typ „WEB“: HTTPS auf TCP 443 hinter der Tarn-Webseite |
| Aus dem Internet sichtbar | nichts (die Firewall hält den Port zu) | eine gewöhnliche Webseite |
| Zugang | der WireGuard-Schlüssel des Geräts, kein Passwort | eigener Schlüssel je Person, einzeln sperrbar, auf Wunsch befristet |
| Nötig | Zugang für unterwegs an | dazu HTTP/3-Zugang mit HTTPS auf Port 443 und eine **Domain mit echtem Zertifikat** |

Warum nicht SOCKS5 über HTTP/3? Das kann keine Telegram-App. Der Typ „WEB“ ist der Weg, den Telegram selbst für Verbindungen vorgesehen hat, die wie normales HTTPS aussehen.

## Tunnel wählen

Je Weg getrennt:

- **Tunnel:** nichts ausgewählt heißt alle VPN-Tunnel, sonst nur die genannten.
- **Verteilung:** wie eingestellt verteilt, oder feste Reihenfolge (immer der erste gesunde der Liste).
- **Ausfall:** Sind alle gewählten Tunnel weg, **hält der Proxy an**. Mit „andere VPN-Tunnel erlauben“ springt ein anderer VPN-Tunnel ein. Direkt ins Internet geht er nie, `direct` wird auch in der Config abgelehnt.

Domain- und Geräteregeln gelten für den Proxy nicht, nur diese Auswahl. Eine Änderung der Auswahl beendet laufende Verbindungen; Telegram verbindet sich von selbst neu.

## Einrichten: nur über VPN

1. Menü **Telegram** → **Nur über VPN**. Der Zugang für unterwegs (Einstellungen) muss an sein.
2. Hat das Gerät schon ein WireGuard-Profil dieser Box, reicht es. Sonst **Gerät nur für Telegram** anlegen: Dieses Profil führt nur zum Proxy, alles andere auf dem Gerät läuft daran vorbei.
3. WireGuard verbinden, dann den Link oder QR-Code unter **Proxy in Telegram eintragen** öffnen und in Telegram verbinden.

**Android:** Soll nur Telegram durch den vollen Tunnel gehen, im normalen Profil der WireGuard-App unter „Anwendungen“ nur Telegram auswählen. Dann laufen auch Anrufe darüber, ganz ohne Proxy.

**Auch für Geräte im Heimnetz** öffnet denselben Proxy für das LAN (Adresse der Box im LAN, Port 1080). Isolierte VLANs bleiben ausgeschlossen. Mit **firewalld** (Alma/Rocky) den Port zusätzlich öffnen: `firewall-cmd --permanent --add-port=1080/tcp && firewall-cmd --reload`.

## Einrichten: von außen

1. Den [HTTP/3-Zugang](roadwarrior.md#tarnung-als-https-http3-auf-443) mit Domain, Port 443 und HTTPS einschalten und warten, bis das echte Zertifikat da ist. TCP 443 am Router zur Box leiten.
2. Menü **Telegram** → **Von außen** oder **Beides**. Fehlt etwas, steht dort, was.
3. Unter **Zugänge** je Person einen Zugang erstellen. Link und QR-Code erscheinen **nur einmal**. Auf dem Gerät öffnen, in Telegram verbinden.

Nötig ist eine Telegram-App mit dem Proxy-Typ „WEB“: Desktop ab 7.1, Android ab 12.10.4, iOS ab 13.0 (Angaben zu Android und iOS aus einer fremden Anleitung).

**Sperren** wirkt sofort: Laufende Verbindungen enden, der Link führt danach nur noch auf die Webseite.

## Shell und Config

```sh
mpvpn-pro -set tg_mode=both -set tg_vpn_uplinks=all -set tg_web_uplinks=mullvad-se,ivpn-ch -set tg_web_ordered=yes
mpvpn-pro -tg-add Anna               # Zugang von außen, gibt den Link aus
mpvpn-pro -tg-add Gast -tg-days 7    # befristet
mpvpn-pro -tg-list
mpvpn-pro -tg-remove Gast
```

```yaml
telegram:
  mode: both                    # off (Standard) | vpn | web | both
  port: 1080                    # SOCKS5
  lan: false                    # SOCKS5 auch für das Heimnetz
  vpn: {uplinks: [mullvad-se]}  # leer = alle VPN-Tunnel
  web: {uplinks: [mullvad-se, ivpn-ch], ordered: true, fallback: false}
```

Alle Einstellungen gelten sofort. Die Zugänge liegen verschlüsselt in der Admin-Datenbank, nicht in der Config.

## Sicherheit

- **Ziele:** nur Telegrams eigene IPv4-Netze (Liste von `core.telegram.org/resources/cidr.txt`) und die Ports 80, 443 und 5222. Namen werden nicht aufgelöst, IPv6 wird abgelehnt. Heimnetz und Box sind über den Proxy nicht erreichbar.
- **Inhalt:** Nachrichten sind zwischen App und Telegram verschlüsselt. Die Box sieht nur, dass und wie viel jemand Telegram benutzt.
- **Zwei Schlösser:** Firewall und Proxy prüfen unabhängig voneinander, woher eine Verbindung kommt.
- **Von außen:** zufälliger geheimer Pfad und 128-Bit-Schlüssel je Person. Wer nichts Gültiges vorzeigt, bekommt die Webseite, auch auf dem geheimen Pfad. Ein echter Schlüssel an falscher Stelle wird mit der normalen 404-Seite beantwortet und nie an eine weitergeleitete Webseite durchgereicht. Die Einmal-Kennungen der Verbindung verfallen nach 2 Minuten, Sitzungen nach 2 Minuten Stille.
- **Grenzen gegen Überlastung:** je Zugang 8 Sitzungen mit je 64 Verbindungen, insgesamt 64 Sitzungen; feste Obergrenzen für Puffer. Für SOCKS5 128 Verbindungen je Gerät.
- **Protokoll:** Ziele und Schlüssel stehen nie im Log. Mit `no_log` zeigt die Seite auch keine Zeiten und Datenmengen je Zugang.
- **Notfall:** Die Notfall-Aktion schaltet beide Wege ab.

## Grenzen

- **Anrufe** laufen über keinen Typ von Telegram-Proxy verlässlich. Dafür das volle WireGuard-Profil benutzen.
- Der Link für „von außen“ ist ein Schlüssel. Wer ihn weitergibt, gibt den Zugang weiter.
- Telegram sieht den VPN-Ausgang, kennt das Konto aber weiterhin. Anonym macht der Proxy nicht.
- Manche Anbieter-Ausgänge sind bei Telegram gedrosselt oder gesperrt; dann hilft ein anderer Tunnel.
- Bei einer Änderung am Protokoll „WEB“ durch Telegram braucht MPVPN ein Update.

## Technik

- `socks.go`: SOCKS5 (RFC 1928), nur `CONNECT`.
- `web.go`, `session.go`, `frame.go`, `bridge.html`: Serverseite des WEB-Protokolls Version 1 mit Basispfad, Übertragungsart `https`. Nach der Beschreibung in [telegramdesktop/tproxy-server](https://github.com/telegramdesktop/tproxy-server) neu geschrieben, kein Code übernommen.
- `mtproto.go`: Transport-Verschleierung von MTProto zur App und zu Telegram.
- `stack.Ingress.DialPool`: Verbindung über die gewählten Tunnel, nie daran vorbei.
- Die Serveradressen der Rechenzentren und die Netze sind fest im Programm. Ändert Telegram sie, braucht es ein Update.

## Tests

`go test ./internal/tgproxy` und Ende zu Ende mit dem echten Programm: `BIN=./mpvpn-pro sh tests/telegram-e2e.sh` (root, Netzwerk-Namespaces): nachgestelltes Telegram, zwei Anbieter, ein Handy im WireGuard-Tunnel und ein echter Chromium als Telegrams WebView.

**Noch nicht getestet:** die echten Telegram-Apps auf iPhone, Android und Rechner, die echten Server von Telegram und ein echtes Mobilfunknetz. Chromium benutzte im Test HTTP/2.
