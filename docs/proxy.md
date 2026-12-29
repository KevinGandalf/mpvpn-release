# Web-Proxy für das Netzwerk

> Stand 29.12.2026. Eigener Proxy in Go, ohne Squid und ohne weiteren Dienst (`internal/webproxy`).

Der Proxy nimmt Anfragen der Geräte in LAN und VLANs an und schickt sie durch die Uplinks. Er ist ab Werk **aus**. Nötig ist er nicht: Geräte, die MPVPN als Gateway benutzen, laufen auch ohne ihn durch die Tunnel. Er hilft

- Geräten, deren Gateway **nicht** MPVPN ist (nur ihr Web-Verkehr läuft dann durch die Tunnel),
- bei Regeln nach Domain: Der Proxy kennt den Namen immer, auch wenn das Gerät einen anderen DNS-Server benutzt,
- bei mehrfachen Downloads über HTTP (Paketquellen, manche Updates) durch den Zwischenspeicher.

## Was er macht

| | |
|---|---|
| HTTP | wird weitergeleitet, auf Wunsch aus dem Zwischenspeicher beantwortet |
| HTTPS | läuft per `CONNECT` als Tunnel durch und wird **nie entschlüsselt**; daher auch kein Zwischenspeicher und kein Virenscan für HTTPS |
| Uplink | wie ohne Proxy: Geräte-Regeln, Domain-Regeln, Split DNS, Uplinks und Fallback des VLANs, Ausweichen bei Ausfall |
| DNS | Namen werden so aufgelöst, als hätte das Gerät selbst gefragt. Was MPVPNs DNS für das Gerät sperrt, sperrt auch der Proxy |
| Webseiten sehen | nur den VPN-Ausgang; der Proxy fügt keine Kopfzeilen (`Via`, `X-Forwarded-For`) hinzu |

**Nicht erreichbar** über den Proxy sind alle privaten und lokalen Adressen (LAN, andere VLANs, die Box selbst, Tailnet), auch wenn ein Name im Internet darauf zeigt. Isolierte VLANs bleiben dadurch isoliert. Ebenso gesperrt sind IPv6-Ziele, Ports außerhalb von `ports` und – solange `dns.allow_doh`/`allow_dot` aus sind – bekannte öffentliche DoH/DoT-Server. Aus dem Internet ist der Port zu.

**Kein Umgehen des VPN:** Fallen alle erlaubten Uplinks aus, meldet der Proxy einen Fehler (502). Die PAC-Datei enthält absichtlich kein `DIRECT` als Ausweg, sonst ginge ein Gerät mit anderem Gateway bei einer Störung am VPN vorbei.

## Einrichten

**Webinterface:** Menü **Proxy** → Schalter an. Dort stehen je Netz die Proxy- und die PAC-Adresse, dazu Zahlen und die Geräte.

**Config:**

```yaml
proxy:
  enabled: true
  port: 3128                    # Standard
  dhcp: true                    # PAC-Adresse per DHCP verteilen (Option 252)
  networks: [lan, "10"]         # LAN und VLAN 10; leer = alle Netze
  cache_mb: 64                  # Zwischenspeicher im RAM, 0 = aus
  ports: "80,443,1024-65535"    # erlaubte Zielports
```

**Shell** (gilt sofort): `mpvpn-pro -set proxy=yes -set proxy_dhcp=yes -set proxy_networks=lan,10`, außerdem `proxy_port`, `proxy_cache_mb`, `proxy_ports`; `proxy_networks=all` gibt alle Netze frei.

Auf Systemen mit **firewalld** (Alma/Rocky) den Port zusätzlich öffnen: `firewall-cmd --permanent --add-port=3128/tcp && firewall-cmd --reload`.

## Geräte einrichten

| Weg | Adresse |
|---|---|
| automatisch per DHCP | nichts eintragen; am Gerät muss die automatische Proxy-Suche an sein |
| PAC-Datei von Hand | `http://<Adresse der Box im Netz>:3128/proxy.pac` |
| Proxy von Hand | Adresse der Box im Netz, Port 3128, ohne Anmeldung |

Mit `dhcp: true` geben MPVPNs DHCP-Server (LAN und VLANs) die Adresse der PAC-Datei an Geräte weiter, die danach fragen (Option 252, „WPAD“). Das ist nur ein Angebot, **kein Zwang**: Das Gerät entscheidet, ob es sie benutzt.

- **Windows:** Einstellungen → Netzwerk und Internet → Proxy → „Einstellungen automatisch erkennen“.
- **macOS:** Systemeinstellungen → Netzwerk → Details → Proxys → „Automatische Proxy-Entdeckung“.
- **iPhone/iPad:** WLAN → (i) → Proxy konfigurieren → „Automatisch“, URL leer lassen oder die PAC-Adresse eintragen.
- **Android** unterstützt die Verteilung per DHCP nicht: im WLAN die PAC-Adresse oder den Proxy eintragen.
- **Firefox** benutzt je nach Einstellung den Proxy des Systems oder seinen eigenen.
- **Linux:** meist über Umgebungsvariablen: `http_proxy=http://192.168.1.2:3128 https_proxy=http://192.168.1.2:3128`.

Ob ein Browser die Adresse per DHCP übernimmt, hängt von Browser und Betriebssystem ab. Wo es nicht klappt, die PAC-Adresse von Hand eintragen.

Nicht jede App hält sich an den eingestellten Proxy. Solche Verbindungen gehen den normalen Weg über das Gateway des Geräts.

Namen wie `wpad`, die sich ein Gerät selbst per DHCP gibt, löst MPVPNs DNS nicht auf. So kann sich kein Gerät als Proxy der anderen ausgeben.

**Ausschalten:** Geräte, die den Proxy noch eingestellt haben, versuchen ihn weiter, bis sie die Einstellung neu holen (Netz neu verbinden) oder du sie dort entfernst.

## Zwischenspeicher

Nur im Arbeitsspeicher, höchstens `cache_mb` und nie mehr als ein Achtel des RAM. Gespeichert werden nur vollständige Antworten (200) auf einfache HTTP-Abrufe ohne Cookies und Anmeldung, wenn der Server es erlaubt. Ohne Ablaufzeit fragt der Proxy jedes Mal nach, ob sich etwas geändert hat. Ein einzelnes Objekt darf höchstens ein Viertel des Speichers belegen; für große Downloads `cache_mb` also entsprechend erhöhen. VLANs mit eigenen Uplinks haben einen getrennten Bestand.

`logging.no_log` schaltet den Zwischenspeicher und die Zahlen je Gerät ab. Besuchte Adressen speichert der Proxy auch sonst nicht im Protokoll. Panik-Knopf und Beenden leeren den Speicher.

## Grenzen

- Keine Anmeldung mit Benutzername und Passwort; wer den Proxy benutzen darf, bestimmt das Netz.
- Nur Web-Verkehr und andere TCP-Verbindungen, die Programme über einen HTTP-Proxy schicken. HTTP/3 (UDP) benutzen Browser über den Proxy nicht, sie weichen auf HTTP/2 aus.
- Der Port darf keinem anderen Dienst der Box gehören (Webinterface, SSH, DNS, HTTPS-Zugang). Sonst startet der Proxy nicht und zeigt den Grund an.
- Je Gerät höchstens 512 gleichzeitige Anfragen und 1024 offene Verbindungen. Tunnel ohne Verkehr werden nach `limits.tcp_idle_timeout` (Standard 5 min) geschlossen.

## Tests

`go test ./internal/webproxy` und Ende zu Ende mit dem echten Programm: `BIN=./mpvpn-pro sh tests/proxy-e2e.sh` (root, Netzwerk-Namespaces; zwei Anbieter, LAN, isoliertes VLAN, DHCP mit `udhcpc`). Mit echten Windows-, Apple- und Android-Geräten ist die Verteilung per DHCP noch nicht getestet.
