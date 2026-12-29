# Werbeblocker (DNS-Sinkhole)

MPVPN beantwortet DNS-Anfragen im Netz selbst. Der Werbeblocker prüft dabei jeden Namen gegen Blocklisten und gibt für gesperrte Namen `0.0.0.0` zurück: Die Verbindung kommt gar nicht erst zustande. Auf den Geräten ist nichts zu installieren, sie müssen nur MPVPN als DNS-Server benutzen.

Der Filter ist eigener Go-Code in MPVPN. AdGuard Home, Pi-hole oder ein anderer DNS-Server davor sind nicht nötig und würden die Adresse des Geräts verdecken; damit gingen Uplink je VLAN und Geräte-Regeln bei DNS verloren.

Nach der Installation ist der Werbeblocker **aus**.

## Einschalten

Webinterface, Menü **Werbeblocker**: Haken setzen, fertig. Voreingestellt ist die Liste „HaGeZi Normal“. In der Shell:

```sh
mpvpn-pro -config /etc/mpvpn/config.vault -set dns_sinkhole=yes
```

Änderungen gelten sofort. Geräte und Browser merken sich alte Antworten noch eine Weile; ein gerade erlaubter Name geht spätestens nach 30 Sekunden, sofern das Gerät die Gültigkeitsdauer beachtet.

## Listen

| Kennung | Liste | Einträge (Dezember 2026) | Wofür |
|---|---|---|---|
| `hagezi-light` | HaGeZi Light | 101.000 | nur das Nötigste |
| `hagezi-normal` | HaGeZi Normal | 197.000 | Voreinstellung |
| `hagezi-pro` | HaGeZi Pro | 242.000 | strenger, ab und zu eine Ausnahme nötig |
| `hagezi-proplus` | HaGeZi Pro++ | 282.000 | sehr streng |
| `hagezi-threats` | HaGeZi Threat Intelligence (Medium) | 258.000 | zusätzlich: Schadsoftware, Phishing, Betrug |
| `hagezi-doh` | HaGeZi DoH | 3.600 | zusätzlich: verschlüsselte DNS-Dienste, mit denen Geräte den Blocker umgehen |

Die Listen stammen aus [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (GPL-3.0). MPVPN liefert sie nicht mit, sondern lädt sie von dort.

**Eigene Listen:** per https-Adresse oder als eingefügter Text. Verstanden werden ein Name pro Zeile, `*.name`, das hosts-Format (`0.0.0.0 name`) und einfache AdBlock-Zeilen (`||name^`). Andere AdBlock-Regeln (Ausnahmen mit `@@`, Pfade, Elemente, reguläre Ausdrücke) kann ein DNS-Filter nicht umsetzen; sie werden übergangen.

- Ein Eintrag gilt samt Unterdomains. Nur in geladenen Listen im hosts-Format gilt er genau für den Namen.
- Geladen wird 20 Sekunden nach dem Start und danach alle 24 Stunden, **nur durch einen Uplink**, nie über den normalen Anschluss. Schlägt es fehl, bleibt die bisherige Fassung aktiv.
- Die geladenen Listen liegen gepackt neben der Admin-Datenbank (`/var/lib/mpvpn/sinkhole/`) und gelten nach einem Neustart sofort. Das vollständige Löschen des Paranoid-Modus entfernt sie mit.
- Grenzen: 64 MB je Liste, 32 Listen, zusammen 4 Millionen Einträge, 50.000 Einträge je eingefügter Liste.

## Geräte, Subnetze und VLANs

Jedes Gerät, Subnetz und VLAN kann eigene Einstellungen haben: nicht sperren, die allgemeinen Listen, oder eine eigene Auswahl. Dazu kommen auf Wunsch zusätzliche Ausnahmen. Es gilt immer genau ein Eintrag, der genaueste:

1. MAC-Adresse des Geräts
2. IP-Adresse des Geräts
3. kleinstes passendes Subnetz
4. VLAN
5. sonst die allgemeine Auswahl

Eine MAC-Adresse erkennt MPVPN nur bei Geräten im selben Netz, nicht hinter einem weiteren Router. Handys wechseln ihre MAC je WLAN, behalten sie in einem WLAN aber in der Regel bei.

## Ausnahmen und eigene Sperren

Ausnahmen und eigene Sperren gelten für alle und gehen vor den Listen. Widersprechen sie sich, gewinnt der genauere Name (`shop.example.com` vor `example.com`), bei gleichem Namen die Ausnahme.

Funktioniert eine Seite nicht mehr: in der Statistik unter **Zuletzt gesperrt** nachsehen und auf **Erlauben** klicken, oder den Blocker für 5 Minuten **pausieren** und vergleichen. **Prüfen** (Shell: `-sinkhole-check`) sagt, welche Liste einen Namen sperrt.

## Statistik

Gezählt wird je halbe Stunde über die letzten 24 Stunden: Anfragen, gesperrte Anfragen, die am häufigsten gesperrten Namen, die Geräte dazu und die letzten Sperren mit Uhrzeit. Ein Klick auf ein Gerät zeigt nur dessen gesperrte Namen. Eine Zusammenfassung steht auf dem Dashboard.

- Alles steht **nur im Arbeitsspeicher** und ist nach einem Neustart leer.
- Browser fragen zu jedem Namen mehrere Record-Arten ab. Gezählt wird nur die A-Anfrage, sonst zählte jeder Aufruf doppelt.
- Der No-Log-Modus (`logging.no_log`) und `dns.top_domains: false` schalten die Statistik ab, `clients.log: false` den Teil je Gerät. Gesperrt wird trotzdem.

## Konfiguration

```yaml
dns:
  sinkhole:
    enabled: true
    lists: [hagezi-normal, Kinder]       # Kennungen, Namen eigener Listen oder https-Adressen
    custom:
      - {name: Kinder, names: [spiele.example, chat.example]}
      - {name: Firma, url: "https://example.com/liste.txt"}
    allow: [shop.example.com]
    deny: [werbung.example.org]
    targets:
      - {target: "02:00:00:00:00:09", enabled: true, lists: [hagezi-pro, Kinder]}
      - {target: 192.168.20.0/24, enabled: true, allow: [spiele.example]}
      - {target: "vlan:30", enabled: false}
    host: false                          # auch Anfragen der Box selbst filtern
    interval: 24h                        # Abstand der Aktualisierung, mindestens 1h
```

Fehlt `lists` bei einem Eintrag unter `targets`, gelten die allgemeinen Listen.

Einstellungen aus dem Webinterface oder mit `-set` gehen vor der Datei. `-` steht für eine leere Liste:

| Einstellung | Wert |
|---|---|
| `dns_sinkhole`, `dns_sinkhole_host` | `yes` / `no` |
| `dns_sinkhole_lists` | Kennungen, durch Komma getrennt |
| `dns_sinkhole_allow`, `dns_sinkhole_deny` | Namen, durch Leerzeichen getrennt |
| `dns_sinkhole_custom`, `dns_sinkhole_targets` | JSON wie oben, z. B. `'[{"target":"vlan:30","enabled":false}]'` |

```sh
mpvpn-pro -config /etc/mpvpn/config.vault -sinkhole-status                      # Listen, Größe, Stand
mpvpn-pro -config /etc/mpvpn/config.vault -sinkhole-check ads.example.com       # Rückgabewert 3 = gesperrt
mpvpn-pro -config /etc/mpvpn/config.vault -sinkhole-check ads.example.com@192.168.1.9
```

Eine Pause kennt nur der laufende Dienst; `-sinkhole-check` berücksichtigt sie nicht.

## OpenWrt

Auf OpenWrt fragt `dnsmasq` MPVPN im Namen aller Geräte im LAN. Der Blocker filtert diese Anfragen, sieht aber nur den Router als Absender. Allgemeine Auswahl, Ausnahmen und eigene Sperren wirken also für das ganze LAN; Einträge und Statistik **je Gerät gibt es nur in VLANs, die MPVPN selbst anlegt**. `dnsmasq` hat außerdem einen eigenen Zwischenspeicher.

## Grenzen

- **Werbung vom selben Server** wie der Inhalt (YouTube, viele Apps von Facebook und Instagram, Twitch) lässt sich per DNS nicht sperren.
- **Geräte mit eigenem DNS:** DNS über Port 53 fängt MPVPN im Gateway-Betrieb ab, egal welcher Server eingetragen ist. DoT (Port 853) und rund 50 bekannte DoH-Dienste sind gesperrt, die Liste `hagezi-doh` sperrt mehr. Ein unbekannter DoH-Dienst oder fest eingebaute IP-Adressen umgehen den Blocker.
- **Router als DNS-Server:** Ein Gerät, das den Router im selben Netz direkt fragt, kommt bei MPVPN nicht vorbei. Der [Leak-Test](leak-schutz.md) zeigt das.
- Verstecken sich Tracker hinter einem CNAME der besuchten Seite, erkennt MPVPN das an der Antwort und sperrt sie.

## Technik

- `internal/sinkhole`: Listen lesen, Auswahl je Gerät, Laden, Statistik. `internal/dns/sinkhole.go`: Anbindung an den Resolver, UDP und TCP. `internal/web/sinkholeapi.go`: `/api/sinkhole`.
- Namen werden als sortierte 64-Bit-Hashes gehalten, 8 Byte je Eintrag. „HaGeZi Pro“ belegt rund 2 MB, alle sechs Listen zusammen rund 10 MB Arbeitsspeicher und 7,5 MB auf dem Datenträger. Eine Suche dauert unter einer Mikrosekunde.
- Gesperrte A-Anfragen bekommen `0.0.0.0` mit 30 Sekunden Gültigkeit, andere Record-Arten eine leere Antwort. AAAA beantwortet MPVPN immer leer.
