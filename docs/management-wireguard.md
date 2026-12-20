# Fernzugang über Management-WireGuard (optional)

> Stand 08.11.2026. Webinterface und SSH der Box von unterwegs – ohne sie ins Internet zu stellen.

## Idee

Das Webinterface (Port 8443) und SSH antworten nur dem LAN; aus dem Internet sind sie gesperrt (Tabelle `inet mpvpn_in`). Wer trotzdem von unterwegs an die Box will, öffnet **keinen** Port für das Webinterface, sondern schaltet den Management-WireGuard ein:

- Die Box betreibt einen eigenen kleinen WireGuard-Server, Schnittstelle `mpvpn-mgmt`, Netz z. B. `10.255.77.0/24` (Box = `.1`).
- Jedes Gerät (MacBook, iPhone …) bekommt **einen eigenen Schlüssel** und eine feste Adresse. Die Datei bzw. der QR-Code wird beim Anlegen **einmal** angezeigt; auf der Box liegt nur der öffentliche Schlüssel.
- Auf dem Gerät läuft nur das Tunnelnetz über die Verbindung (`AllowedIPs = 10.255.77.0/24`), der übrige Verkehr bleibt unverändert.
- Von außen offen ist nur ein UDP-Port. WireGuard antwortet nicht auf unbekannte Schlüssel – für einen Portscanner ist der Port stumm.
- **Optional:** Das Webinterface lässt sich ganz auf den Tunnel beschränken. Dann kommt man auch aus dem LAN nicht mehr heran, nur noch über `mpvpn-mgmt` und von der Box selbst.

Pakete an den Tunnel-Port werden beim Eingang markiert (seit 20.12.2026), damit der strenge rp_filter im Capture-Modus Handshakes aus dem Internet nicht verwirft. Der Antwortverkehr des Tunnels trägt MPVPNs fwmark und geht am VPN vorbei direkt ins Internet (wie die WireGuard-Pakete der Uplinks); der Kill-Switch bleibt unverändert.

## Einrichten (Webinterface)

Einstellungen → **Fernzugang**:

1. **Management-WireGuard: an**, UDP-Port (Standard `51830`), Adresse der Box im Tunnelnetz (Standard `10.255.77.1/24`), **öffentlicher Name/Adresse** (z. B. DynDNS-Name, kommt in die Gerätedateien). Speichern – gilt sofort.
2. **Am Router den UDP-Port an die Box weiterleiten** (FRITZ!Box: Internet → Freigaben → Portfreigabe → Gerät = MPVPN-Box, UDP 51830). Auf Alma/Rocky mit firewalld zusätzlich: `firewall-cmd --permanent --add-port=51830/udp && firewall-cmd --reload`.
3. **Gerät anlegen:** Name eingeben → „Gerät anlegen“. Handy: QR-Code in der WireGuard-App scannen. Mac/PC: „Tunnel aus Datei/Text hinzufügen“ und den Text einfügen. Die Datei wird nur jetzt angezeigt.
4. Tunnel auf dem Gerät aktivieren und `https://10.255.77.1:8443/` öffnen (die Adresse steht oben in der Datei). Die Spalte „Letzte Verbindung“ zeigt, wann das Gerät zuletzt verbunden war.
5. **Optional: Webinterface nur über den Tunnel** („Webinterface aus dem LAN: gesperrt“). Geht erst, wenn mindestens ein Gerät schon einmal verbunden war – sonst könntest du dich aussperren. Das letzte Gerät lässt sich dann nicht löschen, ohne vorher den LAN-Zugang zu erlauben.

**Notausgang:** an der Konsole der Box (Tastatur/Bildschirm bzw. VM-Konsole) `mpvpn-pro -set mgmt_wg_lan=yes` – das Webinterface ist sofort wieder aus dem LAN erreichbar.

## Von der Shell

```sh
mpvpn-pro -set mgmt_wg=yes -set mgmt_wg_endpoint=home.example.org   # einschalten
mpvpn-pro -mgmt-add MacBook > macbook.conf                            # Gerät anlegen, WireGuard-Datei ausgeben
mpvpn-pro -mgmt-list                                                  # Tunnel und Geräte
mpvpn-pro -mgmt-remove MacBook                                        # Gerät entfernen (Schlüssel gilt sofort nicht mehr)
mpvpn-pro -set mgmt_wg_lan=no                                         # Webinterface nur noch über den Tunnel
mpvpn-pro -set mgmt_wg_lan=yes                                        # wieder aus dem LAN
```

Der laufende Dienst übernimmt alles sofort (SIGHUP).

## Konfiguration

```yaml
admin:
  management_wg:
    enabled: false
    port: 51830
    address: 10.255.77.1/24
    endpoint: ""          # öffentlicher Name[:Port] für die Gerätedateien
    lan_access: true      # false: Webinterface nur über den Tunnel
```

Schlüssel der Box (verschlüsselt) und Geräteliste liegen in der Admin-Datenbank. Einstellungen: `mgmt_wg`, `mgmt_wg_port`, `mgmt_wg_address`, `mgmt_wg_endpoint`, `mgmt_wg_lan`. API: `GET/PUT /api/mgmtwg`, `POST /api/mgmtwg/devices` (`{"name"}` → Datei + QR), `DELETE /api/mgmtwg/devices?name=…`.

Voraussetzung: Webinterface, `/dev/net/tun`, iproute2. Läuft auch im RAM-Disk-Image.

## Tests

- `internal/mgmtwg`: Geräte anlegen/entfernen, Adressvergabe, Gerätedatei; Ende zu Ende mit echter TUN-Schnittstelle: ein Gerät (WireGuard im Userspace) erreicht einen Dienst auf der Box-Adresse durch den Tunnel, Handshake im Status, Gerät entfernt → live entfernt, Ausschalten → Schnittstelle weg.
- `internal/stack`: LAN-Sperre steht vor der LAN-Freigabe in `mpvpn_in`.
- `internal/web`: Sperre ohne Gerät bzw. ohne Handshake abgewiesen, auch über `/api/settings`; Gerät mit QR.
- UI-Test: Gruppe Fernzugang, Speichern, Gerät anlegen (Datei + QR einmalig), entfernen.
- Live auf .36 (Alpine, 08.11.2026): eingeschaltet per Shell, Gerät mit `-mgmt-add` angelegt, von einer anderen VM mit `wg-quick` verbunden → Handshake, Webinterface über `https://10.255.77.1:8443` erreichbar. LAN-Sperre: über den Tunnel 200, über das LAN keine Antwort; wieder erlaubt → LAN 200. Danach Gerät entfernt und Tunnel ausgeschaltet.
