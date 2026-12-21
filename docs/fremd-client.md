# Anbieter-Client als Uplink (Fremd-Client-Uplink)

> Stand 21.12.2026. Plan und Machbarkeitsprüfung: [mpvpn-roadmap/docs/fremd-client-uplink.md](https://github.com/KevinGandalf/mpvpn-roadmap/blob/main/docs/fremd-client-uplink.md).

Manche Anbieter bieten ihre eigenen Protokolle nur in ihren eigenen Programmen an, zum Beispiel AdGuard VPN oder NordVPN mit **NordWhisper**. MPVPN baut diese Protokolle nicht nach. Stattdessen startet es den **offiziellen Linux-Client des Anbieters** abgeschottet in einem eigenen Netzwerk-Namespace und schickt die Verbindungen des Uplinks durch dessen Tunnel. Balancing, Failover, Regeln, Split DNS und Kill-Switch gelten wie für jeden anderen Uplink.

| Client | Preset | Anbindung | Auf Alpine |
|---|---|---|---|
| AdGuard VPN CLI | `adguard` | SOCKS5-Server des Clients im Namespace | läuft direkt (statisch gelinkt) |
| NordVPN (NordLynx, **NordWhisper**, OpenVPN) | `nordvpn` | Tunnel des Clients im Namespace | mit `gcompat` und dem kleinen Shim unten |
| beliebiger anderer Client | `custom` | `Mode = tun` oder `socks` | je nach Client |

## Konfiguration

Ein Uplink mit `[Client]`-Profil (Webinterface: Verbindung → **Anbieter-Client**, oder als Konfigurationstext):

```ini
[Client]
Preset   = adguard          # adguard | nordvpn | custom
Location = de               # Land, Stadt oder Server, an den Client durchgereicht (leer: schnellster)
Protocol = quic             # adguard: auto, http2, quic · nordvpn: nordwhisper, nordlynx, openvpn_udp, openvpn_tcp
# Token  = …                # nordvpn: Access-Token aus dem Nord-Konto (wird verschlüsselt gespeichert)
# Binary = /pfad            # Installationsort, wenn nicht der Standard
# DNS    = 103.86.96.100    # tun-Modus: Resolver im Tunnel (nordvpn: Standard 103.86.96.100)
# UDP    = auto             # socks-Modus: auto, proxy, off
```

Eigener Client (z. B. `lightway-client` für einen eigenen Lightway-Server):

```ini
[Client]
Preset = custom
Start  = /etc/mpvpn/fremd/bin/lightway-client --config-file /etc/mpvpn/fremd/lightway.yaml
Mode   = tun                # der Client baut sein TUN im Namespace und setzt die Default-Route
DNS    = 10.125.0.1
```

`Mode = socks` mit `Socks = 127.0.0.1:1080` nimmt stattdessen den SOCKS5-Server des Clients.

## Installation der Clients

Die Clients gehören nicht zu MPVPN (proprietäre Programme der Anbieter) und sind nicht im Image. Sie liegen unter `/etc/mpvpn/fremd/bin/` (Zustandsordner, bleibt auch bei der RAM-Disk erhalten).

**AdGuard VPN** (x86_64, aarch64, armv7):

```sh
V=1.9.3 A=x86_64
wget https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/v$V/adguardvpn-cli-$V-linux-$A.tar.gz
tar xzf adguardvpn-cli-$V-linux-$A.tar.gz
# Signatur prüfen (gnupg): Schlüssel 28645AC9776EC4C00BCE2AFC0FE641E7235E2EC6 von keys.openpgp.org
gpg --verify adguardvpn-cli-$V-linux-$A/adguardvpn-cli.sig adguardvpn-cli-$V-linux-$A/adguardvpn-cli
install -D -m 755 adguardvpn-cli-$V-linux-$A/adguardvpn-cli /etc/mpvpn/fremd/bin/adguardvpn-cli
```

Nach dem Anlegen des Uplinks einmal anmelden (zeigt einen Link für den Browser):

```sh
mpvpn-pro -client-run adguard-de -- adguardvpn-cli login
```

**NordVPN** (Paket `.deb` des Anbieters, entpackt, ohne Paketverwaltung):

```sh
apk add gcompat libgcc libidn2 libnl3 sqlite-libs libxslt
V=6.2.0
wget https://repo.nordvpn.com/deb/nordvpn/debian/pool/main/n/nordvpn/nordvpn_${V}_amd64.deb
mkdir -p /etc/mpvpn/fremd/bin/nordvpn && cd /etc/mpvpn/fremd/bin/nordvpn
ar x ~/nordvpn_${V}_amd64.deb data.tar.gz && tar xzf data.tar.gz && rm data.tar.gz
# Shim für die zwei glibc-Funktionen, die gcompat fehlen (fcntl64, __res_init)
apk add gcc musl-dev
gcc -shared -fPIC -O2 -o /etc/mpvpn/fremd/bin/libmpvpn-glibcshim.so contrib/fremd/glibcshim.c
```

Ohne den Shim bricht `nordvpnd` auf musl mit `fcntl64: symbol not found` ab. MPVPN lädt ihn automatisch (`LD_PRELOAD`), wenn er unter `/etc/mpvpn/fremd/bin/libmpvpn-glibcshim.so` liegt. Das Token steht im Profil (`Token = …`); NordWhisper und Post-Quanten-Verschlüsselung schließen sich bei NordVPN aus, MPVPN schaltet PQ dafür ab.

## Wie es funktioniert

Je Uplink:

1. **Netzwerk-Namespace** `mpvpn-fc-<uplink>`, verbunden mit der Box über ein veth-Paar (`mpfc0` ↔ `mpfc0n`, `10.231.0.0/30`, weitere Uplinks `mpfc1` …). IPv6 ist darin aus.
2. **Eigener Mount-Namespace** für den Client: eigenes `/run` (`/run/mpvpn-fremd/<uplink>/run`), eigene `resolv.conf` mit den Resolvern der Box (der Client erreicht so seine Anmeldeserver), Datenverzeichnis `/etc/mpvpn/fremd/uplink-<uplink>/` (Anmeldung, Einstellungen).
3. **Supervisor:** MPVPN startet den Client, richtet ihn ein (Einstellungen, Anmeldung, Verbinden), fragt seinen Zustand ab und startet ihn bei Absturz mit wachsender Pause neu. Verbindungen gibt es erst, wenn der Client läuft, eingerichtet und – wo er es sagen kann – verbunden ist.
4. **Kill-Switch im Namespace** (Tabelle `inet mpvpn_fcns`): Jede Verbindung, die MPVPN im Namespace öffnet, trägt die Marke `0x6d7066`. Pakete mit dieser Marke, die über das veth (also am Tunnel des Clients vorbei) hinauswollen, werden verworfen. Fällt der Tunnel des Clients aus, gehen keine Nutzerdaten unverschlüsselt hinaus; der Client selbst erreicht seine Server weiter. Von außen kommt nichts in den Namespace. Entfernt ein Client die Tabelle, lädt MPVPN sie nach spätestens 10 s wieder.
5. **Auf der Box** (Tabellen `inet mpvpn_fc`, `ip mpvpn_fc_nat`): Pakete des Clients aus dem veth bekommen MPVPNs fwmark und gehen damit wie WireGuard-UDP am Capture-Tunnel vorbei direkt ins WAN (NAT auf die WAN-Adresse); der Kill-Switch lässt genau diese durch. Die Namespaces erreichen keinen Dienst der Box und keinen anderen Namespace.

Shell: `mpvpn-pro -client-run <uplink> -- <befehl>` führt einen Befehl im Namespace des laufenden Clients aus, mit derselben Umgebung (z. B. `nordvpn status`, `adguardvpn-cli status`). Zum Fehlersuchen geht auch `ip netns exec mpvpn-fc-<uplink> …`.

## Grenzen und Hinweise

- Die Clients laufen als root im eigenen Netz- und Mount-Namespace (TUN braucht `CAP_NET_ADMIN`). Sie sehen das Dateisystem der Box.
- Das NordVPN-Token steht beim Anmelden kurz auf der Kommandozeile des Clients (die Box hat nur den Admin als Benutzer).
- Updates der Clients macht der Admin (neue Datei an dieselbe Stelle, Uplink neu starten). Eine neue Version kann weitere glibc-Funktionen brauchen.
- Echte Verbindungen mit AdGuard und NordVPN sind noch auf einer Box mit Konto zu testen (die Tests im Repo laufen mit einem Test-Client: `tests/fremd-e2e.sh`).
