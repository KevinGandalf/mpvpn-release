# Anbieter-Client als Uplink (Fremd-Client-Uplink)

> Stand 21.12.2026. Plan und Machbarkeitsprüfung: [mpvpn-roadmap/docs/fremd-client-uplink.md](https://github.com/KevinGandalf/mpvpn-roadmap/blob/main/docs/fremd-client-uplink.md).

Manche Anbieter bieten ihre eigenen Protokolle nur in ihren eigenen Programmen an, zum Beispiel AdGuard VPN, NordVPN mit **NordWhisper** oder Surfshark mit **Dausos**. MPVPN baut diese Protokolle nicht nach. Stattdessen startet es den **offiziellen Linux-Client des Anbieters** abgeschottet in einem eigenen Netzwerk-Namespace und schickt die Verbindungen des Uplinks durch dessen Tunnel. Balancing, Failover, Regeln, Split DNS und Kill-Switch gelten wie für jeden anderen Uplink.

| Client | Preset | Anbindung | Auf Alpine |
|---|---|---|---|
| AdGuard VPN CLI | `adguard` | SOCKS5-Server des Clients im Namespace | läuft direkt (statisch gelinkt) |
| NordVPN (NordLynx, **NordWhisper**, OpenVPN) | `nordvpn` | Tunnel des Clients im Namespace | mit `gcompat` und dem kleinen Shim unten |
| Surfshark **Dausos** (`dausos-cli`, Apache-2.0) | `surfshark` | Tunnel des Clients im Namespace | mit `gcompat` |
| beliebiger anderer Client | `custom` | `Mode = tun` oder `socks` | je nach Client |

## Im Webinterface (ohne Shell)

1. **Verbindung → Anbieter-Client**: Client wählen (AdGuard VPN, NordVPN, Surfshark), Namen und Ort eintragen; bei NordVPN das Access-Token, bei Surfshark die Dienst-Zugangsdaten (my.surfshark.com → VPN → Manuelle Einrichtung → Router → „Zugangsdaten“).
2. **Hinzufügen**: Ist der Client noch nicht installiert, lädt MPVPN ihn zuerst selbst herunter (Anzeige „wird installiert …“) und legt danach den Uplink an. Unter Alpine kommen dabei `gcompat` und die nötigen Bibliotheken per `apk` dazu, für NordVPN wird der kleine glibc-Shim einmal gebaut (`gcc` wird dafür kurz installiert und wieder entfernt).
3. **AdGuard anmelden**: Auf der **Übersicht** zeigt die Karte des Uplinks „Nicht angemeldet“ und **Anmelden**. Ein Klick zeigt den Link des Clients; im Browser beim Anbieter anmelden. Danach startet MPVPN den Client sofort neu, er verbindet sich.
4. **Prüfen**: Die Karte zeigt „Client läuft · verbunden“ und den **Ausgang** (öffentliche IP und Ort des Tunnels). Die Weltkarte unter Uplinks zeigt ihn ebenso.

### Was wird geladen und wie geprüft

MPVPN lädt eine feste Version vom Anbieter und installiert sie nur, wenn ihre SHA-256 der in MPVPN hinterlegten entspricht. Die Summen stammen aus den signierten Angaben der Anbieter, geprüft beim Einbau der Version:

| Client | Version | Quelle | Herkunft der Prüfsumme |
|---|---|---|---|
| AdGuard VPN CLI | 1.9.3 (x86_64, aarch64, armv7) | GitHub-Release `AdguardTeam/AdGuardVPNCLI` | PGP-Signatur des Programms, Schlüssel `28645AC9776EC4C00BCE2AFC0FE641E7235E2EC6` |
| NordVPN | 6.2.0 (amd64, arm64) | `repo.nordvpn.com` (`.deb`) | signiertes Debian-Repository (`InRelease`, Schlüssel `BC5480EFEC5C081CE5BCFBE26B219E535C964CA1` → `Packages` → SHA256) |
| Surfshark `dausos-cli` | 1.1.0 (amd64, arm64) | GitHub-Release `surfshark/dausos-cli` | `SHA256SUMS` des Releases |

Neue Versionen kommen mit MPVPN-Updates. Wer einen Client selbst installiert (unten), kann das weiter tun; das Webinterface zeigt ihn dann als „von Hand installiert“.

## Konfiguration

Ein Uplink mit `[Client]`-Profil (Webinterface: Verbindung → **Anbieter-Client**, oder als Konfigurationstext):

```ini
[Client]
Preset   = adguard          # adguard | nordvpn | surfshark | custom
Location = de               # Land, Stadt oder Server, an den Client durchgereicht (leer: schnellster)
Protocol = quic             # adguard: auto, http2, quic · nordvpn: nordwhisper, nordlynx, openvpn_udp, openvpn_tcp
# Token  = …                # nordvpn: Access-Token aus dem Nord-Konto (wird verschlüsselt gespeichert)
# Username = … / Password = …  # surfshark: Dienst-Zugangsdaten (nicht E-Mail/Konto-Passwort)
# Binary = /pfad            # Installationsort, wenn nicht der Standard
# DNS    = 103.86.96.100    # tun-Modus: Resolver im Tunnel (nordvpn: Standard 103.86.96.100)
# UDP    = auto             # socks-Modus: auto, proxy, off
```

Surfshark mit Dausos (`Location` ist der Server, z. B. `de-fra` → `de-fra.prod.surfshark.com`):

```ini
[Client]
Preset   = surfshark
Location = de-fra
Username = …
Password = …
```

Dausos ist Surfsharks eigenes Protokoll (hybrider Post-Quanten-Schlüsseltausch ML-KEM-1024 + X25519, Steuerkanal über TLS 1.3 mit ML-DSA-87-Zertifikaten), seit 16.12.2026 offen ([github.com/surfshark/dausos](https://github.com/surfshark/dausos)). MPVPN schreibt die Einstellungen aus dem Dausos-README (Port 17000, ALPN `dausos-pq/1`, Surfsharks ML-DSA-87-Wurzelzertifikat, in MPVPN eingebaut, Fingerprint `34:CF:5B:8B:…:8F:93:E9`) und startet `dausos-cli` im Namespace. Die Firewall von `dausos-cli` bleibt aus (MPVPNs Kill-Switch im Namespace übernimmt), DNS setzt der Namespace selbst (`resolvectl` gibt es unter Alpine nicht; MPVPN legt einen leeren Ersatz in den Suchpfad des Clients).

Eigener Client (z. B. `lightway-client` für einen eigenen Lightway-Server):

```ini
[Client]
Preset = custom
Start  = /etc/mpvpn/fremd/bin/lightway-client --config-file /etc/mpvpn/fremd/lightway.yaml
Mode   = tun                # der Client baut sein TUN im Namespace und setzt die Default-Route
DNS    = 10.125.0.1
```

`Mode = socks` mit `Socks = 127.0.0.1:1080` nimmt stattdessen den SOCKS5-Server des Clients.

## Installation der Clients von Hand (Shell)

Die Clients gehören nicht zu MPVPN (Programme der Anbieter) und sind nicht im Image. Das Webinterface installiert sie selbst (oben); von Hand geht es so. Sie liegen unter `/etc/mpvpn/fremd/bin/` (Zustandsordner, bleibt auch bei der RAM-Disk erhalten).

**AdGuard VPN** (x86_64, aarch64, armv7):

```sh
V=1.9.3 A=x86_64
wget https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/v$V/adguardvpn-cli-$V-linux-$A.tar.gz
tar xzf adguardvpn-cli-$V-linux-$A.tar.gz
# Signatur prüfen (gnupg): Schlüssel 28645AC9776EC4C00BCE2AFC0FE641E7235E2EC6 von keys.openpgp.org
gpg --verify adguardvpn-cli-$V-linux-$A/adguardvpn-cli.sig adguardvpn-cli-$V-linux-$A/adguardvpn-cli
install -D -m 755 adguardvpn-cli-$V-linux-$A/adguardvpn-cli /etc/mpvpn/fremd/bin/adguardvpn-cli
```

Nach dem Anlegen des Uplinks einmal anmelden (Übersicht → **Anmelden**, oder in der Shell; zeigt einen Link für den Browser):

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

Ohne den Shim bricht `nordvpnd` auf musl mit `fcntl64: symbol not found` ab. MPVPN lädt ihn automatisch (`LD_PRELOAD`), wenn er unter `/etc/mpvpn/fremd/bin/libmpvpn-glibcshim.so` (oder `/usr/lib/mpvpn/`) liegt. Die mitgelieferten Länder-/Serverdaten (`var/lib/nordvpn/data`) kopiert MPVPN beim ersten Start in den Datenordner des Uplinks. Das Token steht im Profil (`Token = …`); NordWhisper und Post-Quanten-Verschlüsselung schließen sich bei NordVPN aus, MPVPN schaltet PQ dafür ab.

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
- Echte Verbindungen mit AdGuard, NordVPN und Surfshark sind noch auf einer Box mit Konto zu testen (die Tests im Repo laufen mit einem Test-Client: `tests/fremd-e2e.sh`). `dausos-cli` 1.1.0 ist ein glibc-Programm; seine Bibliotheksaufrufe deckt gcompat/musl ab (geprüft an den Symbolen), gestartet wurde es unter Alpine noch nicht.
- Surfshark nennt Dausos auf Windows noch Beta; dass jeder Surfshark-Server Dausos spricht, ist nicht zugesichert – wenn ein Server nicht antwortet, einen anderen `Location` wählen.
