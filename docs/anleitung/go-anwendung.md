# MPVPN – Go-Anwendung: Voraussetzungen, Bauen und Bereitstellen

> Stand: 1. Dezember 2026. Für alle, die `mpvpn-pro` selbst aus dem Quellcode bauen und auf eigenen Linux-Systemen bereitstellen.
> Fertige Programme und Boot-Images ohne eigenen Build: [Installationsanleitung](installation.md).
> Bedienung: [Benutzerhandbuch](benutzerhandbuch.md) · Betrieb und Fehlersuche: [Administratorhandbuch](administratorhandbuch.md).

**Inhalt**

1. [Überblick](#1-überblick)
2. [Voraussetzungen zum Bauen](#2-voraussetzungen-zum-bauen)
3. [Quellcode holen und prüfen](#3-quellcode-holen-und-prüfen)
4. [Bauen](#4-bauen)
5. [Voraussetzungen auf dem Zielsystem](#5-voraussetzungen-auf-dem-zielsystem)
6. [Bereitstellen](#6-bereitstellen)
7. [Erster Start und Konfiguration](#7-erster-start-und-konfiguration)
8. [Dienst betreiben](#8-dienst-betreiben)
9. [Aktualisieren und zurückrollen](#9-aktualisieren-und-zurückrollen)
10. [Mehrere Systeme bereitstellen](#10-mehrere-systeme-bereitstellen)
11. [Ohne Internet bauen](#11-ohne-internet-bauen)
12. [Fehler beim Bauen und Bereitstellen](#12-fehler-beim-bauen-und-bereitstellen)

---

## 1. Überblick

MPVPN ist in Go geschrieben und wird zu **einem statischen Programm** gebaut: `mpvpn-pro`. Es enthält alles – VPN-Kern (WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5), DNS, DHCP, Kill-Switch-Steuerung, Webinterface und Einrichtungsassistent. Es braucht keine Go-Laufzeit, keine Bibliotheken und keine Datenbank auf dem Zielsystem; dasselbe Programm läuft auf Alpine (musl) und auf glibc-Systemen (Debian, Ubuntu, Alma/Rocky).

| Programm (Ordner) | Wofür | Wird gebraucht |
|---|---|---|
| `mpvpn-pro` (`cmd/mpvpn`) | das VPN-Gateway mit Webinterface | immer |
| `mpvpn-knock` (`cmd/mpvpn-knock`) | Klopf-Client für den Paranoid-Modus | nur mit Paranoid-Modus, auf dem Client |
| `mpvpn-obfs` (`cmd/mpvpn-obfs`) | Obfuscation-Client (z. B. Mac) | nur mit Obfuscation-Relay, auf dem Client |
| `keygen`, `relsign` (`cmd/…`) | Release-Schlüssel erzeugen, Releases signieren | nur für eigene signierte Releases |

Ablauf in Kurzform:

```
Build-Rechner (Go, git, make)                Zielsystem (Linux, root)
  git clone → make test → make build   ──▶   deploy/install.sh mpvpn-pro
                     mpvpn-pro                 → Dienst mpvpn (OpenRC/systemd)
                                               → Assistent https://<IP>:9090 → Webinterface :8443
```

Build-Rechner und Zielsystem können derselbe Rechner sein. Gebaut werden kann auch auf macOS oder Windows (WSL2) – für Linux-Ziele mit `GOOS=linux` ([4.3](#43-für-ein-anderes-system-bauen)).

## 2. Voraussetzungen zum Bauen

| Werkzeug | Version | Wofür | Pflicht |
|---|---|---|---|
| **Go** | 1.26 (`go.mod`: `go 1.26.3`, `toolchain go1.26.12`) | Compiler | ja |
| **git** | beliebig | Quellcode holen; Version und Commit im Programm | ja |
| **make** | GNU make | Build-Befehle (`make build`, `make test`) | empfohlen (ohne: [4.4](#44-ohne-make)) |
| Node.js + npm | ≥ 20 | Tests des Webinterfaces (`make uitest`) | nein |
| shellcheck, golangci-lint | aktuell | Prüfungen vor Beiträgen | nein |

**Zur Go-Version:** Jedes Go ab 1.21 reicht als Startpunkt. Ist das installierte Go älter als `go.mod` verlangt, lädt Go die passende Version (1.26.12) beim ersten Bauen **automatisch** herunter (`GOTOOLCHAIN=auto`, Standard) und prüft sie gegen die Prüfsummendatenbank von Go. Dafür braucht der Build-Rechner Zugang zu `proxy.golang.org` und `sum.golang.org` – ohne Internet: [Kapitel 11](#11-ohne-internet-bauen).

### 2.1 Alpine Linux

```sh
apk add go git make
go version          # ist die Paketversion älter als 1.26, lädt Go die passende Version beim Bauen selbst
```

### 2.2 Debian, Ubuntu

Die Paketquellen enthalten meist ein älteres Go – das genügt als Startpunkt (siehe oben):

```sh
sudo apt update && sudo apt install -y golang-go git make
go version
```

Oder das offizielle Go direkt installieren (empfohlen auf Build-Servern, dann ohne automatischen Toolchain-Download):

```sh
curl -LO https://go.dev/dl/go1.26.12.linux-amd64.tar.gz
sha256sum go1.26.12.linux-amd64.tar.gz      # mit dem Wert auf https://go.dev/dl/ vergleichen
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.26.12.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' | sudo tee /etc/profile.d/go.sh
. /etc/profile.d/go.sh && go version         # go version go1.26.12 linux/amd64
```

Auf arm64-Rechnern `linux-arm64` statt `linux-amd64`.

### 2.3 AlmaLinux, Rocky Linux, Fedora

```sh
sudo dnf install -y golang git make
go version
```

### 2.4 macOS

```sh
xcode-select --install        # git und make (Command Line Tools), falls noch nicht vorhanden
brew install go               # oder Installer von https://go.dev/dl/
go version
```

Auf dem Mac gebaute Programme laufen auf dem Mac – für eine Linux-Box mit `GOOS=linux` bauen ([4.3](#43-für-ein-anderes-system-bauen)).

### 2.5 Windows

Am einfachsten in **WSL2** mit Ubuntu (`wsl --install -d Ubuntu`) und dort wie in [2.2](#22-debian-ubuntu). Ein natives Windows-Go baut mit `GOOS=linux` ebenfalls Linux-Programme, `make` und die Skripte brauchen aber eine Unix-Shell.

### 2.6 Prüfen

```sh
go version          # go1.21 oder neuer
go env GOTOOLCHAIN  # "auto" (Standard) – oder "local", dann muss go version bereits 1.26.x zeigen
git --version && make --version | head -1
```

## 3. Quellcode holen und prüfen

```sh
git clone https://github.com/KevinGandalf/mpvpn-release
cd mpvpn-release
git checkout v2026.11.30.2        # ein Release – oder main für den neuesten Stand
go mod download                   # Abhängigkeiten laden
go mod verify                     # gegen go.sum prüfen: "all modules verified"
```

Alle Abhängigkeiten sind in `go.sum` mit Prüfsumme festgehalten; `go mod verify` meldet jede veränderte Datei. Die Liste der Fremdkomponenten und ihre Lizenzen: `THIRD-PARTY.md`.

## 4. Bauen

### 4.1 Standard-Build

```sh
make build VERSION=2026.11.30.2   # erzeugt ./mpvpn-pro
./mpvpn-pro -version              # mpvpn-pro 2026.11.30.2 (<commit>, <Build-Zeit>)
```

`make build` baut statisch (`CGO_ENABLED=0`), entfernt Pfade und Build-ID (`-trimpath`, `-buildid=`), setzt Version, Commit und Build-Zeit (Commit-Zeit) und bindet das Obfuscation-Relay ein (Build-Tag `obfs`). Ohne `VERSION=` nimmt `make` den Git-Stand (`git describe`). Version und Commit erscheinen im Webinterface unten rechts.

### 4.2 Testen

```sh
make test       # alle Go-Tests (go test ./...)
make vet        # statische Prüfung
make check      # wie die CI: gofmt, vet (mit und ohne obfs), Tests
make uitest     # Webinterface-Prüfungen (Node.js + npm nötig)
```

### 4.3 Für ein anderes System bauen

Go baut ohne Zusatzwerkzeuge für andere Systeme und Prozessoren:

```sh
GOOS=linux GOARCH=amd64 make build     # Linux x86-64 – z. B. auf dem Mac für eine Linux-Box
GOOS=linux GOARCH=arm64 make build     # Linux arm64 (Raspberry Pi 4/5 mit 64-Bit-OS, ARM-Server)
file mpvpn-pro                         # ELF 64-bit … statically linked
```

Releases für amd64 und arm64 auf einmal, mit Prüfsummen und Update-Manifest: `make release VERSION=…` (Ausgabe in `dist/`, [release-process.md](../release-process.md)).

### 4.4 Ohne make

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags obfs \
  -ldflags "-s -w -buildid= -X main.version=2026.11.30.2 -X main.commit=$(git rev-parse --short=7 HEAD)" \
  -o mpvpn-pro ./cmd/mpvpn
```

Die Zusatzprogramme: `go build -o mpvpn-knock ./cmd/mpvpn-knock`, `go build -tags obfs -o mpvpn-obfs ./cmd/mpvpn-obfs`.

### 4.5 Nachprüfbar bauen

Gleicher Commit, gleiche `VERSION` und gleiche Go-Version ergeben ein **bitgleiches** Programm. So prüfst du, dass ein Release genau aus diesem Code stammt:

```sh
git checkout <commit des Releases>
make build VERSION=<Version des Releases>
sha256sum mpvpn-pro       # muss mit SHA256SUMS bzw. manifest.json des Releases übereinstimmen
```

## 5. Voraussetzungen auf dem Zielsystem

| Was | Warum | Prüfen |
|---|---|---|
| Linux-Kernel mit **TUN** | jeder Tunnel ist ein TUN-Gerät | `ls -l /dev/net/tun` (sonst `modprobe tun`) |
| **nftables** (Kernel + `nft`) | Kill-Switch, IPv6-Sperre, Leak-Schutz | `nft --version` |
| **iproute2** (`ip`) | Policy-Routing; BusyBox-`ip` reicht nicht | `ip -V` zeigt „iproute2“ |
| **procps** (`sysctl`) | IPv6 aus, Weiterleitung an | `command -v sysctl` |
| **CA-Zertifikate** | TLS zu VPN-Anbietern und GitHub (Updates) | `/etc/ssl/certs/ca-certificates.crt` oder `/etc/pki/tls/certs/ca-bundle.crt` |
| **OpenRC oder systemd** | Dienst mit Neustart | `command -v rc-service` / `systemctl` |
| **root** | Netzwerk einrichten (der systemd-Dienst läuft mit `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`) | `id -u` = 0 |
| **IPv4** im LAN | MPVPN tunnelt nur IPv4 und schaltet IPv6 ab | – |
| x86-64 oder arm64, ab 1 GB RAM | | `uname -m`, `free -m` |

`deploy/install.sh` installiert iproute2, nftables, procps und die CA-Zertifikate selbst, wenn sie fehlen (apk, apt, dnf, zypper). Von Hand:

| System | Befehl |
|---|---|
| Alpine | `apk add iproute2 nftables procps ca-certificates` |
| Debian/Ubuntu | `apt install -y iproute2 nftables procps ca-certificates` |
| Alma/Rocky/Fedora | `dnf install -y iproute nftables procps-ng ca-certificates` |

**Container und VMs:** In einer VM (KVM, Proxmox, VirtualBox, VMware) läuft MPVPN wie auf echter Hardware. In LXC- oder Docker-Containern braucht es das Gerät `/dev/net/tun`, die Fähigkeit `NET_ADMIN` und ein eigenes Netzwerk-Namespace; der Kill-Switch schützt dort nur den Container. Empfohlen ist eine VM.

**Ports** (aus dem LAN erreichbar, aus dem Internet gesperrt): 9090/tcp Einrichtungsassistent (nur beim ersten Start), 8443/tcp Webinterface, 53/udp+tcp DNS, 67/udp DHCP (wenn eingeschaltet), 3128/tcp Web-Proxy (wenn eingeschaltet).

## 6. Bereitstellen

### 6.1 Mit dem Installationsskript (empfohlen)

Zwei gleichwertige Wege – beide führen dasselbe Skript `deploy/install.sh` aus:

```sh
sudo ./mpvpn-pro -install                # das Programm bringt das Skript und die Dienstdateien mit
sudo ./deploy/install.sh ./mpvpn-pro     # aus dem Quellcode-Ordner (oder: sudo make install, baut vorher)
```

`-install` ist der Weg für Boxen, auf die nur das fertige Programm kommt – etwa eine frisch aufgesetzte Alpine-Box ([Installationsanleitung, 5.1](installation.md#51-alpine-box-von-null-aufsetzen-empfohlen)). Es lässt sich gefahrlos wiederholen.

Was es tut:

| Schritt | Details |
|---|---|
| Programm | `/usr/local/bin/mpvpn-pro` (+ Verweis `/usr/sbin/mpvpn-pro` für `sudo` auf RHEL); prüft, dass es auf diesem System startet |
| Ordner | `/etc/mpvpn` und `/var/lib/mpvpn` (Rechte 0700) |
| Pakete | iproute2, nftables, procps, CA-Zertifikate – nur wenn sie fehlen |
| IPv6 | `/etc/sysctl.d/90-mpvpn-disable-ipv6.conf`, sofort und bei jedem Start |
| Dienste | `mpvpn` (VPN), `mpvpn-firewall` (Kill-Switch vor dem Netzwerkstart), `mpvpn-fingerprint` (Netz-Fingerabdruck) – OpenRC oder systemd |
| Login-Hinweis | `/etc/profile.d/mpvpn-update.sh` zeigt neue Versionen bei der Anmeldung |
| systemd-Systeme | `mpvpn-hostcheck --fix` (DNS des Rechners selbst durch den Tunnel), firewalld-Ports, SELinux-Labels |

Einstellbar über Umgebungsvariablen:

| Variable | Standard | Wirkung |
|---|---|---|
| `PREFIX` | `/usr/local` | Installationsort des Programms |
| `MPVPN_RESOLVED` | `yes` | `no` = systemd-resolved nicht anpassen |
| `MPVPN_FIREWALLD` | `yes` | `no` = keine Ports in firewalld öffnen |

Beispiel: `sudo MPVPN_FIREWALLD=no ./deploy/install.sh ./mpvpn-pro`

### 6.2 Auf ein anderes System übertragen

Gebaut wird auf dem Build-Rechner, installiert auf der Box. Es reicht, das Programm zu kopieren:

```sh
# auf dem Build-Rechner
GOOS=linux GOARCH=amd64 make build VERSION=2026.11.30.2
scp mpvpn-pro admin@box:/tmp/

# auf der Box
sudo /tmp/mpvpn-pro -install && rm /tmp/mpvpn-pro
```

### 6.3 Von Hand (ohne Skript)

Für eigene Automatisierung (Ansible, Salt, Images) – dieselben Schritte wie das Skript:

```sh
install -d -m 0700 /etc/mpvpn /var/lib/mpvpn
install -m 0755 mpvpn-pro /usr/local/bin/mpvpn-pro
install -m 0644 deploy/90-mpvpn-disable-ipv6.conf /etc/sysctl.d/ && sysctl -p /etc/sysctl.d/90-mpvpn-disable-ipv6.conf

# OpenRC (Alpine)
install -m 0755 deploy/mpvpn.initd /etc/init.d/mpvpn
install -m 0755 deploy/mpvpn-firewall.initd /etc/init.d/mpvpn-firewall
install -m 0755 deploy/mpvpn-fingerprint.initd /etc/init.d/mpvpn-fingerprint
install -m 0755 deploy/mpvpn-dhcp-hostname /usr/local/bin/mpvpn-dhcp-hostname
install -m 0644 deploy/mpvpn.confd /etc/conf.d/mpvpn
rc-update add mpvpn-firewall boot; rc-update add mpvpn-fingerprint boot; rc-update add mpvpn default

# systemd (Debian, Ubuntu, Alma/Rocky)
install -m 0644 deploy/mpvpn.service deploy/mpvpn-firewall.service deploy/mpvpn-fingerprint.service /etc/systemd/system/
install -m 0755 deploy/mpvpn-hostcheck.sh /usr/sbin/mpvpn-hostcheck && mpvpn-hostcheck --fix
systemctl daemon-reload && systemctl enable mpvpn-firewall mpvpn-fingerprint mpvpn
```

### 6.4 Dateien und Ordner

| Pfad | Inhalt |
|---|---|
| `/usr/local/bin/mpvpn-pro` | das Programm |
| `/etc/mpvpn/config.vault` | verschlüsselte Konfiguration (vom Assistenten) – alternativ `config.yaml` im Klartext |
| `/etc/mpvpn/vault.env` | Vault-Passwort für den Dienststart (0600) |
| `/etc/mpvpn/master.key`, `/etc/mpvpn/tls/` | Schlüssel für Webinterface und Backups |
| `/var/lib/mpvpn/` | Admin-Datenbank, Zustandsdaten |
| `/var/log/mpvpn.log` | Protokoll (OpenRC); systemd: `journalctl -u mpvpn` |
| `/etc/conf.d/mpvpn` | Dienst-Einstellungen (OpenRC): Konfigurationspfad, Log, Zusatzargumente |

## 7. Erster Start und Konfiguration

```sh
rc-service mpvpn start && tail -f /var/log/mpvpn.log      # OpenRC
systemctl start mpvpn && journalctl -u mpvpn -f            # systemd
```

Ohne Konfiguration startet der **einmalige Einrichtungsassistent** auf `https://<IP>:9090` (URL mit PIN und Zertifikats-Fingerabdruck stehen im Log). Er setzt Vault- und Admin-Passwort und den ersten Uplink, schreibt `/etc/mpvpn/config.vault` und `vault.env` und startet MPVPN im VPN-Betrieb neu – Schritt für Schritt: [Installationsanleitung, Kapitel 6](installation.md#6-einrichtungsassistent).

**Ohne Assistent, mit Konfigurationsdatei** (z. B. für automatische Bereitstellung):

```sh
cp config.example.yaml /etc/mpvpn/config.yaml && chmod 600 /etc/mpvpn/config.yaml
vi /etc/mpvpn/config.yaml                                # Uplinks, DNS, Admin-Einstellungen
```

Dann den Dienst auf diese Datei zeigen lassen: OpenRC `MPVPN_CONFIG="/etc/mpvpn/config.yaml"` in `/etc/conf.d/mpvpn`; systemd `systemctl edit mpvpn` mit

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/mpvpn-pro -config /etc/mpvpn/config.yaml
```

Später verschlüsseln: `MPVPN_VAULT_PASSWORD='…' mpvpn-pro -config /etc/mpvpn/config.yaml -vault-export /etc/mpvpn/config.vault`, das Passwort als `MPVPN_VAULT_PASSWORD=…` in `/etc/mpvpn/vault.env` (Rechte 0600) eintragen und den Dienst auf `config.vault` umstellen.

Jede Einstellung lässt sich auch in der Shell lesen und setzen: `mpvpn-pro -get`, `mpvpn-pro -set name=wert` – die Liste: [Administratorhandbuch, Kommandozeile](administratorhandbuch.md).

## 8. Dienst betreiben

| | OpenRC (Alpine) | systemd |
|---|---|---|
| Starten / Stoppen | `rc-service mpvpn start` / `stop` | `systemctl start mpvpn` / `stop` |
| Neu starten | `rc-service mpvpn restart` | `systemctl restart mpvpn` |
| Status | `rc-service mpvpn status` | `systemctl status mpvpn` |
| Protokoll | `tail -f /var/log/mpvpn.log` | `journalctl -u mpvpn -f` |
| Beim Booten | `rc-update add mpvpn default` | `systemctl enable mpvpn` |

Der Dienst startet MPVPN nach einem Absturz nach 5 Sekunden neu. Änderungen im Webinterface und mit `-set` wirken sofort; nach Änderungen an der Konfigurationsdatei den Dienst neu starten (Regeln, Listen und DNS übernimmt MPVPN auch mit `kill -HUP $(pidof mpvpn-pro)`).

## 9. Aktualisieren und zurückrollen

**Eingebauter Updater** (signierte Releases): `mpvpn-pro -update-check`, `mpvpn-pro -update-apply` oder Webinterface → Einstellungen → Updates. Startet die neue Version nicht, geht MPVPN nach spätestens 3 Minuten selbst auf die alte zurück. Details: [updates.md](../updates.md).

**Selbst gebaut:**

```sh
git pull && git checkout <neues Release>
make test && make build VERSION=<neue Version>
sudo cp /usr/local/bin/mpvpn-pro /usr/local/bin/mpvpn-pro.prev      # alte Version behalten
sudo ./mpvpn-pro -install            # ersetzt das Programm, aktualisiert die Dienstdateien
sudo rc-service mpvpn restart        # bzw. sudo systemctl restart mpvpn
```

**Zurückrollen:** `sudo install -m 0755 /usr/local/bin/mpvpn-pro.prev /usr/local/bin/mpvpn-pro` und den Dienst neu starten. Konfiguration und Datenbank bleiben dabei unverändert.

## 10. Mehrere Systeme bereitstellen

Einmal bauen, überall installieren – Beispiel per SSH (Schlüssel-Anmeldung, `sudo` ohne Passwortabfrage auf den Boxen):

```sh
make test && GOOS=linux GOARCH=amd64 make build VERSION=2026.11.30.2
for h in box1.lan box2.lan; do
  scp mpvpn-pro "$h":/tmp/mpvpn-pro &&
  ssh "$h" 'sudo /tmp/mpvpn-pro -install && rm /tmp/mpvpn-pro && \
            (sudo rc-service mpvpn restart 2>/dev/null || sudo systemctl restart mpvpn) && mpvpn-pro -version | tail -1'
done
```

Für gleich konfigurierte Boxen: Konfiguration einer Box als Backup exportieren (Webinterface → Backup) und auf den anderen einspielen, oder dieselbe `config.yaml` verteilen ([Kapitel 7](#7-erster-start-und-konfiguration)). Ganz ohne Installation auf einer Platte: das RAM-Disk-Image ([Installationsanleitung, Kapitel 4](installation.md#4-weg-a-ram-disk-box)), selbst gebaut nach [ramdisk/README.md](../../ramdisk/README.md).

## 11. Ohne Internet bauen

Auf einem Rechner **mit** Internet alles Nötige einsammeln:

```sh
git clone https://github.com/KevinGandalf/mpvpn-release && cd mpvpn-release
go mod vendor                                    # Abhängigkeiten nach ./vendor
curl -LO https://go.dev/dl/go1.26.12.linux-amd64.tar.gz
cd .. && tar czf mpvpn-offline.tgz mpvpn-release go1.26.12.linux-amd64.tar.gz
```

Auf dem Rechner **ohne** Internet Go wie in [2.2](#22-debian-ubuntu) aus dem Archiv installieren und bauen:

```sh
export GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off
make build VERSION=2026.11.30.2
```

## 12. Fehler beim Bauen und Bereitstellen

| Meldung | Ursache | Lösung |
|---|---|---|
| `go: command not found` | Go fehlt oder nicht im `PATH` | [Kapitel 2](#2-voraussetzungen-zum-bauen); nach Tarball-Installation neu anmelden oder `. /etc/profile.d/go.sh` |
| `go.mod requires go >= 1.26.3 (running go 1.2x; GOTOOLCHAIN=local)` | Go zu alt, automatischer Download aus | `export GOTOOLCHAIN=auto` oder Go 1.26 installieren |
| `go: downloading go1.26.12 … dial tcp … timeout` | kein Zugang zu proxy.golang.org | Proxy setzen (`HTTPS_PROXY`) oder [Kapitel 11](#11-ohne-internet-bauen) |
| `verifying …: checksum mismatch` | Abhängigkeit verändert oder Cache defekt | `go clean -modcache`, erneut `go mod download`; bleibt es, nicht bauen und melden |
| `date: illegal option -- d` (macOS, ältere Makefiles) | BSD-`date` | aktuelles Makefile verwenden (nutzt `date -r` als Ersatz) |
| `exec format error` beim Start | für falsches System gebaut (z. B. Mac-Programm auf Linux) | `GOOS=linux GOARCH=amd64 make build` (bzw. `arm64`) |
| `not found` beim Start trotz vorhandener Datei (Alpine) | gegen glibc gelinkt | statisch bauen: `make build` (setzt `CGO_ENABLED=0`) |
| `install.sh: run as root` / `-install: run as root` | ohne root gestartet | mit `sudo` (bzw. `doas` auf Alpine) starten |
| `cannot open /dev/net/tun` | TUN fehlt (Container, Kernel-Modul) | `modprobe tun`; Container: Gerät `/dev/net/tun` und `NET_ADMIN` freigeben |
| `nft: command not found` / Kill-Switch fehlt | nftables nicht installiert | [Kapitel 5](#5-voraussetzungen-auf-dem-zielsystem) |
| `x509: certificate signed by unknown authority` | CA-Zertifikate fehlen | Paket `ca-certificates` installieren |
| Assistent :9090 nicht erreichbar | Firewall (firewalld, ufw) | Ports 9090/8443 im LAN öffnen; Alma/Rocky: `install.sh` erledigt das |

Weitere Fehlersuche im Betrieb: [Administratorhandbuch, Kapitel 13](administratorhandbuch.md#13-fehlersuche).
