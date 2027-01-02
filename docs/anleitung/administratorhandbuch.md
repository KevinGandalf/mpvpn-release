# MPVPN – Administratorhandbuch

> Für alle, die MPVPN installieren, betreiben und reparieren: Dienste, Dateien, Konfiguration, RAM-Disk-Image, Netz-Fingerprint, Notfall und Fehlersuche. Stand: 30. November 2026. MPVPN ist Open Source (GPL-3.0) – alle Funktionen ohne Lizenzschlüssel. Schritt für Schritt von null bis zur laufenden Box: [Installationsanleitung](installation.md).
>
> Die Bedienung im Webinterface steht im [Benutzerhandbuch](benutzerhandbuch.md). Technische Details zu einzelnen Themen verlinkt dieses Handbuch jeweils.

**Inhalt**

1. [Aufbau im Überblick](#1-aufbau-im-überblick)
2. [Installation](#2-installation)
3. [Dienste, Dateien, Ports](#3-dienste-dateien-ports)
4. [Konfiguration](#4-konfiguration)
5. [Netzbetrieb: Gateway, Kill-Switch, DNS, IPv6](#5-netzbetrieb-gateway-kill-switch-dns-ipv6)
6. [Lizenz (Open Source)](#6-lizenz-open-source)
7. [Updates und signierte Releases](#7-updates-und-signierte-releases)
8. [RAM-Disk-Image betreiben](#8-ram-disk-image-betreiben)
9. [Netz-Fingerprint einrichten](#9-netz-fingerprint-einrichten)
10. [Notfall einrichten](#10-notfall-einrichten)
11. [Spuren & Speicher](#11-spuren--speicher)
12. [Backup und Wiederherstellung](#12-backup-und-wiederherstellung)
13. [Fehlersuche](#13-fehlersuche)
14. [Referenz: Kommandozeile](#14-referenz-kommandozeile)

---

## 1. Aufbau im Überblick

MPVPN ist ein einzelnes, statisch gebautes Programm (`mpvpn-pro`). Es

- baut die Uplinks (WireGuard, OpenVPN, IPsec/IKEv2) im eigenen Prozess auf – ohne Kernel-Module, ohne `wg-quick`, `openvpn` oder strongSwan,
- stellt ein Netzinterface (`mpvpn0`) bereit, über das der Verkehr der Box und – im Gateway-Betrieb – der LAN-Geräte läuft,
- beantwortet DNS selbst und leitet Anfragen über die Tunnel,
- setzt die Firewall (nftables) für Kill-Switch und IPv6-Sperre,
- liefert Webinterface, Status-Schnittstelle und Einrichtungsassistent.

Ziel- und Testplattform ist **Alpine Linux** mit OpenRC; systemd-Systeme werden ebenfalls unterstützt. Für den festplattenlosen Betrieb gibt es ein fertiges **RAM-Disk-Image** (Kapitel 8).

## 2. Installation

> **Referenzplattform ist Alpine Linux** (und das RAM-Disk-Image, ebenfalls Alpine). Dort ist alles vollständig unterstützt und ohne Anpassungen am System. Debian, Ubuntu und die RHEL-Familie laufen ebenfalls (live getestet), brauchen aber drei Anpassungen, die `install.sh` selbst vornimmt – siehe 2.2.

### 2.1 Alpine Linux (OpenRC) – Referenz

```sh
./mpvpn-pro-linux-amd64 -install    # Release-Binary: bringt Installationsskript und Dienstdateien mit
# oder aus dem Quellcode:  ./deploy/install.sh ./mpvpn-pro   (eigener Build: make build)
rc-service mpvpn start
```

Eine Alpine-Box von Null (setup-alpine) bis zum laufenden MPVPN: [Installationsanleitung, 5.1](installation.md#51-alpine-box-von-null-aufsetzen-empfohlen). Go installieren und selbst bauen: [Go-Anwendung](go-anwendung.md).

`-install` bzw. `install.sh` installiert fehlende Pakete (iproute2, nftables, procps, ca-certificates) und richtet ein:

| Was | Wozu |
|---|---|
| `/etc/sysctl.d/90-mpvpn-disable-ipv6.conf` + Dienst `sysctl` (boot) | IPv6 ab dem Boot aus |
| Dienst `mpvpn-firewall` (boot) | lädt Kill-Switch und IPv6-Sperre, bevor das Netz startet |
| Dienst `mpvpn-fingerprint` (boot) | Netz-Fingerprint vor dem ersten DHCP (Kapitel 9); ohne Einstellung wirkungslos |
| `/usr/local/bin/mpvpn-dhcp-hostname` | Hilfsskript für die DHCP-Identität |
| Dienst `mpvpn` (default) + `/etc/conf.d/mpvpn` | MPVPN selbst, mit Neustart nach Absturz oder Update |

### 2.2 Debian, Ubuntu, Alma/Rocky (systemd)

```sh
sudo ./mpvpn-pro-linux-amd64 -install      # oder: sudo ./deploy/install.sh ./mpvpn-pro
sudo systemctl start mpvpn && journalctl -u mpvpn -f
```

Installiert `iproute2`/`iproute`, `nftables`, `procps` und `ca-certificates`, wenn sie fehlen (apt, dnf, zypper), aktiviert `mpvpn-firewall`, `mpvpn-fingerprint` und `mpvpn` und berücksichtigt:

- **systemd-resolved** (Debian, Ubuntu): siehe 2.2.1 – wird automatisch angepasst.
- **firewalld** (Alma/Rocky): öffnet 9090/tcp (Assistent), 8443/tcp (Webinterface), 53 (DNS) und 67/udp (DHCP) dauerhaft; `MPVPN_FIREWALLD=no` lässt die Firewall unangetastet.
- **SELinux**: Dateilabels werden gesetzt, der Dienst läuft als `unconfined_service_t`.
- **Netz-Fingerprint**: die DHCP-Identität greift nur mit `udhcpc`/`ifupdown-ng` (Alpine); auf den anderen Systemen wirken MAC-Zufall und TTL.

Welche Systeme getestet sind: [docs/support-matrix.md](../support-matrix.md).

#### 2.2.1 Was auf Debian/Ubuntu/RHEL anders ist – und was du tun musst

Gefunden in den Live-Tests (08.11.2026). **Mit `install.sh` musst du nichts tun** – es richtet alles ein und installiert das Prüfskript `mpvpn-hostcheck`. Wer von Hand installiert hat oder prüfen will:

```sh
sudo mpvpn-hostcheck              # nur prüfen, ändert nichts (Exit 1 bei Handlungsbedarf)
sudo mpvpn-hostcheck --leaktest   # zusätzlich: geht beim Auflösen DNS an der LAN-Schnittstelle vorbei? (braucht tcpdump)
sudo mpvpn-hostcheck --fix        # alles so einstellen wie install.sh
sudo mpvpn-hostcheck --revert     # DNS-Anpassungen zurücknehmen (z. B. vor dem Deinstallieren)
```

| # | Problem | Betrifft | Was eingestellt wird | Von Hand |
|---|---|---|---|---|
| 1 | MPVPN startete im Gateway-Betrieb nicht: `dns listen 0.0.0.0:53: address already in use` | Debian, Ubuntu (systemd-resolved hält `127.0.0.53:53`) | **nichts** – ab Version 2026.11.08.34 lauscht MPVPN dann je Adresse (127.0.0.1, LAN, Tunnel) | auf ≥ 2026.11.08.34 aktualisieren (`mpvpn-pro -update-apply`) |
| 2 | Die eigenen DNS-Anfragen des Rechners gingen am Tunnel vorbei zum Router | Debian, Ubuntu (systemd-resolved schickt Anfragen an „Link“-DNS-Server direkt über die LAN-Schnittstelle) | `/etc/systemd/resolved.conf.d/mpvpn.conf` (`DNS=127.0.0.1`, `Domains=~.`) und `/etc/resolv.conf` ohne `search`-Zeile – sonst fragt glibc z. B. `wikipedia.org.fritz.box` beim Router | Datei anlegen, `systemctl restart systemd-resolved`, `/etc/resolv.conf` durch eine Datei mit `nameserver 127.0.0.53` + `options edns0 trust-ad` ersetzen (alter Link: `../run/systemd/resolve/stub-resolv.conf`) |
| 3 | `sudo mpvpn-pro …` fand das Programm nicht | RHEL-Familie (Alma, Rocky: `secure_path` ohne `/usr/local/bin`) | Link `/usr/sbin/mpvpn-pro` → `/usr/local/bin/mpvpn-pro` (folgt auch Updates) | `ln -s /usr/local/bin/mpvpn-pro /usr/sbin/mpvpn-pro` oder `sudo /usr/local/bin/mpvpn-pro …` |

Folgen von Punkt 2: LAN-Namen gehen weiter, aber mit vollem Namen (`nas.fritz.box` statt `nas`). Wer das nicht will: `MPVPN_RESOLVED=no ./install.sh` – dann bleiben die Anfragen des Rechners selbst (nicht die der LAN-Geräte) außerhalb des Tunnels; `mpvpn-hostcheck` meldet das. Auf Systemen **ohne** systemd-resolved (Alma/Rocky mit NetworkManager, Alpine) leitet MPVPN jede DNS-Anfrage (Port 53) selbst in den Tunnel; dort ist nichts zu tun.

### 2.3 Erster Start

Ohne Konfiguration startet MPVPN den einmaligen Einrichtungsassistenten auf `https://<LAN-IP>:9090`. URL, PIN und Zertifikats-Fingerabdruck stehen in der Konsole bzw. im Log (`tail -f /var/log/mpvpn.log`, `journalctl -u mpvpn`). Der Assistent schreibt

- `/etc/mpvpn/config.vault` – die verschlüsselte Konfiguration,
- `/etc/mpvpn/vault.env` – das Vault-Passwort, damit der Dienst beim Boot allein startet,
- `/etc/mpvpn/.setup-complete`,

und startet MPVPN im VPN-Betrieb neu. **`config.vault` und `vault.env` gehören zusammen gesichert**; das Vault-Passwort zusätzlich in einen Passwortmanager. Den Assistenten erneut erzwingen: `mpvpn-pro -setup -reconfigure`.

### 2.3a Prüfung eingefügter WireGuard-Dateien

Der Einrichtungsassistent prüft jede eingefügte Konfiguration sofort beim Einfügen (Uplink-Karte, unter dem Textfeld); der Import im Webinterface (**Verbindung** → Datei) zeigt dieselben Hinweise in der Vorschau. Die Prüfung läuft auf der Box (`wgquick.Check`), nichts verlässt das Gerät.

| Zeichen | Bedeutung | Beispiele |
|---|---|---|
| 🔧 | automatisch korrigiert – **Bereinigte Fassung übernehmen** setzt den korrigierten Text ein; gespeichert wird ohnehin die korrigierte Fassung | Zeilenumbrüche aus iPhone/iPad/Mac-Notizen (U+2028) oder Windows, geschützte Leerzeichen, unsichtbare Zeichen (BOM, Zero-Width), beim Kopieren umbrochene Zeilen (`Address =` ⏎ `10.x.x.x/32`) |
| ✗ | Fehler, Speichern geht nicht – mit Vorschlag | leerer `PrivateKey`/`PublicKey` (beim Teilen oft entfernt), abgeschnittener Schlüssel, keine IPv4-`Address`, `Endpoint` fehlt oder ohne Port bzw. IPv6, Eintrag im falschen Abschnitt, fehlendes `[Interface]`/`[Peer]` |
| ⚠ | Warnung, Speichern geht | doppelte Einträge, unbekannte Einstellungen, `AllowedIPs` ohne `0.0.0.0/0` |
| ℹ | Hinweis | `MTU`, `Table`, `PostUp` … werden ignoriert; IPv6-Adressen werden verworfen |

Ist `local_ip` ausgefüllt, darf die IPv4-`Address` in der Datei fehlen. Uplink-, Regel- und Listen-Karten lassen sich mit **✕ Entfernen** wieder löschen; komplett leere Karten werden beim Speichern ignoriert.

### 2.4 Keine Aktivierung

Es gibt nur ein Programm mit allen Funktionen – kein Lizenzschlüssel, keine Aktivierung, kein Kontakt zu einem Lizenzserver. Neue Versionen kommen über den eingebauten Updater (Kapitel 7).

## 3. Dienste, Dateien, Ports

### 3.1 Dienste (OpenRC)

| Dienst | Runlevel | Aufgabe |
|---|---|---|
| `mpvpn-firewall` | boot | Firewall aus `/etc/mpvpn/firewall.nft` laden |
| `mpvpn-fingerprint` | boot | zufällige MAC, DHCP-Identität (`mpvpn-pro -fingerprint-boot`) |
| `mpvpn` | default | MPVPN; `rc-service mpvpn reload` liest Regeln und DNS neu (SIGHUP) |

### 3.2 `/etc/conf.d/mpvpn`

| Variable | Standard | Bedeutung |
|---|---|---|
| `MPVPN_CONFIG` | `/etc/mpvpn/config.vault` | Konfiguration (Vault oder Klartext-YAML) |
| `MPVPN_STATE_DIR` | `/etc/mpvpn` | `vault.env`, `master.key`, Firewall-Datei |
| `MPVPN_LOG` | `/var/log/mpvpn.log` | Logdatei; `none` = keine Datei, nur RAM (Kapitel 11) |
| `MPVPN_ARGS` | – | zusätzliche Programmargumente |
| `respawn_delay` | `5` | Sekunden bis zum Neustart nach einem Absturz |

### 3.3 Dateien

| Pfad | Inhalt |
|---|---|
| `/etc/mpvpn/config.vault`, `vault.env` | Konfiguration und ihr Passwort |
| `/etc/mpvpn/master.key` | Schlüssel, mit dem die Admin-Datenbank Uplink-Schlüssel verschlüsselt |
| `/etc/mpvpn/firewall.nft` | Firewall-Regeln für den Boot (von MPVPN geschrieben) |
| `/etc/mpvpn/dhcp/` | DHCP-Identität des Netz-Fingerprints |
| `/etc/mpvpn/deadman.lastseen`, `deadman.days` | Totmannschalter |
| Rotation | Menü Rotation (live) bzw. `rotation:` | wechselt aktive Uplinks aus einem Pool und WireGuard-Server, von Hand oder automatisch; siehe [docs/rotation.md](../rotation.md) |
| Paranoid-Modus | Einstellungen → Paranoid-Modus (live) bzw. `emergency.paranoid` | ohne gültiges „Anklopfen“ (IMAP/IMAPS/SMTP/Submission/DNS, HMAC-Token) innerhalb der Frist wie Panik; Klopfen: `mpvpn-pro -knock imaps://box`, siehe [docs/paranoid.md](../paranoid.md) |
| `/etc/mpvpn/backups/` | automatische Backups |
| `/var/lib/mpvpn/mpvpn.db` | Admin-Datenbank (Uplinks, Regeln, Listen, Einstellungen) |
| `/var/lib/mpvpn/sinkhole/` | geladene Blocklisten des Werbeblockers |

### 3.4 Ports

| Port | Dienst | Zugriff |
|---|---|---|
| 8443 | Webinterface (HTTPS) | Passwort (+ 2FA), CSRF-Schutz, nur aus lokalen Netzen |
| 8080 | Status, `/api/health`, `/metrics` | Standard nur `127.0.0.1`; auf anderen Adressen ist `listen_token` Pflicht |
| 9090 | Einrichtungsassistent | nur beim ersten Start, mit PIN |
| 53 | DNS-Listener (`dns.local`) | nur lokal/LAN |

Die Firewall (`inet mpvpn_in`) lässt Webinterface, DNS, Status und SSH nur aus lokalen Netzen zu.

## 4. Konfiguration

### 4.1 Wo die Einstellungen liegen

- **Konfigurationsdatei** (`config.vault`, Klartext-YAML mit `-config` ebenfalls möglich): Grundeinstellungen, beim ersten Start in die Datenbank übernommen.
- **Admin-Datenbank:** Sobald das Webinterface aktiv ist, sind Uplinks, Regeln, Listen und die Einstellungen der Einstellungsseite dort maßgeblich und wirken ohne Neustart. Ein geleertes Feld im Webinterface fällt auf den Wert der Datei zurück.
- **Nur in der Datei:** `fingerprint:`, `emergency:`, `obfuscation:`, `updates:`, `limits:`, `admin:`.

Klartext in einen Vault umwandeln: `mpvpn-pro -encrypt-config klartext.yaml -config /etc/mpvpn/config.vault` (Passwort aus `vault.env` oder `MPVPN_VAULT_PASSWORD`).

### 4.2 Abschnitte

Vollständig kommentiert in `config.example.yaml`. Die wichtigsten:

| Abschnitt | Inhalt |
|---|---|
| `tun` | Interface, MTU, Adresse; `capture_default_route` (Gateway-Betrieb), `kill_switch` |
| `strategy` | Verteilung: `sticky`, `wrr`, `leastconn`, `lowest-rtt`, `failover`, `bandwidth` |
| `admin` | Webinterface: `listen`, TLS-Zertifikat, Datenbank, `ramdisk` |
| `logging` | `level`, `format`, `no_log`, `ring_size` |
| `dns` | `local`, `tunnel_dns`, `direct_servers`, `allow_dot`, `allow_doh`, `top_domains`; `sinkhole` (Werbeblocker: Listen, Ausnahmen, Einträge je Gerät/Subnetz/VLAN) – [docs/dns-sinkhole.md](../dns-sinkhole.md) |
| `health` | Prüfziel, Intervall, Zeitlimit, Fehlerschwelle |
| `fingerprint` | Kapitel 9 |
| `emergency` | Kapitel 10 |
| `obfuscation` | Server-Seite für WireGuard über HTTPS (nur Builds mit `-tags obfs`) |
| `uplinks`, `rules`, `split_dns` | Startbestand, danach im Webinterface gepflegt (Menü **Verbindung** legt Uplinks an: WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5). Eine AmneziaWG-Datei (`Jc`/`Jmin`/`Jmax`/`S1`–`S4`/`H1`–`H4`/`I1`–`I5` im `[Interface]`) wird als `conf` genauso eingetragen – [docs/amneziawg.md](../amneziawg.md); `[Transport]` für Shadowsocks/SOCKS5/HTTPS-Fallback – [docs/transport-fallback.md](../transport-fallback.md); SOCKS5-Uplink als `[SOCKS5]` mit `Server`, `Via`, `User`, `Password`, `UDP` – [docs/mullvad-spezifisch.md](../mullvad-spezifisch.md) |
| `vlans`, `clients` | VLANs mit Uplinks, Admin-Zugang, Isolation, DHCP; Geräteerkennung – Kapitel 10b |
| `proxy` | Web-Proxy für LAN und VLANs: `enabled`, `port` (3128), `dhcp` (PAC-Adresse per Option 252), `networks` (`lan`, VLAN-IDs; leer = alle), `cache_mb`, `ports`; Shell `-set proxy=yes`, `proxy_port`, `proxy_dhcp`, `proxy_networks`, `proxy_cache_mb`, `proxy_ports` – [docs/proxy.md](../proxy.md) |
| `telegram` | Telegram-Proxy: `mode` (`off`, `vpn`, `web`, `both`), `port` (1080), `lan`, `vpn`/`web` mit `uplinks`, `ordered`, `fallback`; Shell `-set tg_mode=…`, `tg_port`, `tg_lan`, `tg_vpn_uplinks`, `tg_vpn_ordered`, `tg_vpn_fallback`, `tg_web_…` – [docs/telegram-proxy.md](../telegram-proxy.md) |

## 5. Netzbetrieb: Gateway, Kill-Switch, DNS, IPv6

**Gateway-Betrieb** (`tun.capture_default_route: true`): Der gesamte IPv4-Verkehr der Box und aller Geräte, die sie als Gateway nutzen, geht durch die Tunnel. DNS auf Port 53 an jeden Resolver, den ein Gerät **über die Box** erreicht, wird abgefangen und über die Tunnel beantwortet. Ausnahme: Ein Gerät im selben Netz wie der Router fragt ihn direkt, ohne dass die Box beteiligt ist – trage deshalb auf den Geräten die Box als DNS-Server ein (macht MPVPNs DHCP von selbst). Kurze Routen aus DHCP (Option 121, „TunnelVision“) werden ignoriert.

**Kill-Switch** (`tun.kill_switch: true`, Standard): nftables-Tabelle `inet mpvpn`. Erlaubt ist nur Verkehr ins Tunnel-Interface, die verschlüsselten Tunnel selbst und lokale Netze. Das gilt auch, wenn MPVPN abstürzt, neu startet oder gestoppt ist; SSH und Webinterface aus dem LAN funktionieren weiter. Ohne nftables startet der Gateway-Betrieb nicht (fail-closed).

> Den Alpine-Dienst `nftables` mit seiner Standard-`/etc/nftables.nft` **nicht** aktivieren: sie beginnt mit `flush ruleset` und sperrt alles Eingehende, auch SSH. MPVPN fasst nur seine eigenen Tabellen an.

**DNS:** Domain-Regeln und Split DNS greifen nur für Namen, die über MPVPN aufgelöst wurden. Im Gateway-Betrieb und mit MPVPNs DHCP ist das automatisch so; auf einem Einzelrechner `nameserver 127.0.0.1` in `/etc/resolv.conf` und `dns.local: "127.0.0.1:53"`. DNS over TLS (853) und bekannte DoH-Dienste sind für LAN-Geräte gesperrt (`dns.allow_dot`, `dns.allow_doh` zum Freigeben).

**IPv6** ist immer aus: per sysctl ab dem Boot, zusätzlich durch die Tabelle `inet mpvpn_ipv6`; MPVPN prüft das alle 5 Sekunden und startet nicht, wenn sich IPv6 nicht abschalten lässt. Am gründlichsten: Kernelparameter `ipv6.disable=1` (Alpine: `default_kernel_opts` in `/etc/update-extlinux.conf`, dann `update-extlinux`). Das gilt für die Box; ein Router, der im selben Netz IPv6 verteilt, führt Geräte trotzdem an ihr vorbei. MPVPN hört auf solche Router und warnt (Dashboard, Leak-Test, `mpvpn-pro -ipv6-check`).

**Leaks an der Box vorbei** (IPv6 vom Router, Router als DNS, WebRTC bei „direct“-Regeln), der Leak-Test pro Gerät (`https://IP-DER-BOX:8443/leaktest`, ohne Anmeldung) und Abhilfe: [docs/leak-schutz.md](../leak-schutz.md).

## 6. Lizenz (Open Source)

MPVPN ist freie Software unter der **GNU General Public License v3.0** (Datei `LICENSE`). Du darfst es nutzen, untersuchen, verändern und weitergeben; wer eine veränderte Fassung weitergibt, muss deren Quellcode unter derselben Lizenz offenlegen. Es gibt keine Editionen, keine Lizenzschlüssel und keine Online-Prüfung – alle Funktionen (Webinterface, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5, Transport-Fallback, VLANs, RAM-Disk, Obfuscation, Rotation) sind immer an. Fremdkomponenten behalten ihre Lizenzen (`THIRD-PARTY.md`).

Boxen, die vorher mit einem Lizenzschlüssel liefen, brauchen nichts zu tun: Alte Dateien `/etc/mpvpn/license.key`, `license.state` und `license.server` werden nicht mehr gelesen und können gelöscht werden.

### Alles auch ohne Webinterface

Jede Einstellung des Webinterfaces geht auch von der Shell (`mpvpn-pro -get` / `-set KEY=VALUE`) oder steht in der Konfigurationsdatei (`config.yaml` bzw. `config.vault`). Gespeicherte Werte aus dem Webinterface/`-set` haben Vorrang vor der Datei. Notfall: `mpvpn-pro -panic`, `-deadman-checkin`; Uplink-Tarnung: Abschnitt `[Obfuscation]` im WireGuard-Profil; Relay: `obfuscation:`; Paranoid-Modus: `emergency.paranoid`; Rotation: `rotation:` und Abschnitt `[Rotation]` im WireGuard-Profil ([docs/rotation.md](../rotation.md)).

## 7. Updates und signierte Releases

**Download:** Programme und Images liegen unter `https://github.com/KevinGandalf/mpvpn-release/releases` (Prüfsummen und – wenn signiert – Signaturen im Release). Wie ein Release entsteht: [docs/release-process.md](../release-process.md).

Jeder Push auf `main` baut nach bestandenen Boot-Tests das Release **`v<JJJJ.MM.TT.N>`**: Images, `mpvpn-pro-linux-amd64` und ein signiertes Update-Manifest mit Changelog. Boxen holen es direkt dort ab (einfacher Download, ohne Konto und ohne Geräte-ID). Ausführlich: [docs/updates.md](../updates.md).


**Auf der Box:**

| Wo | Was |
|---|---|
| Konfiguration | `updates.enabled` (Standard an), `updates.auto_apply`, `updates.interval` (6h), `updates.url` bzw. `mpvpn-pro -set update_url=…` (Standard: neuestes GitHub-Release; eigener Spiegel möglich) |
| Webinterface | Banner im Dashboard, Karte Einstellungen → Updates (prüfen, installieren, Schalter – live) |
| Login | `/etc/profile.d/mpvpn-update.sh` zeigt neue Version und Changelog |
| CLI | `mpvpn-pro -update-check`, `mpvpn-pro -update-apply` (startet den Dienst danach neu) |

Installiert wird so: normale Installation → Programm prüfen, Probelauf `-version`, altes als `mpvpn-pro.old` behalten, ersetzen, Dienst neu starten. RAM-Disk von USB-Stick/qcow2 mit signiertem Release-Image → ISO prüfen, aufs Boot-Gerät schreiben, zurücklesen, aktiv nach Neustart. CD, PXE und private (unsignierte) Images bekommen nur den Hinweis. Zurück auf die alte Version (normale Installation): `mv /usr/local/bin/mpvpn-pro.old /usr/local/bin/mpvpn-pro` und Dienst neu starten.

**Betriebssystem:** `updates.os` bzw. `mpvpn-pro -set os_update=off|notify|auto`, `os_update_days`, `os_update_time`, `os_update_scope`, `os_update_reboot`; Shell: `-os-update-check`, `-os-update-apply`, `-os-update-plan "JJJJ-MM-TT HH:MM"`. Ausführlich: [docs/os-updates.md](../os-updates.md).

**Dateien von Hand prüfen:** Signatur zuerst, dann die Summen:

```sh
mpvpn-pro -verify-update SHA256SUMS -verify-sig SHA256SUMS.sig
sha256sum -c SHA256SUMS
```

**Image-Prüfung beim Booten:** `mpvpn-verify` prüft vor dem Entsperren des USB-Schlüssels die signierten Prüfsummen `boot/BOOTSUMS` (Kernel, Initramfs, `grub.cfg`, Release-Datei) und die Version. Richtlinie `VERIFY_IMAGE` bzw. `mpvpn.verify=`: `enforce` (Standard; verändert → kein USB-Schlüssel, kein Vault, kein Speichern), `strict` (auch unsignierte Images und PXE), `warn`, `off`. Ergebnis: `/run/mpvpn/image-verify`, Konsole, Login, Dashboard. Grenze: Wer das ganze Medium samt Prüfung austauscht, umgeht sie – dagegen hilft nur Secure Boot (geplant).

**Lieferkette:** Jedes Release ist reproduzierbar gebaut (`make build VERSION=…` auf demselben Commit ergibt dieselbe SHA-256 wie im Manifest), enthält eine SBOM (`mpvpn-pro-linux-amd64.cdx.json`, CycloneDX) und das Klopf-Werkzeug `mpvpn-knock-*`. Die CI prüft Abhängigkeiten (`go mod verify`), bekannte Schwachstellen (`govulncheck`) und die Reproduzierbarkeit. Der Release-Wurzelschlüssel kann offline liegen; die CI signiert dann mit einem Unterschlüssel (`keygen delegate`, Secret `MPVPN_SIGNING_CERT`). Details und Umstellung: [docs/supply-chain.md](../supply-chain.md).

## 8. RAM-Disk-Image betreiben

Das Image startet ein komplettes Alpine-System in den Arbeitsspeicher; nichts wird auf eine Platte geschrieben. Die Einstellungen liegen verschlüsselt auf einem USB-Schlüssel (LUKS2) bzw. einer zweiten virtuellen Platte. Ausführlich: [Installationsanleitung](installation.md), technisch: [ramdisk/README.md](../../ramdisk/README.md).

### 8.1 Medien

Ein Release enthält: `mpvpn-x86_64.iso` (CD, USB-Stick per `dd`, VM; BIOS und UEFI, Secure Boot aus), `mpvpn-x86_64.qcow2` (KVM), `vmlinuz-mpvpn` + `initramfs-mpvpn` + `mpvpn.ipxe` (PXE).

### 8.2 Ersteinrichtung

1. Image booten, an der Konsole als `root` anmelden (kein Passwort, nur Konsole).
2. MPVPN über `https://<ip>:9090` einrichten (Kapitel 2.3).
3. USB-Schlüssel vorbereiten und speichern:

   ```sh
   mpvpn-usb-init /dev/sdX   # Partition "MPVPN-KEY", LUKS2 (Argon2id) + ext4 – löscht den Stick
   mpvpn-vault-sync          # fragt nach einer neuen Master-Passphrase und der Disk-Passphrase
   ```

4. Optional `passwd` (Root-Passwort der Konsole wird mitgesichert), Netz in `/etc/network/interfaces` anpassen, Hostname setzen, dann erneut `mpvpn-vault-sync`.
5. Neustart: Disk- und Master-Passphrase an der Konsole → alles ist wieder da, der Schlüssel ist danach geschlossen (`lsblk` zeigt kein `crypt`-Gerät).

### 8.3 Betrieb

| Befehl | Wirkung |
|---|---|
| `mpvpn-vault-sync` | Zustand verschlüsseln und auf den Schlüssel schreiben (öffnet ihn kurz) |
| `mpvpn-vault-sync --status` / `mpvpn-persist-status --long` | persistent oder flüchtig, mit Grund |
| `mpvpn-vault-sync -o DATEI` | Zustand nur in eine Datei schreiben (z. B. für PXE) |
| `mpvpn-usb-mount` / `mpvpn-usb-umount` | Schlüssel zur Wartung kurz einhängen |

Automatisch gespeichert wird alle 15 Minuten (wenn sich etwas geändert hat) und beim Herunterfahren. Wurde der Tresor beim Start nicht entschlüsselt (falsche Passphrase, Zeitüberschreitung), schreibt die Box **nie** auf den Schlüssel.

### 8.4 Bootparameter

Auf der Kernel-Befehlszeile (GRUB-Eintrag, iPXE-Skript) oder in `/etc/conf.d/mpvpn-ramdisk` eines privaten Images:

| Parameter | Bedeutung |
|---|---|
| `mpvpn.vault_dev=DEV` | Schlüssel-Gerät (`/dev/sdb1`, `LABEL=…`, `UUID=…`) |
| `mpvpn.vault=URL` | Tresor beim Boot herunterladen (PXE, nur lesend) |
| `mpvpn.keyfile=PFAD\|URL` | LUKS-Schlüsseldatei (unbeaufsichtigter Start) |
| `mpvpn.keymap=de` | Tastaturbelegung für die Passphrase-Abfragen |
| `mpvpn.timeout=SEK`, `mpvpn.wait=SEK` | Wartezeit der Abfragen / auf den USB-Schlüssel |
| `mpvpn.nosave` | nie speichern |
| `mpvpn.panic_on_usb_pull=yes`, `mpvpn.panic_poweroff=no`, `mpvpn.duress_hash=…`, `mpvpn.deadman_days=N` | Notfall (Kapitel 10) |
| `mpvpn.verify=enforce\|strict\|warn\|off` | Prüfung des Boot-Mediums (Kapitel 7) |

Hinweis: `/etc` der laufenden RAM-Disk ist Teil des Images im Arbeitsspeicher. Änderungen an `/etc/conf.d/mpvpn-ramdisk` gehen beim Neustart verloren; dauerhafte Bootparameter gehören auf die Kernel-Befehlszeile des Bootmediums oder in ein eigenes Image (`ramdisk/build/build-image.sh`).

## 9. Netz-Fingerprint einrichten

Ziel: Router und Provider sehen weder die Werks-MAC noch den Hostnamen noch Name und Version des DHCP-Programms, und die TTL verrät das Betriebssystem nicht. Alles ist aus, bis es eingestellt wird.

```yaml
fingerprint:
  interface: eth0            # WAN-Karte
  randomize_mac: true
  neutral_hostname: box      # nur mit send_hostname: true
  send_hostname: false       # false = gar keinen Hostnamen senden
  dhcp_client_id: none       # "" = MAC, none, Wort oder 0x<hex>
  dhcp_vendor_class: MSFT_5.0
  normalize_ttl: 64
```

**Auf normalen Installationen** einmal die WAN-Schnittstelle in `/etc/network/interfaces` ergänzen (auf der RAM-Disk macht das `mpvpn-netcfg` selbst):

```
auto eth0
iface eth0 inet dhcp
  udhcpc-opts "$(cat /etc/mpvpn/dhcp/$IFACE.opts 2>/dev/null)"
  dhcp-hostname $(/usr/local/bin/mpvpn-dhcp-hostname)
```

Dann neu booten. Der Dienst `mpvpn-fingerprint` setzt die MAC und schreibt die DHCP-Identität, **bevor** das Netz startet, sodass schon die erste DHCP-Anfrage neutral ist. Fehlen die zwei Zeilen, warnt MPVPN im Log.

Prüfen: `ip link show eth0` (zufällige MAC, `permaddr` zeigt die echte), `cat /etc/mpvpn/dhcp/eth0.opts`, `nft list table inet mpvpn_ttl`; am zuverlässigsten ein Mitschnitt von einem anderen Gerät im selben Netz (`tcpdump -n -vvv port 67 or port 68`).

Gilt für `udhcpc` über `ifupdown-ng` (Alpine-Standard). Mit `dhcpcd` oder NetworkManager greifen nur MAC und TTL. Details: [docs/netz-fingerprint.md](../netz-fingerprint.md).

## 10. Notfall einrichten

| Funktion | Einschalten | Wirkung |
|---|---|---|
| Panik-Knopf | immer verfügbar (Webinterface, Dashboard) | alle Tunnel zu, Kill-Switch hart zu; RAM-Disk: Schlüssel löschen + aus |
| Totmannschalter | Einstellungen → Totmannschalter (live) bzw. `emergency.dead_mans_switch_days: N` (RAM-Disk auch `DEADMAN_DAYS` / `mpvpn.deadman_days=N`, der größere Wert gilt); Einchecken im Dashboard | nach N Tagen ohne Check-in wie Panik |
| USB abziehen (RAM-Disk) | `PANIC_ON_USB_PULL=yes` / `mpvpn.panic_on_usb_pull=yes` | Schlüssel löschen + aus |
| Duress-Passphrase (RAM-Disk) | Hash aus `mpvpn-duress-hash` per `mpvpn.duress_hash=…` oder Image-Build `MPVPN_DURESS_HASH=…` | still löschen, danach wie „kein USB-Schlüssel“ |

Wichtige Punkte:

- **Nach Panik oder Totmannschalter** bleibt der Kill-Switch auch beim Stoppen des Dienstes zu, selbst ohne `tun.kill_switch`. Zurück: `rc-service mpvpn restart`. Beim Totmannschalter vorher im Webinterface bestätigen (oder `date +%s > /etc/mpvpn/deadman.lastseen`), sonst löst er beim Start sofort wieder aus.
- **Duress-Hash** nur mit einfachen Anführungszeichen speichern (`DURESS_HASH='…'`): Er enthält ein `$`. Nie in ein öffentliches Image.
- **`PANIC_POWEROFF=no`** löscht, schaltet aber nicht aus – für einen ersten Test.

Details und Prüfanleitungen: [docs/notfall.md](../notfall.md).

## 10a. Fernzugang (Management-WireGuard, optional)

Webinterface und SSH sind nur aus dem LAN erreichbar. Für den Zugriff von unterwegs öffnet man keinen Port für das Webinterface, sondern schaltet unter Einstellungen → Fernzugang einen eigenen kleinen WireGuard-Server ein (`mpvpn-mgmt`, Standard UDP 51830, Netz 10.255.77.0/24). Jedes Gerät bekommt einen eigenen Schlüssel (Datei/QR einmalig); am Router nur den UDP-Port weiterleiten. Optional lässt sich das Webinterface ganz auf den Tunnel beschränken (erst nach der ersten erfolgreichen Verbindung; Notausgang an der Konsole: `mpvpn-pro -set mgmt_wg_lan=yes`). Details: [docs/management-wireguard.md](../management-wireguard.md).

**Zugang für unterwegs (Road Warrior):** Eigene Handys und Laptops schicken über einen zweiten WireGuard-Server (`mpvpn-rw`, UDP 51831, Netz 10.255.78.0/24) ihren gesamten Verkehr über die Box und deren Uplinks. Je Gerät Schlüssel + Preshared Key, MTU 1280, QR-Code/Datei einmalig; die Geräte erreichen auf der Box nur DNS und den PSK-Dienst und werden nur in den Tunnel weitergeleitet. Geräte mit MPVPN holen sich über den PSK-Dienst stündlich einen neuen Preshared Key (TLS 1.3, X25519MLKEM768); die WireGuard-App behält den festen (`rw_wg_psk`, Standard an). Details: [docs/roadwarrior.md](../roadwarrior.md).

## 10a'. Tailscale / Headscale (optional)

Zwei getrennte Funktionen, beide mit dem Alpine-Paket `tailscale` (im RAM-Disk-Image enthalten); MPVPN startet `tailscaled` selbst (Dienst des Pakets aus lassen), Log-Uploads sind aus, nur IPv4.

- **Tailscale-Uplink:** Uplink mit `[Tailscale]`-Profil (`LoginServer` = Headscale-URL oder leer, `AuthKey`, `ExitNode` Pflicht). Pro Uplink ein eigener `tailscaled` im Userspace als Benutzer `mpvpn-ts`; Verkehr erst, wenn der Exit-Node online ist. Webinterface: Verbindung → Tailscale / Headscale.
- **Exit-Node:** die Box als Exit-Node (und Subnet-Router) im Tailnet, damit Geräte von unterwegs alles über MPVPN schicken. Braucht den Capture-Modus. Einstellungen → Fernzugang oder `-set tailscale=yes`, Key mit `-tailscale-key -`, Freigabe im Tailnet (Headscale `nodes approve-routes`).

Firewall: Tabellen `inet mpvpn_ts` (fwmark für die eigenen Pakete von `tailscaled`) und `ip mpvpn_ts_nat` (SNAT ins LAN), Kill-Switch-Regeln für `tailscale0`. Details: [docs/tailscale.md](../tailscale.md).

## 10a''. Anbieter-Client als Uplink (optional)

Für Anbieter mit eigenen Protokollen (AdGuard VPN, NordVPN mit NordWhisper, Surfshark mit Dausos) startet MPVPN den offiziellen Linux-Client des Anbieters in einem eigenen Netzwerk-Namespace und nimmt dessen Tunnel als Uplink: Uplink mit `[Client]`-Profil (`Preset = adguard|nordvpn|surfshark|custom`, `Location`, `Protocol`, bei NordVPN `Token`, bei Surfshark `Username`/`Password`). Webinterface: Verbindung → Anbieter-Client – MPVPN lädt den Client dabei selbst (feste Version, SHA-256 aus den signierten Angaben des Anbieters, unter Alpine mit `gcompat` und für NordVPN dem glibc-Shim) nach `/etc/mpvpn/fremd/bin/`. AdGuard meldet man auf der Übersicht mit **Anmelden** an (Link für den Browser) oder in der Shell: `mpvpn-pro -client-run <uplink> -- adguardvpn-cli login`. Die Übersicht zeigt je Client-Uplink Zustand und Ausgang (IP, Ort). API: `GET/POST /api/clients/packages`, `GET/POST /api/clients/login`.

Firewall: im Namespace Tabelle `inet mpvpn_fcns` (MPVPNs Verbindungen nur durch den Tunnel des Clients), auf der Box `inet mpvpn_fc` und `ip mpvpn_fc_nat` (Client-Pakete mit fwmark direkt ins WAN, NAT, keine Dienste der Box für die Namespaces). Details: [docs/fremd-client.md](../fremd-client.md).

## 10b. VLANs, Routing je VLAN, Geräteerkennung


MPVPN legt 802.1Q-VLANs selbst an (`eth0.10` …), ist darin Gateway, DNS und auf Wunsch DHCP-Server und schickt jedes VLAN nur über seine Uplinks (Abschnitt `vlans:` der Konfiguration, Webinterface: Netzwerk → VLANs, Shell: `-set vlans='[…]'` als JSON). Pro VLAN: `uplinks` (leer = alle, `[direct]` = ohne VPN), `fallback` (sonst wird verworfen, wenn alle eigenen Uplinks fehlen), `admin` (Webinterface nur noch aus Admin-VLANs, Management-WireGuard und lokal – nftables `inet mpvpn_in`), `isolate` (nur Tunnel + DNS/DHCP der Box), `dhcp` (Bereich, Lease, DNS, Domain, `statics`). DNS-Anfragen eines VLANs laufen nur über dessen Uplinks, der Cache ist je VLAN getrennt; Regeln/Split DNS gelten im VLAN nur mit Zielen im Pool. Regeln können nach Quelle filtern (`match.src_ip`). MPVPN entfernt nur VLAN-Schnittstellen, die es selbst angelegt hat (`/var/lib/mpvpn/vlans.state`).

Voraussetzung: Switch-Port zur Box als Trunk (VLANs getaggt), Kernel mit `8021q` (Alpine, Debian, Ubuntu, Alma/Rocky; das RAM-Disk-Image lädt es beim Start). **Notausgang**, wenn man sich mit `admin: true` ausgesperrt hat: an der Konsole/per SSH `mpvpn-pro -set vlans='[]'` oder das VLAN ohne `admin` setzen; das Webinterface selbst lässt eine aussperrende Änderung nicht zu und nimmt Admin-Änderungen ohne Bestätigung nach 90 s zurück.

Geräteerkennung (Netzwerk → Geräte): Nachbartabelle, DHCP-Leases, aktiver Scan privater Netze bis /22 alle 5 min, mDNS/NetBIOS-Namen, Hersteller aus dem eingebauten IEEE-OUI-Register, Uplinks je Gerät. Nur im RAM. Schalter `clients.discovery`, `clients.scan`, `clients.log` (bzw. `-set clients_discovery|clients_scan|clients_log=yes|no`); `logging.no_log` schaltet den Verlauf ab. Gerät → Uplink: Netzwerk → Gerät anklicken → „Uplink für dieses Gerät“ legt eine Regel mit nur `src_ip` (Adresse/32, Priorität 1000) an; Shell `-device-uplink IP=UPLINK`. Meldung neuer, unbekannter Geräte: `clients.notify` (braucht den Verlauf), Liste `clients.known` (MACs; beim Einschalten ohne Liste werden die anwesenden Geräte übernommen, gespeichert in der Admin-Datenbank), optional Push per HTTP-POST an `clients.notify_url` (ntfy/Gotify/Webhook, durch die Tunnel, max. 20/h); Meldung auch im Protokoll (WARN) und Audit-Log. Details: [docs/vlan.md](../vlan.md).

## 11. Spuren & Speicher

| Maßnahme | Einstellung |
|---|---|
| keine Logdatei, Log nur im RAM (Webinterface → Einstellungen → Protokoll) | `MPVPN_LOG="none"` in `/etc/conf.d/mpvpn`; systemd: journald mit `Storage=volatile` |
| keine Top-Domains, keine anfragebezogenen Logzeilen | `logging.no_log: true` oder im Webinterface |
| Audit-Log | immer nur im RAM (letzte 500 Einträge) |
| kein Swap für Schlüssel, keine Core-Dumps | immer an; prüfen: `grep -E 'VmLck|core' /proc/$(pidof mpvpn-pro)/status /proc/$(pidof mpvpn-pro)/limits` |

Details: [docs/spuren-und-speicher.md](../spuren-und-speicher.md).

## 12. Backup und Wiederherstellung

Backups erstellt und spielt man im Webinterface ein (Benutzerhandbuch, Kapitel 8). Sie sind im offenen **age**-Format verschlüsselt und lassen sich notfalls ohne MPVPN öffnen (age ab 1.3 für quantensichere Schlüssel):

```sh
age -d -i schluessel.txt -o backup.tar.gz mpvpn-backup-….age && tar xzf backup.tar.gz
```

Zusätzlich sichern: `config.vault` + `vault.env` (normale Installation) bzw. den USB-Schlüssel samt Passphrasen (RAM-Disk).

## 13. Fehlersuche

### 13.1 Wo nachsehen

| Quelle | Befehl |
|---|---|
| Dienststatus | `rc-service mpvpn status` / `systemctl status mpvpn` |
| Log | `tail -f /var/log/mpvpn.log` / `journalctl -u mpvpn -f`; bei `MPVPN_LOG=none` im Webinterface |
| Gesundheit | `wget -qO- http://127.0.0.1:8080/api/health` – `ok`, `degraded` (kein Uplink gesund) oder `panic` |
| Firewall | `nft list ruleset` (Tabellen `mpvpn`, `mpvpn_in`, `mpvpn_ipv6`, `mpvpn_ttl`) |
| Routing | `ip rule`, `ip route show table 23900` |
| RAM-Disk | `mpvpn-persist-status --long`, `cat /run/mpvpn/vault.state` |

### 13.2 Häufige Fälle

**Ausgesperrt aus dem Webinterface (Passwort vergessen).** An der Konsole oder per SSH als root:

```sh
mpvpn-pro -config /etc/mpvpn/config.vault -reset-admin-password
```

Fragt zweimal nach dem neuen Passwort (ohne Anzeige) und meldet alle Sitzungen ab. Auf der RAM-Disk danach `mpvpn-vault-sync`, damit es bleibt.

**Zweiter Faktor verloren (Handy, Sicherheitsschlüssel).** `mpvpn-pro -config … -reset-2fa` entfernt TOTP und alle Sicherheitsschlüssel; danach im Webinterface neu einrichten.

**Webinterface nach geänderter Adresse/Port nicht erreichbar.** Wurde die Änderung nicht mit „Beibehalten“ bestätigt, setzt MPVPN sie nach 90 Sekunden zurück. Wurde sie bestätigt, steht die aktuelle Adresse im Log (`admin-ui listening addr=…`).

**Kein Internet, alle Uplinks DOWN.**
1. `api/health` und Log prüfen – Zeitfehler (Uhr der Box), abgelaufene Zugangsdaten, Server nicht erreichbar.
2. Steht der Status auf `panic`, war der Panik-Knopf oder Totmannschalter aktiv → Kapitel 10.
3. Mit Kill-Switch ist „kein Internet ohne Tunnel“ gewollt; zum Test kurz `tun.kill_switch: false`.

**RAM-Disk meldet „IMAGE VERIFICATION failed“, USB-Schlüssel wird nicht entsperrt.** Das Boot-Medium passt nicht zu den signierten Prüfsummen (`cat /run/mpvpn/image-verify` nennt die Datei). Stick nicht weiter benutzen, frisches Image aus dem Release schreiben. Nur zur Diagnose einmalig mit `mpvpn.verify=warn` am GRUB-Prompt booten.

**Update wird nicht angeboten oder schlägt fehl.** Fehlermeldung steht in der Update-Karte bzw. bei `mpvpn-pro -update-check`: „update server unreachable“ → Netz/DNS der Box oder `updates.url` prüfen; „HTTP 404“ → unter der Adresse liegt kein Release (eigener Spiegel: `manifest.json` fehlt); „signature invalid“ oder „sha256 mismatch“ → nichts wurde installiert, Release prüfen.

**Domain-Regeln greifen nicht.** Die Geräte fragen nicht MPVPN als DNS (Kapitel 5). MPVPN warnt beim Start im Log.

**Leak-Test gelb („unbestimmt“).** Alle IP-Dienste haben über diesen Uplink abgelehnt (meist HTTP 429 bei geteilten Austritts-IPs, z. B. AdGuard). Kein Leck-Hinweis. Echten DNS-Leck-Test auf der Box: `tcpdump -ni eth0 port 53` mitlaufen lassen und über `nslookup NAME 127.0.0.1` auflösen – Pakete an Uplink-Server, die auf Port 53 lauschen (OpenVPN/WireGuard, z. B. NordVPN `:53`), sind verschlüsselter Tunnelverkehr; im Klartext darf nichts auftauchen.

**Leak-Test rot.** Austritts-IP gleich der WAN-IP: Gateway-Betrieb aktiv? Kill-Switch aktiv? `nft list table inet mpvpn` und `ip rule` prüfen; steht der Dienst eventuell auf „Direkt“ per Regel?

**Post-Quantum automatisch (`pq_auto`, Standard an):** OpenVPN bietet X25519MLKEM768 immer zuerst an; WireGuard-Uplinks zu Mullvad (Tunneladresse 10.64.0.0/10 oder DNS 10.64.0.1) handeln den ML-KEM-1024-Schlüssel von selbst aus, warten darauf bis zu 30 s und laufen danach notfalls klassisch weiter (Log: „Mullvad relay detected …“, „post-quantum pre-shared key active“). Andere WireGuard-Anbieter werden nicht angefragt. Abschalten: `mpvpn-pro -set pq_auto=no` bzw. `pq_auto: false` (nach Dienst-Neustart).

**Mullvad im Anbieter-Assistenten (`mullvad_api`, Standard an):** erlaubt dem Assistenten Mullvads API (Serverliste, Schlüsselanmeldung, Multihop, SOCKS5-Liste). Abschalten: `mpvpn-pro -set mullvad_api=no` bzw. `mullvad_api: false`, gilt sofort; bestehende Mullvad-Uplinks laufen weiter – [docs/anbieter-assistent.md](../anbieter-assistent.md).

**Uplink mit „Post-Quantum erzwingen“ kommt nicht hoch.** Der Server bietet keinen hybriden Schlüsselaustausch an (OpenVPN) bzw. ist kein Mullvad-Server (WireGuard). Option abschalten oder anderen Server wählen.

**RAM-Disk ist „flüchtig“.** `mpvpn-persist-status --long` nennt den Grund: kein Schlüssel beim Boot, Passphrase falsch, Netz-Tresor (nur lesend).

**Vault-Passwort verloren.** Ohne `vault.env` bzw. das Passwort lässt sich `config.vault` nicht öffnen. Neu einrichten (`mpvpn-pro -setup -reconfigure`) und ein Backup aus dem Webinterface einspielen.

## 14. Referenz: Kommandozeile

| Option | Wirkung |
|---|---|
| `-config PFAD` | Konfiguration (`.vault` oder `.yaml`) |
| `-version` | Version mit Commit und Build-Zeit ausgeben |
| `-install` | dieses Programm als Dienst einrichten (Pakete, OpenRC/systemd, IPv6 aus) – wie `deploy/install.sh`, braucht root; wiederholbar |
| `-setup`, `-reconfigure`, `-setup-addr` | Einrichtungsassistent (erneut) starten |
| `-encrypt-config DATEI` | Klartext-YAML in den Vault `-config` verschlüsseln |
| `-vault-password` | Vault-Passwort (sonst `MPVPN_VAULT_PASSWORD` bzw. `vault.env`); in der Prozessliste sichtbar, besser die Datei |
| `-vault-password-file` | Vault-Passwort aus dieser Datei lesen |
| `-vault-export DATEI`, `-vault-import DATEI` | verschlüsselten Tresor exportieren/importieren |
| `-verify-update DATEI -verify-sig SIG` | Signatur einer Datei prüfen |
| `-get` | alle Einstellungen des Webinterfaces ausgeben (`KEY=VALUE`) |
| `-set KEY=VALUE` | eine Einstellung ändern (mehrfach möglich), z. B. `-set deadman_days=7 -set paranoid=yes`; geprüft wie im Webinterface, der laufende Dienst übernimmt sie sofort |
| `-panic` | Notfall von der Shell: wie der Panik-Knopf (Signal an den laufenden Dienst) |
| `-deadman-checkin` | beim Totmannschalter einchecken |
| `-paranoid-new-key` | neuen Klopf-Schlüssel für den Paranoid-Modus erzeugen und ausgeben |
| `-knock URL -knock-key KEY` | Paranoid-Modus: ein Lebenszeichen an die Box (`imaps://`, `imap://`, `submission://`, `smtp://`, `dns://`) |
| `-sinkhole-status`, `-sinkhole-check NAME[@IP]` | Werbeblocker: Listen mit Größe und Stand; ob und durch welche Liste ein Name (für dieses Gerät) gesperrt ist, Rückgabewert 3 = gesperrt. Einschalten: `-set dns_sinkhole=yes` – [docs/dns-sinkhole.md](../dns-sinkhole.md) |
| `-ipv6-check` | fragt die Router in LAN und VLANs, ob sie IPv6 verteilen (damit gingen Geräte an MPVPN vorbei); Rückgabewert 2, wenn ja – [docs/leak-schutz.md](../leak-schutz.md) |
| `mpvpn-hostcheck [--fix\|--revert\|--leaktest]` | (nur Debian/Ubuntu/RHEL) DNS über den Tunnel, `/etc/resolv.conf`, sudo-Pfad prüfen bzw. einstellen – Kapitel 2.2.1 |
| `-client-run UPLINK -- BEFEHL …` | Anbieter-Client-Uplink: Befehl im Namespace des laufenden Clients ausführen (Anmeldung, Status) – [docs/fremd-client.md](../fremd-client.md) |
| `-tailscale-key KEY\|-\|none`, `-tailscale-status` | Tailscale/Headscale: Pre-Auth-Key des Exit-Nodes verschlüsselt speichern; Status von Exit-Node und Tailscale-Uplinks – [docs/tailscale.md](../tailscale.md) |
| `-mgmt-add NAME`, `-mgmt-list`, `-mgmt-remove NAME` | Management-WireGuard: Gerät anlegen (gibt die WireGuard-Datei aus), auflisten, entfernen – [docs/management-wireguard.md](../management-wireguard.md) |
| `-rw-add NAME`, `-rw-list`, `-rw-remove NAME`, `-rw-link NAME` | Zugang für unterwegs: Gerät anlegen (gibt die WireGuard-Datei mit PSK aus), auflisten, entfernen; neuer HTTP/3-Link (hysteria2://) für die Tarnung als HTTPS; `-rw-list` zeigt auch das Zertifikat (Let's Encrypt, Ablauf). Zertifikat per `-set rw_h3_acme=…`, DNS-Token per `-set rw_h3_dns_token=…` (verschlüsselt) – [docs/roadwarrior.md](../roadwarrior.md) |
| `-tg-add NAME` (mit `-tg-days N`), `-tg-list`, `-tg-remove NAME` | Telegram-Proxy von außen: Zugang für eine Person anlegen (gibt den Link einmal aus, auf Wunsch befristet), auflisten, sperren – [docs/telegram-proxy.md](../telegram-proxy.md) |
| `-cert-list`, `-cert-add 'domains=NAME[,NAME] dns=ANBIETER use=admin,h3,obfs'`, `-cert-renew ID`, `-cert-remove ID` | Zertifikate von Let's Encrypt: anzeigen, ausstellen (API-Token auf stdin), sofort erneuern, löschen – [docs/zertifikate.md](../zertifikate.md) |
| `-set vlans='[{"id":10,"address":"10.10.0.1/24","uplinks":["nord-de"]}]'` | VLANs setzen (JSON, ersetzt die Liste der Datei; leer = Datei) – [docs/vlan.md](../vlan.md) |
| `-set clients_log=no` | Verlauf der Geräteerkennung aus (`clients_discovery`, `clients_scan` ebenso) |
| `-provider-locations ID`, `-provider-servers ID/LAND[/STADT] [-provider-proto P]` | Anbieter-Assistent: Länder/Städte bzw. Server anzeigen (`nordvpn`, `pia`, `mullvad`, `ivpn`, `azirevpn`, `surfshark`) |
| `-provider-add ID/LAND[/STADT] [-provider-count N] [-provider-pick HOSTS] [-provider-proto P] < login` | Uplinks beim Anbieter anlegen; Zugang als `feld=wert`-Zeilen auf stdin (`token`, `username`/`password`, `account`, `private_key`, `ikev2_ca=@datei`), nicht genannte Felder bleiben; `P` = `wireguard`, `openvpn_udp`, `openvpn_tcp`, `ipsec` – [docs/anbieter-assistent.md](../anbieter-assistent.md) |
| `-provider-refresh UPLINK` | Uplink des Anbieters jetzt erneuern (PIA: neu anmelden, Schlüssel neu registrieren) |
| `-clients` | Geräte im LAN und in den VLANs jetzt suchen und mit Gateway (MPVPN/Router), Geräte-Uplink und NEW (unbekannt) ausgeben |
| `-device-uplink IP=UPLINK` | alles von einem Gerät über einen Uplink schicken (`IP=` entfernt, `list` zeigt alle) |
| `-device-known MAC[,MAC]` | Geräte als bekannt markieren (Meldung neuer Geräte; `list` zeigt die Liste) |
| `-set clients_notify=yes` | neue, unbekannte Geräte melden; `clients_notify_url=URL` für Push, `clients_known=MAC,…` ersetzt die Liste |
| `-rotate` | Rotation: jetzt auf die nächsten VPN-Verbindungen wechseln (Signal an den laufenden Dienst) |
| `-ipsec-add NAME [-ipsec-ca datei] < profil` | IPsec/IKEv2-Uplink aus einem `[IKEv2]`-Profil anlegen oder ersetzen; `-ipsec-ca` = CA des Anbieters (PEM/DER). Post-Quantum über `PQ = auto\|require\|off` und `KEM = mlkem768\|mlkem1024` im Profil; der Schalter „PQ erzwingen“ eines ersetzten Uplinks bleibt erhalten. Gilt sofort – [docs/ipsec-ikev2.md](../ipsec-ikev2.md) |
| `-rotation-servers NAME [< datei]` | Rotation: alternative Server eines WireGuard-Uplinks anzeigen bzw. aus der Eingabe setzen (`PUBKEY, host:port` je Zeile) |
| `-update-check` | neue Version mit Changelog anzeigen |
| `-update-apply` | neue Version prüfen und installieren (Binary: Dienst neu starten; RAM-Disk: Image aufs Boot-Medium) |
| `-db-snapshot DATEI`, `-db-path` | konsistente Kopie der Admin-Datenbank |
| `-reset-admin-password` | neues Admin-Passwort an der Konsole setzen |
| `-reset-2fa` | Zwei-Faktor-Anmeldung entfernen |
| `-fingerprint-boot` | Netz-Fingerprint vor dem Netzstart anwenden (vom Boot-Dienst benutzt) |
