# MPVPN – Installationsanleitung

> Schritt für Schritt von null bis zur laufenden VPN-Box. Stand: 30. November 2026.
>
> MPVPN ist **Open Source (GPL-3.0)**: Alle Funktionen sind enthalten, es gibt keine Editionen, keine Lizenzschlüssel und keine Aktivierung.
> Bedienung im Webinterface: [Benutzerhandbuch](benutzerhandbuch.md) · Betrieb und Fehlersuche: [Administratorhandbuch](administratorhandbuch.md).

**Inhalt**

1. [Welcher Weg passt?](#1-welcher-weg-passt)
2. [Was du brauchst](#2-was-du-brauchst)
3. [Herunterladen und prüfen](#3-herunterladen-und-prüfen)
4. [Weg A: RAM-Disk-Box](#4-weg-a-ram-disk-box)
5. [Weg B: Installation auf einem Linux-System](#5-weg-b-installation-auf-einem-linux-system)
6. [Einrichtungsassistent](#6-einrichtungsassistent)
7. [Den ersten VPN-Anbieter einbinden](#7-den-ersten-vpn-anbieter-einbinden)
8. [Geräte im Netz über MPVPN schicken](#8-geräte-im-netz-über-mpvpn-schicken)
9. [Prüfen, ob alles dicht ist](#9-prüfen-ob-alles-dicht-ist)
10. [Updates](#10-updates)
11. [Aus dem Quellcode bauen](#11-aus-dem-quellcode-bauen)
12. [Deinstallieren](#12-deinstallieren)
13. [Wenn etwas nicht klappt](#13-wenn-etwas-nicht-klappt)

---

## 1. Welcher Weg passt?

| | **Weg A: RAM-Disk-Box** | **Weg B: Linux-Installation** |
|---|---|---|
| Was es ist | fertiges System, startet komplett in den Arbeitsspeicher | Programm `mpvpn-pro` als Dienst auf deinem Linux |
| Startet von | USB-Stick, CD/ISO, virtueller Maschine (KVM, Proxmox, VirtualBox), Netzwerk (PXE) | Festplatte des Rechners |
| Einstellungen liegen | verschlüsselt auf einem zweiten USB-Stick (LUKS2) bzw. einer kleinen virtuellen Platte | verschlüsselt in `/etc/mpvpn/config.vault` |
| Spuren auf der Platte | **keine** – Stick ziehen, Strom weg, nichts bleibt | Konfiguration (verschlüsselt), Programm, Log |
| Gut für | eigene Gateway-Hardware (Mini-PC), Reisen, Menschen mit erhöhtem Schutzbedarf | vorhandenen Server/VPS, Raspberry-Pi-artige Geräte mit arm64, Tests |
| Unterstützt | Referenz (Alpine), vollständig getestet | Alpine (Referenz), Debian 13, Ubuntu 24.04, AlmaLinux/Rocky 9–10 |

Wenn du unsicher bist: **Weg A in einer virtuellen Maschine** ausprobieren – das kostet nichts und verändert deinen Rechner nicht.

## 2. Was du brauchst

**Für beide Wege**

- Mindestens ein Konto bei einem VPN-Anbieter mit WireGuard, OpenVPN oder IPsec/IKEv2 (z. B. NordVPN, PIA, IVPN, AzireVPN, AirVPN, Surfshark, Proton VPN, Mullvad). Mehrere Anbieter erhöhen die Ausfallsicherheit.
- Einen Rechner im selben Netz mit Browser für die Einrichtung.
- Hardware: ab 2 CPU-Kernen und 1 GB RAM (RAM-Disk: **2 GB RAM**, weil das ganze System im Arbeitsspeicher läuft), x86-64. Mit vielen Uplinks steigt der Speicherbedarf (je Tunnel ein eigener Netzwerk-Stack).
- Netzwerk: IPv4. IPv6 schaltet MPVPN bewusst ab (es tunnelt nur IPv4, damit nichts am Tunnel vorbei geht).

**Zusätzlich für Weg A (RAM-Disk)**

- Einen USB-Stick zum Starten (≥ 1 GB) **und** einen zweiten kleinen Stick als **Schlüssel** für die Einstellungen (≥ 64 MB) – oder in einer VM eine zweite virtuelle Platte (256 MB).
- Im BIOS/UEFI: Start von USB erlauben, **Secure Boot aus**.

**Zusätzlich für Weg B (Linux)**

- Root-Zugang (`sudo`), Internetzugang für die Pakete `iproute2` und `nftables` (installiert `install.sh` selbst).

## 3. Herunterladen und prüfen

Alle Dateien liegen beim neuesten Release:
<https://github.com/KevinGandalf/mpvpn-release/releases/latest>

| Datei | Wofür |
|---|---|
| `mpvpn-x86_64.iso` | RAM-Disk: USB-Stick, CD, VM (BIOS und UEFI) |
| `mpvpn-x86_64.qcow2` | RAM-Disk als fertige KVM-Platte |
| `vmlinuz-mpvpn`, `initramfs-mpvpn`, `mpvpn.ipxe` | RAM-Disk über das Netzwerk (PXE/iPXE) |
| `mpvpn-pro-linux-amd64` | Programm für Weg B |
| `SHA256SUMS` (+ `SHA256SUMS.sig`, wenn signiert) | Prüfsummen (und Signatur) |
| `mpvpn-knock-*`, `mpvpn-obfs-*` | Zusatzwerkzeuge (Paranoid-Modus, Mac-Client) |

**Prüfen** (Linux/macOS, im Download-Ordner):

```sh
sha256sum -c SHA256SUMS --ignore-missing      # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
```

Jede geladene Datei muss `OK` melden. Ist das Release signiert, prüfst du zusätzlich die Signatur – mit einem bereits installierten MPVPN:

```sh
mpvpn-pro -verify-update SHA256SUMS -verify-sig SHA256SUMS.sig
```

Windows (PowerShell): `Get-FileHash .\mpvpn-x86_64.iso -Algorithm SHA256` und den Wert mit der Zeile in `SHA256SUMS` vergleichen.

## 4. Weg A: RAM-Disk-Box

### 4.1 Auf einen USB-Stick schreiben

> **Achtung:** Der Ziel-Stick wird komplett überschrieben. Prüfe den Gerätenamen zweimal.

**Linux**

```sh
lsblk                                   # Stick finden, z. B. /dev/sdb (nicht die Systemplatte!)
sudo dd if=mpvpn-x86_64.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

**macOS**

```sh
diskutil list                           # Stick finden, z. B. /dev/disk4
diskutil unmountDisk /dev/disk4
sudo dd if=mpvpn-x86_64.iso of=/dev/rdisk4 bs=4m
diskutil eject /dev/disk4
```

**Windows / grafisch:** [balenaEtcher](https://etcher.balena.io/) oder [Rufus](https://rufus.ie/) (Modus „DD-Image“) – ISO wählen, Stick wählen, schreiben.

### 4.2 Starten

1. Den **Start-Stick** einstecken (den Schlüssel-Stick noch nicht), Rechner einschalten, Boot-Menü öffnen (je nach Gerät F12, F11, F8 oder Esc) und den Stick wählen.
2. Im GRUB-Menü:
   - **MPVPN** – Standard,
   - **deutsche Tastatur** – wenn du später Passphrasen mit Umlauten oder `z`/`y` eintippst,
   - **serielle Konsole**, **ohne Speichern** – für Sonderfälle.
3. Nach etwa 30 Sekunden steht die Anmeldung. Melde dich an der Konsole als `root` an (kein Passwort; nur an der Konsole, es gibt kein SSH).
4. Die Konsole zeigt die Adresse des Einrichtungsassistenten (`https://<IP>:9090/?pin=…`). Weiter mit [Kapitel 6](#6-einrichtungsassistent).

### 4.3 In einer virtuellen Maschine

**KVM/libvirt mit der qcow2-Platte** (ohne CD-Laufwerk):

```sh
sudo cp mpvpn-x86_64.qcow2 /var/lib/libvirt/images/
sudo qemu-img create -f qcow2 /var/lib/libvirt/images/mpvpn-key.qcow2 256M     # "Schlüssel"-Platte
sudo virt-install --name mpvpn --memory 2048 --vcpus 2 --osinfo alpinelinux3.20 --import \
  --disk /var/lib/libvirt/images/mpvpn-x86_64.qcow2,bus=virtio \
  --disk /var/lib/libvirt/images/mpvpn-key.qcow2,bus=virtio \
  --network bridge=br0,model=virtio --graphics none --console pty,target_type=serial
sudo virsh console mpvpn          # Konsole (Passphrase-Abfragen erscheinen hier)
```

`br0` ist die Netzwerkbrücke ins LAN – damit bekommt die VM eine Adresse von deinem Router und ist von anderen Geräten erreichbar. Mit dem libvirt-Standardnetz (`--network network=default`) ist sie nur vom Host aus erreichbar.

**KVM mit der ISO:** wie oben, statt `--import` und der qcow2-Platte `--cdrom /pfad/mpvpn-x86_64.iso --boot cdrom` angeben.

**Proxmox:** ISO hochladen → neue VM (Linux, 2 GB RAM) → CD = ISO, zusätzlich eine kleine VirtIO-Platte (256 MB) für den Schlüssel, VirtIO-Netzwerkkarte an der LAN-Brücke, Hardware → *Serial Port 0* für die Konsole.

**VirtualBox / VMware:** neue VM „Linux, Other 64-bit“, 2 GB RAM, ISO als CD, eine zweite kleine Platte (256 MB), Netzwerk „Netzwerkbrücke“.

### 4.4 Über das Netzwerk (PXE)

Für Profis mit eigenem PXE-Server: `vmlinuz-mpvpn`, `initramfs-mpvpn` und `mpvpn.ipxe` auf einen Webserver legen und den DHCP-Server auf das iPXE-Skript zeigen lassen. Beispiel für dnsmasq und den unbeaufsichtigten Start mit Schlüsseldatei: [ramdisk/README.md](../../ramdisk/README.md#pxe--ipxe).

### 4.5 Schlüssel-Stick einrichten (einmalig)

Ohne Schlüssel startet die Box nach jedem Neustart „leer“ (das ist gewollt: nichts liegt auf einer Platte). Damit deine Einstellungen bleiben, speichert MPVPN sie **verschlüsselt** auf dem Schlüssel-Stick. Erst den Assistenten durchlaufen ([Kapitel 6](#6-einrichtungsassistent)), dann an der Konsole:

1. Den **zweiten** Stick einstecken und finden:

   ```sh
   lsblk                       # z. B. /dev/sdb (Stick) oder /dev/vdb (VM-Platte)
   ```

2. Vorbereiten – **löscht den Stick**:

   ```sh
   mpvpn-usb-init /dev/sdX     # Partition "MPVPN-KEY", LUKS2 (Argon2id) + ext4; fragt die Disk-Passphrase
   ```

3. Speichern:

   ```sh
   mpvpn-vault-sync            # fragt beim ersten Mal nach einer neuen Master-Passphrase
   ```

   Du hast jetzt **zwei Passphrasen**: die **Disk-Passphrase** (öffnet den Stick) und die **Master-Passphrase** (entschlüsselt die gespeicherten Einstellungen). Beide in einen Passwortmanager – ohne sie sind die Einstellungen verloren, niemand kann sie wiederherstellen.

4. Optional, danach jeweils erneut `mpvpn-vault-sync`:
   - `passwd` – Root-Passwort für die Konsole,
   - `/etc/network/interfaces` – feste IP statt DHCP,
   - `echo gw1 > /etc/hostname` – Rechnername.

5. Neustart (`reboot`): An der Konsole erst die Disk-, dann die Master-Passphrase eingeben – alles ist wieder da. Der Stick ist danach wieder geschlossen und kann abgezogen werden.

Im Betrieb speichert die Box Änderungen alle 15 Minuten und beim Herunterfahren selbst. Zustand ansehen: `mpvpn-persist-status --long`.

**Notfall-Funktionen** (alle aus, bis du sie einschaltest): Stick ziehen = sofort herunterfahren und Arbeitsspeicher löschen, Duress-Passphrase, Totmannschalter, Panik-Knopf – [Administratorhandbuch, Kapitel 10](administratorhandbuch.md#10-notfall-einrichten).

## 5. Weg B: Installation auf einem Linux-System

Für Weg B brauchst du **nur das Programm** `mpvpn-pro-linux-amd64` aus dem Release. Es bringt seine Installationsdateien mit: `mpvpn-pro -install` installiert die nötigen Pakete, die Dienste (OpenRC oder systemd) und schaltet IPv6 ab. Quellcode, Go oder git sind auf der Box nicht nötig – selbst bauen: [Go-Anwendung](go-anwendung.md).

### 5.1 Alpine-Box von Null aufsetzen (empfohlen)

Alpine ist klein, startet schnell und ist das Referenzsystem von MPVPN. So entsteht eine eigene VPN-Box auf einem Mini-PC oder in einer VM:

**1. Alpine herunterladen** von <https://alpinelinux.org/downloads/>, Architektur **x86_64**:

- **Standard** – für echte Hardware (Mini-PC, alter Rechner),
- **Virtual** – für VMs (KVM, Proxmox, VirtualBox, VMware; kleiner, passender Kernel).

Prüfsumme vergleichen (`sha256sum alpine-*.iso` mit der `.sha256`-Datei daneben), dann auf einen USB-Stick schreiben wie in [4.1](#41-auf-einen-usb-stick-schreiben) oder in der VM als CD einlegen. VM-Empfehlung: 2 CPU, 1 GB RAM, 4 GB Platte, Netzwerkkarte an der LAN-Brücke.

**2. Starten und anmelden:** als `root`, ohne Passwort.

**3. Installieren mit `setup-alpine`** – die Fragen und passende Antworten:

| Frage | Antwort |
|---|---|
| Keyboard layout | `de`, dann `de` (oder `de-nodeadkeys`) |
| Hostname | z. B. `mpvpn` |
| Interface | `eth0`, dann `dhcp` (feste IP: siehe Schritt 6) |
| Root password | ein starkes Passwort (im Passwortmanager speichern) |
| Timezone | `Europe/Berlin` |
| Proxy | `none` |
| NTP client | `chrony` (richtige Uhrzeit ist für VPN-Schlüssel wichtig) |
| APK mirror | `f` (schnellsten suchen) oder `1` |
| Setup a user | `no` – oder einen Benutzer für SSH anlegen |
| SSH server | `openssh`, wenn du die Box per SSH verwalten willst, sonst `none` |
| Disk & install | die Platte, z. B. `sda` bzw. `vda`, Modus `sys`, Löschen mit `y` bestätigen |

Danach `reboot` und den USB-Stick bzw. die ISO entfernen.

**4. System aktualisieren:**

```sh
apk update && apk upgrade
```

**5. MPVPN installieren:**

```sh
cd /root
wget https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/mpvpn-pro-linux-amd64
wget https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS 2>/dev/null | grep mpvpn-pro    # muss "mpvpn-pro-linux-amd64: OK" zeigen
chmod +x mpvpn-pro-linux-amd64
./mpvpn-pro-linux-amd64 -install       # Pakete, Dienste, IPv6 aus → /usr/local/bin/mpvpn-pro
rc-service mpvpn start
tail -f /var/log/mpvpn.log             # zeigt die Adresse des Einrichtungsassistenten
```

Weiter mit dem [Einrichtungsassistenten](#6-einrichtungsassistent). Die heruntergeladene Datei kannst du danach löschen (`rm mpvpn-pro-linux-amd64 SHA256SUMS`).

**6. Optional – feste IP-Adresse** (empfohlen, wenn die Box das Gateway deines Netzes ist), `/etc/network/interfaces`:

```
auto eth0
iface eth0 inet static
    address 192.168.1.2/24
    gateway 192.168.1.1
```

Danach `rc-service networking restart`. Die Adresse muss im Netz frei sein und außerhalb des DHCP-Bereichs deines Routers liegen.

### 5.2 Debian, Ubuntu, AlmaLinux, Rocky Linux

Derselbe Weg auf einem bestehenden System:

```sh
curl -LO https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/mpvpn-pro-linux-amd64
curl -LO https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
chmod +x mpvpn-pro-linux-amd64
sudo ./mpvpn-pro-linux-amd64 -install
sudo systemctl start mpvpn
journalctl -u mpvpn -f               # zeigt die Adresse des Assistenten
```

- **Debian/Ubuntu:** `-install` passt **systemd-resolved** an, damit auch die DNS-Anfragen des Rechners selbst durch den Tunnel gehen. Prüfen und zurücknehmen: `sudo mpvpn-hostcheck --leaktest` bzw. `--revert`. Unverändert lassen: `sudo MPVPN_RESOLVED=no ./mpvpn-pro-linux-amd64 -install`.
- **Alma/Rocky:** `-install` öffnet in **firewalld** die Ports 9090 (Assistent), 8443 (Webinterface), 53 (DNS) und 67/udp (DHCP) und setzt die **SELinux**-Labels. Selbst verwalten: `MPVPN_FIREWALLD=no`.

### 5.3 Was `-install` einrichtet

| Was | Wozu |
|---|---|
| `/usr/local/bin/mpvpn-pro` | das Programm |
| Dienst `mpvpn` | MPVPN selbst, Neustart nach Absturz oder Update |
| Dienst `mpvpn-firewall` (beim Boot) | Kill-Switch und IPv6-Sperre, **bevor** das Netz startet |
| Dienst `mpvpn-fingerprint` (beim Boot) | Netz-Fingerabdruck vor dem ersten DHCP (ohne Einstellung wirkungslos) |
| `/etc/sysctl.d/90-mpvpn-disable-ipv6.conf` | IPv6 ab dem Boot aus |
| Pakete `iproute2`, `nftables`, `procps`, `ca-certificates` | Routing, Firewall, Systemeinstellungen, TLS – nur wenn sie fehlen |
| `/etc/profile.d/mpvpn-update.sh` | Hinweis auf neue Versionen bei der Anmeldung |

`-install` lässt sich gefahrlos wiederholen (z. B. nach einem Update von Hand); vorhandene Einstellungen in `/etc/mpvpn` und `/etc/conf.d/mpvpn` bleiben unverändert. Wer aus dem Quellcode installiert, nimmt `deploy/install.sh` – es macht dasselbe ([Go-Anwendung, Kapitel 6](go-anwendung.md#6-bereitstellen)).

## 6. Einrichtungsassistent

Beim allerersten Start (RAM-Disk ohne Schlüssel oder neue Installation) startet MPVPN einen **einmaligen** Assistenten. Konsole bzw. Log zeigen:

```
  Setup (once-only)
  URL:   https://192.168.1.10:9090/?pin=AB3DK9PQ
  PIN:   AB3DK9PQ
  Cert:  SHA-256 4F:1A:…:9C
```

1. Die URL auf einem Rechner im selben Netz öffnen. Der Browser warnt vor dem selbst ausgestellten Zertifikat – **vergleiche den Fingerabdruck** im Browser (Schloss-Symbol → Zertifikat → SHA-256) mit der Zeile `Cert:` auf der Konsole, erst dann fortfahren.
2. **Vault-Passwort**: verschlüsselt die Konfiguration. Vom Generator erzeugen lassen und im Passwortmanager speichern.
3. **Admin-Passwort**: dein Login für das Webinterface (mindestens 8 Zeichen, anders als das Vault-Passwort).
4. **Erster Uplink**: einen Namen vergeben (z. B. `wg-de`) und den Inhalt einer WireGuard-Datei deines Anbieters einfügen (`[Interface]` … `[Peer]` …). Die Datei muss im `[Interface]` eine IPv4-Zeile `Address = 10.x.x.x/32` enthalten – sonst diese Adresse ins Feld `local_ip` eintragen. **Schlüssel erzeugen** nur benutzen, wenn du den neuen öffentlichen Schlüssel beim Anbieter hinterlegst: Der Anbieter vergibt zu jedem Schlüssel eine eigene Adresse, und genau diese gehört dann in `Address`. Wer eine fertige Datei aus dem Anbieter-Konto einfügt, braucht den Knopf nicht. Der Assistent **prüft die eingefügte Datei sofort** und zeigt darunter, was er korrigiert hat (z. B. Zeilenumbrüche aus iPhone/iPad-Notizen) und was fehlt – jeweils mit Vorschlag; **Bereinigte Fassung übernehmen** setzt den korrigierten Text ein ([Administratorhandbuch 2.3a](administratorhandbuch.md#23a-prüfung-eingefügter-wireguard-dateien)). Überzählige Karten (Uplink, Regel, Liste) mit **✕ Entfernen** löschen; komplett leere Karten werden ignoriert. Weitere Anbieter und Protokolle kommen später bequem im Webinterface dazu ([Kapitel 7](#7-den-ersten-vpn-anbieter-einbinden)).
5. **Default-Route über MPVPN**: einschalten, wenn die Box als VPN-Gateway für dein Netz dienen soll (Normalfall). Eine offene SSH-Verbindung kann dabei kurz abreißen.
6. **Verschlüsseln & speichern**. MPVPN startet im VPN-Betrieb neu. Der Assistent kommt nicht wieder.

Danach erreichst du das Webinterface unter **`https://<IP der Box>:8443`**. Empfohlen als Nächstes: Einstellungen → Sicherheit → **Zwei-Faktor-Anmeldung** (Authenticator-App oder Sicherheitsschlüssel).

RAM-Disk: jetzt den Schlüssel-Stick einrichten ([4.5](#45-schlüssel-stick-einrichten-einmalig)), sonst ist nach dem nächsten Neustart alles weg.

## 7. Den ersten VPN-Anbieter einbinden

**Am bequemsten – Anbieter-Assistent** (Menü **Anbieter**): Anbieter aufklappen, Zugangsdaten bzw. Token eingeben, Land, Stadt, Protokoll und Server wählen, **Anlegen** – MPVPN erzeugt die Schlüssel und legt die Uplinks an. Für NordVPN, PIA, IVPN, AzireVPN, AirVPN und Surfshark direkt über deren Schnittstellen; für Proton VPN, Windscribe, ExpressVPN und PureVPN als geführter Import der Dateien aus deinem Konto. Mullvad: WireGuard-Dateien aus dem Mullvad-Konto über **Verbindung** importieren (Mullvad hat einer Nutzung seiner Schnittstelle durch MPVPN nicht zugestimmt).

**Von Hand – Menü Verbindung**: Typ wählen (WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5), Datei hochladen oder Werte eintragen, **Anlegen**. Die Verbindung erscheint unter **Uplinks** und ist sofort aktiv.

**Ohne Webinterface** (Shell):

```sh
mpvpn-pro -provider-locations nordvpn                          # Länder/Städte
printf 'token=…\n' | mpvpn-pro -provider-add nordvpn/DE -provider-count 2
mpvpn-pro -get                                                 # aktuelle Einstellungen
```

Empfehlung: **mindestens zwei Uplinks**, am besten bei verschiedenen Anbietern. Fällt einer aus, laufen neue Verbindungen in Sekunden über die anderen.

## 8. Geräte im Netz über MPVPN schicken

Es gibt drei Wege – von „alles automatisch“ bis „nur ausgewählte Geräte“:

1. **MPVPN als DHCP-Server** (empfohlen für ein ganzes Netz): Im Webinterface unter **DHCP** einschalten und den DHCP-Server deines Routers **ausschalten**. Alle Geräte bekommen dann MPVPN als Gateway und DNS-Server.
2. **Router verteilt MPVPN als Gateway**: Im Router (z. B. FRITZ!Box: Heimnetz → Netzwerk → IPv4-Einstellungen) als Standard-Gateway und DNS-Server die IP der Box eintragen – wenn dein Router das kann.
3. **Einzelne Geräte von Hand**: Am Gerät eine feste IP, Gateway = IP der Box, DNS = IP der Box.

Wichtig: Gateway **und** DNS auf die Box zeigen lassen. Sonst greifen Regeln für Domains nicht, und DNS-Anfragen könnten am Tunnel vorbeigehen: Steht der **Router** als DNS-Server im Gerät und liegt er im selben Netz, fragt das Gerät ihn direkt, und MPVPN sieht davon nichts. Anfragen an andere DNS-Server auf Port 53 leitet MPVPN in den Tunnel; DNS-over-TLS und bekannte DoH-Dienste sperrt es.

**IPv6 im Router ausschalten** (Wege 1–3): MPVPN tunnelt nur IPv4. Verteilt der Router IPv6, gehen Geräte im selben Netz damit direkt ins Internet. MPVPN warnt auf dem Dashboard, verhindern kann es das nicht. Mehr dazu: [docs/leak-schutz.md](../leak-schutz.md).

Mehrere Netze mit eigenem VPN-Ausgang (Gäste, IoT, Büro): **VLANs** – Administratorhandbuch Kapitel 10b.

## 9. Prüfen, ob alles dicht ist

- **Dashboard**: Jeder Uplink zeigt **UP** und eine Antwortzeit.
- **Leak-Test** (eigener Menüpunkt): zeigt die öffentliche IP und den Standort je Uplink und ob dein Router IPv6 verteilt.
- **Leak-Test pro Gerät**: auf jedem Gerät im Netz `https://IP-DER-BOX:8443/leaktest` öffnen und **Test starten** – prüft IPv6, DNS und WebRTC dieses Geräts, ohne Anmeldung (nicht auf der RAM-Disk).
- Gegenprobe von außen: auf einem Gerät im Netz <https://ipleak.net> oder <https://browserleaks.com/ip> öffnen: Es dürfen **nur** Adressen deiner VPN-Anbieter erscheinen, keine IPv6-Adresse.
- **Kill-Switch** testen: Dienst stoppen (`rc-service mpvpn stop` bzw. `systemctl stop mpvpn`) – die Geräte haben dann **kein** Internet. Wieder starten – es geht weiter.
- Auf Debian/Ubuntu zusätzlich: `sudo mpvpn-hostcheck --leaktest`.

## 10. Updates

MPVPN fragt alle 6 Stunden nach einer neuen Version – beim öffentlichen Release-Verzeichnis auf GitHub, ohne Konto und ohne Geräte-ID. Eine neue Version erscheint als Banner im Dashboard, beim Login und mit `mpvpn-pro -update-check`.

| | Installieren |
|---|---|
| Webinterface | Einstellungen → Updates → **Jetzt installieren** (zweimal klicken) |
| Shell | `mpvpn-pro -update-apply` |
| Automatisch | Einstellungen → Updates → *Automatisch installieren*, oder `mpvpn-pro -set update_auto=yes` |
| Eigener Spiegel | `mpvpn-pro -set update_url=https://spiegel.example.org/mpvpn` (bzw. `updates.url` in der Konfiguration) |

- **Weg B**: Das Programm wird geprüft, ersetzt, der Dienst startet neu. Startet die neue Version nicht, geht MPVPN nach spätestens 3 Minuten **automatisch auf die alte zurück**.
- **RAM-Disk vom USB-Stick oder qcow2**: Das neue Image wird auf den Start-Stick geschrieben und ist nach dem nächsten Neustart aktiv. Von CD, PXE oder einem selbst gebauten Image gibt es nur einen Hinweis – dann ISO neu herunterladen und auf den Stick schreiben; der Schlüssel-Stick mit deinen Einstellungen bleibt unverändert.
- Installiert wird nur, was mit dem Release-Schlüssel signiert ist und dessen Prüfsummen stimmen.

**Betriebssystem:** Die Pakete des Systems (Kernel, OpenSSL, SSH …) aktualisiert MPVPN auf Weg B ebenfalls – sofort, einmalig zu einem Termin oder nach Zeitplan: Einstellungen → Updates → *Betriebssystem*, oder `mpvpn-pro -os-update-check` / `-os-update-apply`. Standard ist „nur melden“. Einzelheiten: [docs/os-updates.md](../os-updates.md).

## 11. Aus dem Quellcode bauen

Ausführlich – Go installieren (Alpine, Debian, Ubuntu, Alma, macOS, Windows), bauen, für andere Systeme bauen, bereitstellen, ohne Internet bauen: **[Go-Anwendung](go-anwendung.md)**. Kurzfassung mit Go (Version wie in `go.mod`, ältere Go-Versionen laden sie selbst nach) und `make`:

```sh
git clone https://github.com/KevinGandalf/mpvpn-release && cd mpvpn-release
make test                         # alle Tests
make build VERSION=eigen-1        # ./mpvpn-pro (statisch, läuft auf Alpine und glibc-Systemen)
sudo ./deploy/install.sh ./mpvpn-pro
```

**RAM-Disk-Image selbst bauen** (Debian/Ubuntu, root):

```sh
sudo apt-get install golang cpio xz-utils zstd xorriso mtools qemu-utils grub-common grub-pc-bin grub-efi-amd64-bin
cd ramdisk
sudo IMAGE_VERSION=eigen-1 ./build/build-image.sh     # → dist/: ISO, qcow2, PXE-Dateien
sudo apt-get install qemu-system-x86 ovmf python3-pexpect
sudo python3 tests/qemu-boot-test.py --dist dist      # Boot-Tests unter QEMU
```

Ein selbst gebautes Image ist unsigniert: Es bootet normal, die Image-Prüfung meldet `unsigned`, und der Updater überschreibt es nie automatisch. Optionen (SSH, Firmware, Pakete): Kopf von `ramdisk/build/build-image.sh`.

**Nachprüfen, dass ein Release aus genau diesem Code stammt:** gleicher Commit, gleiche Version, gleiche Go-Version ergeben ein bitgleiches Programm – SHA-256 mit `manifest.json` des Releases vergleichen ([supply-chain.md](../supply-chain.md)).

## 12. Deinstallieren

**RAM-Disk**: ausschalten, Sticks abziehen – fertig. Den Schlüssel-Stick löschst du bei Bedarf mit `wipefs -a /dev/sdX` (oder in der Datenträgerverwaltung neu formatieren).

**Linux** (als root):

```sh
mpvpn-hostcheck --revert 2>/dev/null       # DNS-Anpassungen zurück (Debian/Ubuntu)
# OpenRC
rc-service mpvpn stop; rc-update del mpvpn; rc-update del mpvpn-firewall boot; rc-update del mpvpn-fingerprint boot
# systemd
systemctl disable --now mpvpn mpvpn-firewall mpvpn-fingerprint
nft delete table inet mpvpn 2>/dev/null; nft delete table inet mpvpn_ipv6 2>/dev/null
rm -f /usr/local/bin/mpvpn-pro* /usr/sbin/mpvpn-pro /etc/sysctl.d/90-mpvpn-disable-ipv6.conf
rm -rf /etc/mpvpn /var/lib/mpvpn /var/log/mpvpn*.log
```

Danach neu starten, damit IPv6 und die normalen Routen wieder gelten.

## 13. Wenn etwas nicht klappt

| Problem | Lösung |
|---|---|
| Assistent nicht erreichbar | Richtige IP? (Konsole/Log). Rechner im selben Netz? Auf Alma/Rocky firewalld (Port 9090). macOS/iOS: Browser braucht die Berechtigung „Lokales Netzwerk“ (Systemeinstellungen → Datenschutz). |
| Assistent: „Keine IPv4-Adresse gefunden“ / `local_ip missing or invalid` | In der eingefügten Datei fehlt im `[Interface]` die Zeile `Address = 10.x.x.x/32` (oder sie enthält nur eine IPv6-Adresse). Datei vollständig aus dem Anbieter-Konto kopieren oder die IPv4-Adresse ins Feld `local_ip` schreiben. Nach „Schlüssel erzeugen“: neuen öffentlichen Schlüssel beim Anbieter hinterlegen und die dort angezeigte Adresse eintragen. |
| Assistent: „Name fehlt“ | Feld **Name** der Uplink-Karte ausfüllen (z. B. `wg-de`). |
| Webinterface `:8443` nicht erreichbar | Der Kill-Switch lässt das LAN durch; ist der Management-Tunnel auf „nur Tunnel“ gestellt, an der Konsole `mpvpn-pro -set mgmt_wg_lan=yes`. |
| Uplink bleibt DOWN | Datei vollständig? Endpoint muss IPv4 sein. Uhrzeit der Box korrekt? Log: Webinterface → Einstellungen → Protokoll bzw. `/var/log/mpvpn.log`. |
| Geräte haben kein Internet | Gateway **und** DNS auf die Box? „Default-Route über MPVPN“ an? Mindestens ein Uplink UP? |
| RAM-Disk vergisst alles | Schlüssel-Stick eingerichtet ([4.5](#45-schlüssel-stick-einrichten-einmalig))? `mpvpn-persist-status --long` nennt den Grund. |
| Passphrase vergessen | Nicht wiederherstellbar (so gewollt). Stick neu einrichten und MPVPN neu konfigurieren – mit einem Backup (Webinterface → Backup) geht das schnell. |
| Admin-Passwort vergessen | an der Konsole `mpvpn-pro -reset-admin-password` (2FA: `-reset-2fa`). |

Mehr: [Administratorhandbuch, Kapitel 13](administratorhandbuch.md#13-fehlersuche). Fehler melden: Issue im Repository – **ohne** Schlüssel, Passwörter, Kontonummern und öffentliche IP-Adressen ([CONTRIBUTING.md](../../CONTRIBUTING.md)).
