# Updates und Image-Prüfung beim Booten

> Stand 30.11.2026. Wie MPVPN neue Versionen findet, anzeigt und einspielt – und wie die RAM-Disk beim Booten prüft, ob ihr Boot-Medium unverändert ist.

## Überblick

```
GitHub Actions (ramdisk-images)             GitHub Releases (öffentlich)           Box
  baut Image + Binary, Boot-Tests   →  KevinGandalf/mpvpn-release         →  prüft alle 6 h (GET …/latest/download/manifest.json)
  Release v2026.11.08.N                 Assets: Images, Binary,              zeigt Hinweis + Changelog (Web, Login, CLI)
  manifest.json(.sig), Changelog        manifest.json(.sig)                  installiert auf Knopfdruck oder automatisch
```

Es gibt **keinen eigenen Update-Server**: Die Box lädt `manifest.json`, `manifest.json.sig` und die Dateien als einfache Downloads aus dem neuesten GitHub-Release. Sie sendet dabei nichts über sich (kein Konto, kein Schlüssel, keine Geräte-ID) – GitHub sieht nur einen normalen Download.

- **Versionen** heißen `JJJJ.MM.TT.N` (N = Laufnummer des Workflows). Image und Binary einer Ausführung tragen dieselbe Nummer; `mpvpn-pro -version` zeigt sie.
- **Signiert** ist alles mit dem Release-Schlüssel (Secret `MPVPN_SIGNING_KEY`, öffentlicher Teil fest in `mpvpn-pro`): `SHA256SUMS`, die Boot-Dateien (`boot/BOOTSUMS.sig`) und das Update-Manifest. Die Box prüft die Signatur des Manifests und jede Datei gegen die SHA-256 darin, bevor sie etwas ersetzt. Der Wurzelschlüssel kann offline liegen; die CI signiert dann mit einem zertifizierten Unterschlüssel – siehe [supply-chain.md](supply-chain.md).

## Release (CI)

Jeder Push auf `main` mit Code-Änderungen (Workflow `ramdisk-images`) erzeugt nach bestandenen Boot-Tests das Release `v<Version>`:

| Datei | Zweck |
|---|---|
| `mpvpn-x86_64.iso`, `.qcow2`, `vmlinuz-mpvpn`, `initramfs-mpvpn`, `mpvpn.ipxe` | Images |
| `packages.txt` | alle Alpine-Pakete im Image mit Version |
| `BOOTSUMS`, `BOOTSUMS.sig` | signierte Prüfsummen der Boot-Dateien (liegen auch im Image unter `/boot`) |
| `mpvpn-pro-linux-amd64` | Programm für normale Installationen |
| `manifest.json`, `manifest.json.sig` | Update-Manifest: Version, Datum, Commit, **Changelog** (Commit-Titel seit dem letzten Release), Dateien mit Größe und SHA-256 |
| `SHA256SUMS`, `SHA256SUMS.sig` | Prüfsummen aller Dateien |

Das Manifest erzeugt `build/release-manifest.sh`. Die zehn neuesten Releases bleiben stehen.

## Eigene Quelle (Spiegel)

Wer nicht von GitHub laden will, legt die Release-Dateien in ein beliebiges Verzeichnis eines Webservers (`manifest.json`, `manifest.json.sig` und die im Manifest genannten Dateien nebeneinander) und setzt `updates.url` auf dieses Verzeichnis. Installiert wird nur, was mit dem Release-Schlüssel signiert ist – ein Spiegel kann also nichts unterschieben.

```sh
mpvpn-pro -set update_url=https://spiegel.example.org/mpvpn      # oder in der config: updates.url
MPVPN_UPDATE_URL=https://spiegel.example.org/mpvpn mpvpn-pro -update-check   # einmalig
```

## Box

Einstellung `updates` (auch im Webinterface unter Einstellungen → Updates, live übernommen):

```yaml
updates:
  enabled: true      # nach neuen Versionen fragen (Standard an)
  auto_apply: false  # automatisch installieren
  # url: ""          # Standard: https://github.com/KevinGandalf/mpvpn-release/releases/latest/download
  # interval: 6h
```

Die Box fragt eine Minute nach dem Start und danach alle 6 Stunden (± 10 %).

### Hinweis auf eine neue Version

- **Webinterface:** Banner oben im Dashboard mit Version und Changelog, Knopf zur Update-Karte. Karte „Updates“ in den Einstellungen: installierte und neueste Version, letzte Prüfung, Art der Installation, Changelog, „Jetzt prüfen“, „Jetzt installieren“ (zweimal klicken), Schalter für Prüfen/Automatisch.
- **Login (Konsole/SSH):** `/etc/profile.d/mpvpn-update.sh` zeigt Version, die ersten Zeilen des Changelogs und die Befehle.
- **CLI:** `mpvpn-pro -update-check` (Version, Changelog, Art der Installation), `mpvpn-pro -update-apply` (installieren).

### Installation

| Box | Was passiert |
|---|---|
| Normale Installation | neues Programm nach `<binary>.new` laden, Signatur/Prüfsumme prüfen, `-version` muss die neue Version melden, altes Programm als `<binary>.old` behalten, ersetzen, Dienst startet neu (supervise-daemon/systemd) |
| RAM-Disk von USB-Stick oder qcow2 (signiertes Release, Prüfung beim Booten `ok`) | neues ISO in den RAM laden und prüfen, auf das ganze Boot-Gerät schreiben, zurücklesen und vergleichen; aktiv nach dem nächsten Neustart. Es wird **nicht** automatisch neu gestartet (der USB-Schlüssel braucht ggf. die Passphrase) |
| RAM-Disk von CD/ISO, per PXE, oder privates/unsigniertes Image | nur Hinweis – ein selbst gebautes Image (z. B. mit Duress-Hash) wird nie überschrieben |

Mit `auto_apply: true` installiert die Box selbst, sobald sie eine neue Version sieht. Jede Installation steht im Audit-Log.

**systemd:** Die Unit erlaubt Schreiben in `/usr/local/bin` (für das Ersetzen) und `/run` (Login-Hinweis). Wer Updates auf einer Box verbieten will, nimmt `/usr/local/bin` aus `ReadWritePaths` – die Box zeigt dann nur den Hinweis.

## Aktueller Stand des Systems (RAM-Disk)

Kernel, OpenSSL und alle anderen Pakete der RAM-Disk kommen aus dem Image. Aktuell bleibt sie also nur, wenn das Image aktuell ist **und** auf der Box eingespielt wird.

- **Neueste Version:** Jeder Build nimmt den neuesten stabilen Alpine-Zweig. Zeigt der Link `latest-stable` des Spiegelservers noch auf den alten, wird der neue über seine Nummer gefunden; Release Candidates zählen nicht.
- **Aktuelle Pakete:** Der Build aktualisiert auch die Pakete der Grundinstallation und vergleicht danach jedes installierte Paket mit der Paketquelle. Ist eines veraltet, bricht er ab.
- **Täglich geprüft:** Jeden Tag vergleicht der Workflow `packages.txt` des neuesten Releases mit den Alpine-Paketquellen. Gibt es ein neueres Paket, baut, testet und veröffentlicht er ein neues Image. Montags entsteht immer eines.
- **Fehlschläge fallen auf:** Scheitert ein geplanter Lauf, öffnet er ein Issue im Release-Repository; der nächste erfolgreiche schließt es.
- **Warnung auf der Box:** Ist das laufende Image älter als 14 Tage, warnen Dashboard, Karte „Betriebssystem“ und Login – auch dann, wenn gar kein neues Release erscheint.

Von Hand prüfen: `ramdisk/build/alpine.sh compare packages.txt`. **Grenze:** Ein neues Image wirkt erst nach dem Neustart der Box, und bei CD, ISO und PXE muss es von Hand ausgetauscht werden.

## Image-Prüfung beim Booten (RAM-Disk)

Beim Bauen schreibt `build-image.sh` die SHA-256 von `boot/vmlinuz`, `boot/initramfs`, `boot/grub/grub.cfg` und `mpvpn-release.txt` nach `boot/BOOTSUMS` und signiert die Liste (`BOOTSUMS.sig`). Beim Booten läuft **vor** dem Entsperren des USB-Schlüssels der Dienst `mpvpn-verify`:

1. Boot-Medium suchen (iso9660, Label `MPVPN`; nur wenn GRUB gebootet hat, erkennbar an `BOOT_IMAGE=`), schreibgeschützt einhängen.
2. Version auf dem Medium = Version des laufenden Systems; ein signiertes Release ohne Signatur auf dem Medium gilt als verändert.
3. `sha256sum -c BOOTSUMS`, dann die Signatur mit dem Release-Schlüssel (`mpvpn-pro -verify-update`).
4. Kernel-Befehlszeile mit `grub.cfg` vergleichen (Änderung am GRUB-Prompt wird gemeldet, nicht verweigert).

Ergebnis in `/run/mpvpn/image-verify` (`status=ok|failed|unsigned|unverifiable|off`), auf der Konsole, beim Login und als Abzeichen im Dashboard.

| `VERIFY_IMAGE` (conf.d) / `mpvpn.verify=` | Wirkung |
|---|---|
| `enforce` (Standard) | `failed` → der USB-Schlüssel wird **nicht** entsperrt, kein Vault-Import (auch nicht `mpvpn.vault=`), `mpvpn-vault-sync` verweigert; die Box läuft flüchtig |
| `strict` | zusätzlich bei `unsigned` (lokaler Build) und `unverifiable` (PXE, kein Medium) |
| `warn` | nur melden |
| `off` | keine Prüfung |

**Grenze:** Die Prüfung läuft im Initramfs, das sie prüft. Wer das ganze Medium austauscht, kann auch die Prüfung entfernen. Sie erkennt zuverlässig ein verändertes `grub.cfg`, einen ausgetauschten Kernel oder Initramfs auf einem sonst originalen Medium, beschädigte Medien und Images, die nicht von uns stammen. Schutz gegen den kompletten Austausch bietet nur Secure Boot (signierter GRUB und Kernel) – offener Punkt auf der Roadmap.

## Tests

- Unit-Tests: `internal/update` (Versionen, Manifest-Signatur, Dateinamen), `internal/updater` (Binary-Update Ende zu Ende gegen ein statisches Release-Verzeichnis über HTTP, falsche Version/Prüfsumme/Signatur, Image-Update auf ein nachgebildetes Blockgerät, CD/unsigniert nur Hinweis, Gerät zu klein, Auto-Installation).
- UI-Test: Update-Karte, Changelog als Text, Schalter, zweistufiges Installieren, Fortschritt, Dashboard-Banner und Image-Abzeichen.
- QEMU (`ramdisk/tests/qemu-boot-test.py verify`, bei jedem Image-Build): USB-Stick → `ok` und Login-Hinweis; ISO mit verändertem `grub.cfg` → `failed`, Vault-Disk wird nicht entsperrt, `vault-sync` verweigert; direkter Kernel-Boot → `unverifiable` ohne Wartezeit.

## Rollback, wenn die neue Version nicht startet

Ein Binary-Update ist erst behalten, wenn die neue Version läuft:

- Vor dem Austausch legt MPVPN `mpvpn-pro.pending` an und startet aus dem **vorigen** Programm (`mpvpn-pro.old`) einen Wächter (`-update-watch`, unter systemd als eigene Einheit `mpvpn-update-watch-*`, sonst `/var/log/mpvpn-update.log`). Läuft der Dienst innerhalb von 3 Minuten eine Minute lang ohne Neustart mit der neuen Version, bleibt sie. Sonst setzt der Wächter das vorige Programm zurück und startet den Dienst neu.
- Zusätzlich zählt die neue Version selbst ihre Starts: nach 3 Fehlstarts geht sie selbst zurück.
- Die fehlerhafte Version bleibt als `mpvpn-pro.failed` liegen. Webinterface und `mpvpn-pro -update-check` zeigen „zurückgerollt“, und das automatische Update installiert genau diese Version nicht noch einmal.

- Das TUN-Gerät wird mit close-on-exec geöffnet, damit der Wächter und andere Hilfsprozesse es nicht erben. Ist `mpvpn0` beim Start trotzdem belegt („device or resource busy“), beendet MPVPN Hilfsprozesse (`mpvpn-pro -update-watch`), die das Gerät noch halten, und versucht es bis zu 30 Sekunden lang erneut. Bis 2026.12.21 hielt der Wächter einer älteren Version das Gerät fest, sodass die neue Version nicht starten konnte.
- Hat die neue Version sich schon selbst zurückgesetzt, startet der Wächter den Dienst trotzdem neu (OpenRC gibt nach zu vielen Fehlstarts auf).

Gefunden im Live-Test auf Debian 13 / Ubuntu 24.04: Ein Release, das neben systemd-resolved nicht startete, hätte die Box hinter dem Kill-Switch ohne Netz gelassen.
