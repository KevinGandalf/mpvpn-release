# Updates des Betriebssystems

> Stand 27.12.2026. Wie MPVPN die Pakete des Systems aktualisiert, auf dem es läuft: sofort, einmalig zu einem Termin oder in einem wiederkehrenden Wartungsfenster.

MPVPN selbst kommt aus signierten Releases ([updates.md](updates.md)). Kernel, OpenSSL, musl/glibc, SSH und nftables gehören dagegen zur Distribution.

## Was je System passiert

| System | Einspielen | Nur Sicherheitsupdates | Bemerkung |
|---|---|---|---|
| Alpine (installiert) | `apk upgrade` | nein | Alpine kennzeichnet Sicherheitsupdates nicht, es kommen immer alle Updates des Zweigs |
| Debian, Ubuntu | `apt-get upgrade --with-new-pkgs` | ja | geänderte Konfigurationsdateien bleiben, wie sie sind |
| AlmaLinux, Rocky, RHEL, Fedora | `dnf upgrade` | ja | |
| openSUSE Leap / Tumbleweed | `zypper update` / `dist-upgrade` | ja (als Patches) | |
| MPVPN-RAM-Disk | nur Hinweis | – | das System gehört zum MPVPN-Image und wird mit ihm erneuert ([updates.md](updates.md)); kein Zeitplan, Warnung ab 14 Tagen Alter |
| Alpine im RAM (diskless), OpenWrt | nur Anzeige | – | Pakete wären nach dem Neustart weg bzw. können das Gerät unbrauchbar machen (OpenWrt: `sysupgrade`) |

Die Hauptversion der Distribution wechselt MPVPN **nie** selbst. Ist ihr Support abgelaufen, warnen Dashboard, Karte und Shell – sonst sähe „keine Updates“ wie „sicher“ aus. Die Termine stehen in `internal/osupdate` (Alpine, Debian inkl. LTS, Ubuntu) oder kommen aus `SUPPORT_END` in `/etc/os-release`.

## Einstellungen

Webinterface: Einstellungen → Updates → **Betriebssystem**. Alles gilt sofort.

| Schlüssel (`mpvpn-pro -set …`) | `updates.os` | Werte |
|---|---|---|
| `os_update` | `mode` | `off`, `notify` (Standard: täglich prüfen und melden), `auto` (nach Zeitplan einspielen) |
| `os_update_days` | `days` | `daily`, Wochentage `mon,thu` oder Monatstage `1,15` (1–28); Standard `sun` |
| `os_update_time` | `time` | `HH:MM`, Standard `04:00` |
| `os_update_scope` | `scope` | `all` (Standard), `security` |
| `os_update_reboot` | `reboot` | `never` (Standard), `if-needed` |

```sh
mpvpn-pro -os-update-check                      # Paketlisten laden, Updates zeigen
mpvpn-pro -os-update-apply                      # jetzt einspielen (startet nie neu)
mpvpn-pro -os-update-plan "2026-12-30 03:00"    # einmalig; "show" zeigt, "off" löscht
mpvpn-pro -set os_update=auto -set os_update_days=mon,thu -set os_update_time=03:30
```

Alle Zeiten gelten nach der Uhr und Zeitzone der **Box** (die Karte zeigt beides).

## Regeln für geplante Läufe

- Der einmalige Termin wirkt auch, wenn `os_update` auf `off` oder `notify` steht. Umfang und Neustart folgen den Einstellungen.
- Ist die Box zur geplanten Zeit beschäftigt (MPVPN aktualisiert sich, Notfall-Sperre), wartet der Lauf bis zu einer Stunde. Danach fällt er aus, mit Hinweis. War die Box aus, wird **nicht** nachgeholt: Sie soll nicht morgens beim Einschalten ein Upgrade mit Neustart beginnen.
- Ist die Paketquelle nicht erreichbar, versucht ein geplanter Lauf es fünfmal im Minutenabstand.
- Vorher prüft MPVPN den freien Speicher (`/` 200 MB, `/var` 100 MB, bei einem neuen Kernel `/boot` 60 MB) und bricht sonst ab, ohne etwas zu ändern.

## Neustart

„Neustart nötig“ erscheint, wenn

- die Distribution es verlangt (`/run/reboot-required`, zypper),
- ein neuer Kernel installiert wurde oder die Module des laufenden Kernels ersetzt sind (Alpine – neue Module wie `tun` oder `nftables` ließen sich dann nicht mehr laden),
- Prozesse noch ersetzte Bibliotheken benutzen, z. B. `sshd` das alte OpenSSL. Die Lücke bleibt bis zum Neustart im Speicher.

`if-needed` startet nur nach einem **fehlerfreien** geplanten Lauf neu. Nie automatisch neu startet die Box, wenn das Vault-Passwort nicht in `vault.env` steht (sie bliebe gesperrt, der Kill-Switch zu). **Grenze:** Eine Festplattenverschlüsselung mit Passphrase am Bildschirm erkennt MPVPN nicht – dort `never` lassen.

Ein Paket-Upgrade lässt sich nicht zurückrollen wie ein MPVPN-Update. Für wichtige Boxen vorher einen Snapshot der VM machen.

## Technik

Der Dienst startet den Paketmanager nicht selbst, sondern `mpvpn-pro -os-update-job …` als eigenen Prozess: unter systemd als Einheit `mpvpn-os-update-*` (die Unit `mpvpn.service` darf das System nicht beschreiben), sonst in eigener Sitzung. Ein Neustart von MPVPN bricht ein laufendes Upgrade deshalb nicht ab. Fortschritt und Ausgabe stehen in `/run/mpvpn-osupdate.json` (RAM), das letzte Ergebnis in `/etc/mpvpn/osupdate-last.json`, der einmalige Termin in `/etc/mpvpn/osupdate-plan`.

Der Paketmanager benutzt die normale Route der Box: im Capture-Modus also den Tunnel. Er kontaktiert die Paketquellen der Distribution. Wer das nicht will, setzt `os_update=off`.

API: `GET /api/osupdate`, `POST /api/osupdate/check|apply|reboot|plan`.

## Tests

- `go test ./internal/osupdate`: Erkennung, Zeitplan (Monatsende, Sommerzeit), Ausgaben der Paketmanager, Neustart-Gründe, Fenster/Warten/Auslassen.
- `tests/osupdate-systemd.sh`: Ubuntu 24.04 mit systemd im Container – geplanter Lauf aus der abgeschotteten Unit, danach Fenster mit Neustart (12/12 am 27.12.2026).
- Von Hand am 27.12.2026: Alpine 3.21, 3.22, 3.25 gegen die echten Paketquellen; AlmaLinux 10 und openSUSE Leap 15.6 gegen ein Test-Repository. Offen: Kernel-Update mit Neustart auf echter Hardware/VM, OpenWrt.
