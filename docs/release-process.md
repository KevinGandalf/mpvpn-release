# Release-Prozess

> Stand 30.11.2026. MPVPN ist Open Source (GPL-3.0). Es gibt keine Editionen, keine Lizenzschlüssel und keinen Lizenzserver.

```
Entwicklung ──▶ scripts/export.sh release ──▶ KevinGandalf/mpvpn-release (öffentlich, Quellcode)
                                                   push main ──▶ ci (Tests, Lieferkette)
                                                             └─▶ ramdisk-images: Build, Boot-Tests, Signatur
                                                                    └─▶ Release v<JJJJ.MM.TT.N>
                                                                          (Images, Binary, manifest.json + .sig)
                                                                                 │
                                         Boxen: Update-Prüfung alle 6 h ◀────────┘ (einfacher Download, ohne Konto)
```

## Was wohin kommt

| Repo | Sichtbar | Inhalt |
|---|---|---|
| `mpvpn-release` | **öffentlich** | der komplette Quellcode (Box, Webinterface, RAM-Disk-Image-Build, Werkzeuge), Handbücher, `docs/`, CI – und die **Releases** (Images, Binary, signiertes Update-Manifest) |

`scripts/export.sh release DIR` erzeugt den öffentlichen Baum aus einem Commit. Abschnitte zwischen den Markierungen „operator: begin“ und „operator: end“ (ohne Leerzeichen geschrieben) werden dabei entfernt. `check` bricht ab, wenn eine offene Markierung, eine Schlüsseldatei oder persönliche Daten übrig sind oder der Baum nicht baut:

```sh
scripts/export.sh release /tmp/rel     # Baum erzeugen und prüfen
scripts/export.sh check /tmp/rel
```

## Release bauen

Automatisch: Jeder Push auf `main` von `mpvpn-release` mit Code-Änderungen startet den Workflow `ramdisk-images`. Er baut Image und Binary, testet alle Boot-Wege unter QEMU/KVM und veröffentlicht danach das Release `v<JJJJ.MM.TT.N>` mit Changelog. Die zehn neuesten Releases bleiben stehen. In den privaten Repos läuft er nur von Hand (`workflow_dispatch`), die Tests dort nur bei Pull Requests, weil private Läufe GitHub-Minuten kosten.

Von Hand (z. B. ohne GitHub Actions):

```sh
make release VERSION=2026.12.01.1                         # Binaries amd64/arm64, .sha256, manifest.json
cd ramdisk && sudo IMAGE_VERSION=2026.12.01.1 ./build/build-image.sh   # Images nach ramdisk/dist/
python3 tests/qemu-boot-test.py --dist dist iso-bios usb-bios iso-uefi qcow2 pxe verify roundtrip luks netvault iso-prompt
gh release create v2026.12.01.1 --repo KevinGandalf/mpvpn-release --title "MPVPN 2026.12.01.1" \
   --notes-file changelog.md ramdisk/dist/* dist/*
```

## MPVPN Lite für Windows

Der Quelltext liegt nur in `mpvpn-release` als Ordner `windows/`; `scripts/export.sh` lässt ihn stehen. Änderungen dort starten nur den Workflow `windows-lite`, nicht den Image-Build. Er testet, baut den Installer, signiert das Manifest und ersetzt das Release `windows-lite`. Dort sucht das Programm nach Updates. Es ist als Vorabversion markiert, damit „Latest“ bei MPVPN bleibt.

## Signatur

Mit `MPVPN_SIGNING_KEY` (und `MPVPN_SIGNING_CERT` für einen zertifizierten Unterschlüssel) werden `SHA256SUMS`, die Boot-Dateien (`BOOTSUMS.sig`) und das Update-Manifest signiert. Boxen installieren Updates **nur** aus einem Manifest, das mit dem eingebauten Release-Schlüssel (oder einem davon zertifizierten Unterschlüssel) signiert ist. Ohne Schlüssel entsteht ein unsigniertes Release: Es lässt sich herunterladen und von Hand installieren, wird aber nicht automatisch eingespielt.

Schlüssel gehören nur in die Secrets des Repos (Settings → Secrets and variables → Actions) oder offline auf ein verschlüsseltes Medium – nie ins Repo. Umgang mit Wurzel- und Unterschlüssel: [supply-chain.md](supply-chain.md).

## Versionen

`JJJJ.MM.TT.N` (N = Laufnummer des Workflows). Image und Binary eines Laufs tragen dieselbe Nummer; Boxen vergleichen Teil für Teil (`update.Newer`).

## Reproduzierbar

Gleicher Commit, gleiche Version, gleiche Go-Version (`go.mod`) ergeben ein bitgleiches Binary. Jeder kann ein Release nachbauen und die SHA-256 mit `manifest.json` vergleichen:

```sh
git checkout <commit> && make build VERSION=<version> && sha256sum mpvpn-pro
```
