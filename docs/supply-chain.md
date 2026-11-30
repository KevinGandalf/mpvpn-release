# Lieferkette (Supply Chain)

> Stand 08.11.2026. Wie sichergestellt wird, dass auf der Box genau das läuft, was aus diesem Repository gebaut wurde.

| Maßnahme | Wo | Prüft |
|---|---|---|
| Tests, Boot-Tests (QEMU) | CI `ci.yml`, `ramdisk.yml` | jede Änderung |
| Module gegen `go.sum` (`go mod verify`, `-mod=readonly`) | CI-Job `supply-chain` | keine manipulierte oder ungepinnte Abhängigkeit |
| `govulncheck` (Version fest: v1.9.0), Go-Toolchain fest (`toolchain` in `go.mod`, jeweils neuester Patch) | CI-Job `supply-chain` | bekannte Schwachstellen in tatsächlich aufgerufenem Code und in der Standardbibliothek, mit und ohne `obfs` |
| GitHub-Actions per Commit-SHA gepinnt | beide Workflows | ein verschobenes Tag einer Action ändert den Build nicht |
| Reproduzierbarer Build | `Makefile`, CI-Job `supply-chain` | zwei saubere Builds in verschiedenen Verzeichnissen mit leerem Cache → identische SHA-256 |
| SBOM (CycloneDX 1.5) | `build/sbom.sh`, Release-Asset `mpvpn-pro-linux-amd64.cdx.json` | jedes gelinkte Modul mit Version und Hash; im signierten Manifest |
| Signiertes Manifest (Ed25519) | `build/release-manifest.sh` | Programm, Image, SBOM und Klopf-Werkzeug per SHA-256 |
| Signierte Boot-Dateien | `BOOTSUMS(.sig)`, Dienst `mpvpn-verify` | beim Booten der RAM-Disk, vor dem Entsperren ([updates.md](updates.md)) |
| Offline-Signierschlüssel | `keygen delegate`, `MPVPN_SIGNING_CERT` | CI hat nur einen Unterschlüssel mit Ablaufdatum |
| Secure Boot | – | offen (signierter GRUB/Kernel, siehe Roadmap) |

## Reproduzierbar nachbauen

Ein Release `vJJJJ.MM.TT.N` nachprüfen (gleiche Go-Version wie `toolchain` in `go.mod`, Linux amd64):

```sh
git clone https://github.com/KevinGandalf/mpvpn-release && cd mpvpn-release
git checkout <commit aus manifest.json>
make build VERSION=JJJJ.MM.TT.N
sha256sum mpvpn-pro        # = files["mpvpn-pro-linux-amd64"].sha256 in manifest.json
```

Dafür sorgt: Bauzeit = Commit-Zeit (`SOURCE_DATE_EPOCH`), `-trimpath`, leere Build-ID (`-buildid=`), kein VCS-Stempel (`-buildvcs=false` – sonst macht ein unversionierter Build-Ordner das Programm anders), kein CGO. Geprüft: Release 2026.11.08.38 (Commit 1c8eaf9) lokal nachgebaut – SHA-256 `0017c84c…f78810` identisch mit dem signierten Manifest.

## Offline-Signierschlüssel

Der in `mpvpn-pro` eingebaute Release-Schlüssel ist der **Wurzelschlüssel**. Er muss nicht in der CI liegen: Er unterschreibt nur ein Zertifikat für einen **Unterschlüssel**, und nur der liegt in der CI.

Eine Signaturdatei ist dann zweizeilig:

```
<Signatur des Unterschlüssels, base64>
cert <Zertifikat-JSON, base64> <Signatur des Wurzelschlüssels, base64>
```

Zertifikat: `{"key":"<Unterschlüssel>","purpose":"release","not_after":"…","id":"ci-2026"}`.

- **Neue Updates** werden nur mit gültigem Zertifikat angenommen. Nach Ablauf baut die CI keine Releases mehr; es braucht ein neues Zertifikat.
- **Dateien, die schon auf dem Boot-Medium liegen** (BOOTSUMS beim Booten), prüfen nur die Signatur. Ein alter USB-Stick bootet also auch nach Ablauf des Zertifikats.
- **Gesperrte Unterschlüssel** (Liste `revokedSubkeys` in `internal/update/delegation.go`) werden sofort abgewiesen, sobald die Box eine Version mit dieser Liste hat.
- Einzeilige Signaturen mit dem Wurzelschlüssel selbst bleiben gültig, alte Releases also auch.

### Umstellung (einmalig, auf einem Rechner ohne Netz)

```sh
# 1. Wurzelschlüssel aus dem GitHub-Secret MPVPN_SIGNING_KEY sichern: root.key (base64, eine Zeile)
#    – danach nur noch offline aufbewahren (z. B. verschlüsselter USB-Stick, Papier-Backup).
go run ./cmd/keygen generate -out ci-2026.key                  # Unterschlüssel
go run ./cmd/keygen delegate -root root.key -sub-key ci-2026.key -id ci-2026 -days 365 > ci-2026.cert
# 2. GitHub → Settings → Secrets → Actions:
#    MPVPN_SIGNING_KEY  = Inhalt von ci-2026.key   (ersetzt den Wurzelschlüssel)
#    MPVPN_SIGNING_CERT = Inhalt von ci-2026.cert
# 3. root.key und ci-2026.key vom Rechner löschen.
```

Jährlich (oder sofort bei Verdacht): neuen Unterschlüssel erzeugen und zertifizieren. Bei Verdacht zusätzlich die alte `id` in `revokedSubkeys` eintragen und ein Release bauen.

## SBOM

`build/sbom.sh BINARY` liest die Build-Informationen aus dem Programm (`go version -m`) und schreibt CycloneDX 1.5 mit allen gelinkten Modulen (Version, `go.sum`-Hash als SHA-256), der Go-Version und den Build-Einstellungen. Jedes Release enthält `mpvpn-pro-linux-amd64.cdx.json`. Es steht im signierten Manifest und lässt sich z. B. mit `grype sbom:…` oder `osv-scanner --sbom …` prüfen.

## Klopf-Werkzeug

`mpvpn-knock-<os>-<arch>` (Linux amd64/arm64, macOS arm64/amd64) liegt jedem Release bei und ist ebenfalls im Manifest (SHA-256, signiert), für den Paranoid-Modus von einem Rechner ohne `mpvpn-pro`.
