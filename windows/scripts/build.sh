#!/bin/sh
# Builds the installer: scripts/build.sh [version]. Needs Go and makensis.
set -eu
cd "$(dirname "$0")/.."
v=${1:-$(date -u +%Y.%m.%d).1}
(cd third_party/wintun && sha256sum -c --quiet SHA256SUMS)
rm -rf dist && mkdir -p dist
go run ./internal/tray/mkicon dist/mpvpn-lite.ico
# icon and version of the exe; Go links *.syso files on its own
go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64,arm64 --out cmd/mpvpn-lite/rsrc --icon dist/mpvpn-lite.ico \
	--manifest gui --product-name "MPVPN Lite" --file-description "MPVPN Lite" --product-version "$v" --file-version "$v"
trap 'rm -f cmd/mpvpn-lite/rsrc_windows_*.syso' EXIT
for a in amd64 arm64; do
	CGO_ENABLED=0 GOOS=windows GOARCH=$a go build -trimpath \
		-ldflags "-s -w -H windowsgui -X main.version=$v" -o dist/$a/mpvpn-lite.exe ./cmd/mpvpn-lite
done
# the licences ask for their text beside the program
{
	cat THIRD-PARTY.md
	for a in amd64 arm64; do
		GOOS=windows GOARCH=$a go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Dir}}{{end}}{{end}}' ./cmd/mpvpn-lite
	done | sort -u | while IFS='|' read -r m d; do
		found=
		for f in "$d"/LICENSE* "$d"/COPYING* "$d"/NOTICE*; do
			[ -f "$f" ] || continue
			found=1
			printf '\n\n======== %s (%s)\n\n' "$m" "$(basename "$f")"
			cat "$f"
		done
		[ -n "$found" ] || { echo "no licence text: $m" >&2; exit 1; }
	done
	printf '\n\n======== Go\n\n'
	cat "$(go env GOROOT)/LICENSE"
} >dist/THIRD-PARTY.txt
makensis -V2 -INPUTCHARSET UTF8 -DVERSION="$v" -DVERSION4="$v" -DBUILD=../dist \
	-DOUT=../dist/MPVPN-Lite-Setup-$v.exe installer/mpvpn-lite.nsi
(cd dist && sha256sum MPVPN-Lite-Setup-$v.exe | tee SHA256SUMS)
