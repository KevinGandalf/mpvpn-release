#!/bin/bash
# release.sh – Build the mpvpn-pro release binaries with the signed update
# manifest over them (MPVPN is open source, GPL-3.0).
#
# Reproducible: -trimpath, -buildid= and the commit time as build time – the
# same commit, VERSION and Go version give bit-identical binaries, so anyone
# can rebuild a release and compare the SHA-256 (docs/supply-chain.md).
#
# Optional: MPVPN_SIGNING_KEY (+ MPVPN_SIGNING_CERT) to sign binaries + manifest.
# Boxes install updates only from a manifest signed with the release key.
#
# Usage:  ./build/release.sh <version>
# Output: dist/mpvpn-pro-linux-{amd64,arm64}{,.sha256,.sig}, dist/manifest.json(.sig)
# Publish: upload everything in dist/ as assets of a GitHub release of
#          KevinGandalf/mpvpn-release (boxes fetch …/releases/latest/download/).

set -euo pipefail

VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
BUILDTIME="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"
COMMIT="$(git rev-parse --short=7 HEAD 2>/dev/null || true)"
LDFLAGS="-s -w -buildid= -X main.version=${VERSION} -X main.buildTime=${BUILDTIME} -X main.commit=${COMMIT}"

echo "=== MPVPN release build ${VERSION} (${BUILDTIME}) ==="
mkdir -p dist
for target in linux/amd64 linux/arm64; do
    os="${target%%/*}"
    arch="${target##*/}"
    output="dist/mpvpn-pro-${os}-${arch}"
    echo "Building ${output}"
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
        go build -trimpath -buildvcs=false -tags "${TAGS:-obfs}" -ldflags="${LDFLAGS}" -o "${output}" ./cmd/mpvpn
    (cd dist && sha256sum "$(basename "${output}")" > "$(basename "${output}").sha256")
    if [ -n "${MPVPN_SIGNING_KEY:-}" ]; then
        go run ./cmd/relsign sign -in "${output}" -out "${output}.sig"
        echo "  → signed"
    else
        echo "  → not signed (set MPVPN_SIGNING_KEY to sign)"
    fi
done

echo "Writing manifest..."
"$(dirname "$0")/release-manifest.sh" dist "${VERSION}" "${CHANGELOG:-}"
ls -lh dist/
