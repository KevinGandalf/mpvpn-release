#!/bin/sh
# sign-release.sh [DIST] – Ed25519 signature over SHA256SUMS of an image build.
#
# Same key and tool as mpvpn-full's build/release.sh: MPVPN_SIGNING_KEY is the
# base64 Ed25519 private key, signed with mpvpn-full's cmd/relsign. Writes
# DIST/SHA256SUMS.sig (base64). Because SHA256SUMS lists every artifact (ISO,
# qcow2, kernel, initramfs, iPXE script, build-info), one signature covers all.
#
# Without MPVPN_SIGNING_KEY nothing is signed (exit 0, warning) – CI still
# publishes SHA256SUMS. Verify:
#   sha256sum -c SHA256SUMS
#   (cd mpvpn-full && go run ./cmd/relsign verify -in ../SHA256SUMS -sig ../SHA256SUMS.sig -pub <base64-public-key>)
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$(cd "${1:-$HERE/dist}" && pwd)"
if [ -z "${MPVPN_SRC:-}" ]; then
    if [ -d "$HERE/upstream/mpvpn-full/cmd/relsign" ]; then MPVPN_SRC="$HERE/upstream/mpvpn-full"; else MPVPN_SRC="$(dirname "$HERE")"; fi
fi

[ -f "$DIST/SHA256SUMS" ] || { echo "no $DIST/SHA256SUMS (build first)" >&2; exit 1; }
(cd "$DIST" && sha256sum -c --quiet SHA256SUMS) || { echo "SHA256SUMS does not match the files" >&2; exit 1; }

if [ -z "${MPVPN_SIGNING_KEY:-}" ]; then
    echo "warning: MPVPN_SIGNING_KEY not set – SHA256SUMS not signed" >&2
    rm -f "$DIST/SHA256SUMS.sig"
    exit 0
fi
[ -d "$MPVPN_SRC/cmd/relsign" ] || { echo "mpvpn-full cmd/relsign not found at $MPVPN_SRC" >&2; exit 1; }
(cd "$MPVPN_SRC" && go run ./cmd/relsign sign -in "$DIST/SHA256SUMS" -out "$DIST/SHA256SUMS.sig" >/dev/null)
(cd "$MPVPN_SRC" && go run ./cmd/relsign verify -in "$DIST/SHA256SUMS" -sig "$DIST/SHA256SUMS.sig" >/dev/null) \
    || { echo "signature check failed" >&2; exit 1; }
echo "signed: $DIST/SHA256SUMS.sig"
