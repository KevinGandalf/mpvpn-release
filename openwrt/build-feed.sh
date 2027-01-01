#!/bin/bash
# build-feed.sh – signed package feed for OpenWrt, a plain directory tree for
# any web server (GitHub Pages: .github/workflows/openwrt-feed.yml).
#
#   openwrt/build-feed.sh VERSION OUTDIR
#
#   OUTDIR/25.12/ARCH/packages.adb     apk (25.12 and newer)
#   OUTDIR/24.10/ARCH/Packages.gz      opkg (24.10)
#   OUTDIR/mpvpn.pem, mpvpn.pub        public keys for apk and opkg
#
# OPENWRT_FEED_KEY is the signing key, an ECDSA P-256 private key (PEM):
#   openssl ecparam -name prime256v1 -genkey -noout
# apk uses it directly; the Ed25519 key that opkg needs is derived from it.
# Needs Go, openssl and Docker.

set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:?usage: openwrt/build-feed.sh VERSION OUTDIR}" OUT="${2:?usage: openwrt/build-feed.sh VERSION OUTDIR}"
VERSION="${VERSION#v}"
: "${OPENWRT_FEED_KEY:?}"
ARCHS="${ARCHS:-x86_64 aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 aarch64_generic}"
# Pinned by content: these images handle the signing key and the packages.
APK_IMAGE="${APK_IMAGE:-alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e}" OPKG_IMAGE="${OPKG_IMAGE:-openwrt/rootfs:x86-64-24.10.6@sha256:fd76f3afb9c390ef2915618b6e3d7187698c03ecc6c23d3a13f12b62d9c6209e}"
[ ! -e "$OUT" ] || [ -z "$(ls -A "$OUT")" ] || { echo "$OUT is not empty" >&2; exit 1; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
KEYS=$(mktemp -d)
trap 'rm -rf "$KEYS"' EXIT
umask 077
printf '%s\n' "$OPENWRT_FEED_KEY" >"$KEYS/apk"
openssl ec -in "$KEYS/apk" -outform DER -out "$KEYS/apk.der" 2>/dev/null
python3 - "$KEYS" <<'EOF'
import base64, hashlib, subprocess, sys
d = sys.argv[1]
seed = hashlib.sha256(b"mpvpn openwrt feed, opkg key 1\0" + open(d + "/apk.der", "rb").read()).digest()
der = bytes.fromhex("302e020100300506032b657004220420") + seed  # PKCS#8 Ed25519
pub = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der, capture_output=True, check=True).stdout[-32:]
id = hashlib.sha256(pub).digest()[:8]
# usign: "Ed", "BK", KDF rounds (0 = no passphrase), salt, checksum, id, seed + public key
sec = b"EdBK" + bytes(4 + 16) + hashlib.sha512(seed + pub).digest()[:8] + id + seed + pub
for name, raw in ("opkg", sec), ("opkg.pub", b"Ed" + id + pub):
    with open(f"{d}/{name}", "w") as f:
        f.write("untrusted comment: MPVPN packages\n" + base64.b64encode(raw).decode() + "\n")
EOF
umask 022
openssl ec -in "$KEYS/apk" -pubout -out "$OUT/mpvpn.pem" 2>/dev/null
cp "$KEYS/opkg.pub" "$OUT/mpvpn.pub"
chmod 644 "$OUT/mpvpn.pub"

# shellcheck disable=SC2086 # list of architectures
openwrt/build-packages.sh "$VERSION" $ARCHS >/dev/null
for arch in $ARCHS; do
	mkdir -p "$OUT/25.12/$arch" "$OUT/24.10/$arch"
	cp "dist/openwrt/mpvpn_$VERSION-r1_$arch.apk" "$OUT/25.12/$arch/mpvpn-$VERSION-r1.apk"
	cp "dist/openwrt/mpvpn_$VERSION-r1_$arch.ipk" "$OUT/24.10/$arch/"
	(
		cd "$OUT/24.10/$arch"
		f="mpvpn_$VERSION-r1_$arch.ipk"
		tar xzOf "$f" ./control.tar.gz | tar xzO ./control | grep -v '^Description:'
		printf 'Filename: %s\nSize: %s\nSHA256sum: %s\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
		tar xzOf "$f" ./control.tar.gz | tar xzO ./control | grep '^Description:'
		echo
	) >"$OUT/24.10/$arch/Packages"
	gzip -9nk "$OUT/24.10/$arch/Packages"
done
docker run --rm --network none -v "$OUT:/o" -v "$KEYS:/k:ro" "$APK_IMAGE" sh -ec '
	for d in /o/25.12/*; do cd "$d"; apk mkndx --allow-untrusted --sign-key /k/apk -o packages.adb ./*.apk; done' >/dev/null
docker run --rm --network none -v "$OUT:/o" -v "$KEYS:/k:ro" "$OPKG_IMAGE" sh -ec '
	for d in /o/24.10/*; do usign -S -m "$d/Packages" -s /k/opkg -x "$d/Packages.sig"; done'
cp openwrt/feed-index.html "$OUT/index.html"
sed -i "s/@VERSION@/$VERSION/g" "$OUT/index.html"
(cd "$OUT" && find . -type f | sort)
