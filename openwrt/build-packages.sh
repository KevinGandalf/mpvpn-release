#!/bin/bash
# build-packages.sh – MPVPN packages for OpenWrt from a cross-compiled binary:
# .ipk (24.10, opkg) and .apk (25.12 and newer, apk-tools 3).
#
#   openwrt/build-packages.sh VERSION [OPENWRT_ARCH...]
#
# Output: dist/openwrt/mpvpn_VERSION-r1_ARCH.{ipk,apk}
# Needs Go; for .apk also apk-tools 3 or Docker (Alpine image).
# The .apk is unsigned: install it with "apk add --allow-untrusted".

set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:?usage: openwrt/build-packages.sh VERSION [OPENWRT_ARCH...]}"
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]] || { echo "version must be digits and dots, e.g. 2026.12.28.1" >&2; exit 1; }
shift
# cortex-a53: MediaTek Filogic (GL.iNet Flint 2, Beryl AX), Qualcomm IPQ807x/60xx
[ $# -gt 0 ] || set -- x86_64 aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 aarch64_generic
REL="$VERSION-r1"
APK_IMAGE="${APK_IMAGE:-alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"

DEPENDS="ip-full kmod-tun firewall4 ca-bundle"
DESC="Multi-path VPN gateway: several WireGuard, OpenVPN and IPsec tunnels at once"
OUT="$PWD/dist/openwrt"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"

scripts() { # DIR – maintainer scripts, the same as OpenWrt's own packages
	cat >"$1/postinst" <<-'EOF'
		#!/bin/sh
		[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
		[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
		. "${IPKG_INSTROOT}/lib/functions.sh"
		export root="${IPKG_INSTROOT}" pkgname="mpvpn"
		# kept over a firmware update (keep.d), so apk takes it for a changed file
		new="$root/etc/init.d/mpvpn-firewall.apk-new"
		[ ! -f "$new" ] || mv "$new" "${new%.apk-new}"
		default_postinst
	EOF
	cat >"$1/prerm" <<-'EOF'
		#!/bin/sh
		[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
		. "${IPKG_INSTROOT}/lib/functions.sh"
		export root="${IPKG_INSTROOT}" pkgname="mpvpn"
		default_prerm
		# removed for good: give the router its own firewall and DNS back
		if [ -z "$root" ] && [ "$PKG_UPGRADE" != 1 ]; then
			for i in $(seq 20); do pidof mpvpn-pro >/dev/null || break; sleep 1; done
			/usr/sbin/mpvpn-openwrt revert
		fi
		exit 0
	EOF
	{ printf '#!/bin/sh\nexport PKG_UPGRADE=1\n'; sed 1d "$1/postinst"; } >"$1/postupgrade"
	chmod 755 "$1"/*
}

pack() { tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" --format=gnu -C "$1" -cf - "${@:2}" | gzip -9n; }

for arch; do
	case "$arch" in
	x86_64) goarch=amd64 ;;
	aarch64_*) goarch=arm64 ;;
	*) echo "unsupported architecture: $arch" >&2; exit 1 ;;
	esac
	bin="$WORK/bin-$goarch"
	[ -f "$bin" ] || GOARCH=$goarch make -s build BINARY="$bin" VERSION="v$VERSION"

	d="$WORK/$arch"
	mkdir -p "$d/root" "$d/control" "$d/scripts"
	cp -a openwrt/files/. "$d/root/"
	install -Dm755 "$bin" "$d/root/usr/bin/mpvpn-pro"
	chmod 600 "$d/root/etc/config/mpvpn"
	find "$d/root" -type d -exec chmod 755 {} +
	# A firmware update keeps the whole program, not only its data, so MPVPN
	# comes back by itself (usr/libexec/mpvpn-restore).
	{
		printf '%s\n' /etc/mpvpn/ /lib/upgrade/keep.d/mpvpn /etc/apk/keys/mpvpn.pem
		(cd "$d/root" && find . -type f | sed 's/^\.//' | sort)
		printf '/etc/rc.d/%s\n' S18mpvpn-firewall S95mpvpn K10mpvpn
	} >"$WORK/keep" && mkdir -p "$d/root/lib/upgrade/keep.d" && mv "$WORK/keep" "$d/root/lib/upgrade/keep.d/mpvpn"
	scripts "$d/scripts"
	size=$(du -sb "$d/root" | cut -f1)

	# --- ipk ---
	cp "$d/scripts/postinst" "$d/scripts/prerm" "$d/control/"
	echo /etc/config/mpvpn >"$d/control/conffiles"
	cat >"$d/control/control" <<-EOF
		Package: mpvpn
		Version: $REL
		Depends: ${DEPENDS// /, }
		License: GPL-3.0-only
		Section: net
		URL: https://github.com/KevinGandalf/mpvpn-release
		Architecture: $arch
		Installed-Size: $size
		Description: $DESC
	EOF
	echo 2.0 >"$d/debian-binary"
	pack "$d/root" . >"$d/data.tar.gz"
	pack "$d/control" . >"$d/control.tar.gz"
	pack "$d" ./debian-binary ./data.tar.gz ./control.tar.gz >"$OUT/mpvpn_${REL}_$arch.ipk"

	# --- apk ---
	l="$d/root/lib/apk/packages"
	mkdir -p "$l"
	echo /etc/config/mpvpn >"$l/mpvpn.conffiles"
	echo "/etc/config/mpvpn $(sha256sum "$d/root/etc/config/mpvpn" | cut -d' ' -f1)" >"$l/mpvpn.conffiles_static"
	(cd "$d/root" && find . -type f ! -path './lib/apk/*' | sed 's/^\.//' | sort) >"$l/mpvpn.list"
	cat >"$d/mkpkg.sh" <<-EOF
		set -e
		cp -a "\$1/root" /tmp/mpvpn-root-$arch && chown -R 0:0 /tmp/mpvpn-root-$arch
		apk mkpkg --info "name:mpvpn" --info "version:$REL" --info "arch:$arch" \\
			--info "description:$DESC" --info "license:GPL-3.0-only" --info "origin:mpvpn" \\
			--info "url:https://github.com/KevinGandalf/mpvpn-release" --info "depends:$DEPENDS" \\
			--script "post-install:\$1/scripts/postinst" --script "post-upgrade:\$1/scripts/postupgrade" \\
			--script "pre-deinstall:\$1/scripts/prerm" \\
			--files /tmp/mpvpn-root-$arch --output "\$2/mpvpn_${REL}_$arch.apk"
		rm -rf /tmp/mpvpn-root-$arch
	EOF
	if apk --version 2>/dev/null | grep -q '^apk-tools 3' && [ "$(id -u)" = 0 ]; then
		sh "$d/mkpkg.sh" "$d" "$OUT"
	else
		docker run --rm --network none -e SOURCE_DATE_EPOCH -v "$d:/w:ro" -v "$OUT:/out" "$APK_IMAGE" sh /w/mkpkg.sh /w /out
	fi
done
(cd "$OUT" && sha256sum mpvpn_"$REL"_* >SHA256SUMS)
ls -l "$OUT"
