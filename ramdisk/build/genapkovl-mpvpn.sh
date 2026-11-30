#!/bin/sh -e
# genapkovl-mpvpn.sh HOSTNAME – build the MPVPN overlay (apkovl) of the image:
# services and runlevels, sysctl (IPv6 off), fstab (/var/log tmpfs, no swap),
# the ramdisk scripts (overlay/), mpvpn-pro + mpvpn-vault and the OpenRC files
# of mpvpn-full. Writes ./HOSTNAME.apkovl.tar.gz (Alpine genapkovl convention).
#
# Used by build/build-image.sh (extracted into the rootfs) and, via
# mkimg.mpvpn.sh, by Alpine's aports mkimage.
#
# Env: MPVPN_RAMDISK_DIR   checkout of mpvpn-ramdisk (default: ../ of this script)
#      MPVPN_SRC           mpvpn-full source (default: the directory around ramdisk/)
#      MPVPN_BIN_DIR       directory with mpvpn-pro and mpvpn-vault (required)
#      MPVPN_WITH_SSH      yes = start sshd (default no: console only)
#      MPVPN_APKOVL_WORLD  yes = write etc/apk/world (aports; default yes)
#      MPVPN_PACKAGES      package list (default: from mkimg.mpvpn.sh)

HOSTNAME="${1:-mpvpn}"
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${MPVPN_RAMDISK_DIR:=$(dirname "$HERE")}"
: "${MPVPN_SRC:=$(if [ -d "$MPVPN_RAMDISK_DIR/upstream/mpvpn-full/cmd/mpvpn" ]; then echo "$MPVPN_RAMDISK_DIR/upstream/mpvpn-full"; else dirname "$MPVPN_RAMDISK_DIR"; fi)}"
: "${MPVPN_WITH_SSH:=no}"
: "${MPVPN_APKOVL_WORLD:=yes}"
OUT="$PWD/$HOSTNAME.apkovl.tar.gz"

die() { echo "genapkovl-mpvpn: $*" >&2; exit 1; }
[ -d "$MPVPN_RAMDISK_DIR/overlay" ] || die "overlay/ not found below $MPVPN_RAMDISK_DIR (set MPVPN_RAMDISK_DIR)"
[ -f "$MPVPN_SRC/deploy/mpvpn.initd" ] || die "mpvpn-full not found at $MPVPN_SRC (set MPVPN_SRC)"
[ -n "${MPVPN_BIN_DIR:-}" ] && [ -x "$MPVPN_BIN_DIR/mpvpn-pro" ] && [ -x "$MPVPN_BIN_DIR/mpvpn-vault" ] \
	|| die "MPVPN_BIN_DIR must contain mpvpn-pro and mpvpn-vault (static builds)"
if [ -z "${MPVPN_PACKAGES:-}" ]; then
	# shellcheck disable=SC1091
	. "$HERE/mkimg.mpvpn.sh"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
r="$tmp"

mk() { # mode path – file content from stdin
	mkdir -p "$(dirname "$r/$2")"
	cat >"$r/$2"
	chmod "$1" "$r/$2"
}

# --- files -------------------------------------------------------------------
cp -a "$MPVPN_RAMDISK_DIR/overlay/." "$r/"
chmod 755 "$r"/etc/init.d/mpvpn-* "$r"/usr/local/bin/* "$r"/etc/periodic/15min/*
install -Dm755 "$MPVPN_BIN_DIR/mpvpn-pro" "$r/usr/local/bin/mpvpn-pro"
install -Dm755 "$MPVPN_BIN_DIR/mpvpn-vault" "$r/usr/local/bin/mpvpn-vault"
install -Dm755 "$MPVPN_SRC/deploy/mpvpn.initd" "$r/etc/init.d/mpvpn"
install -Dm755 "$MPVPN_SRC/deploy/mpvpn-fingerprint.initd" "$r/etc/init.d/mpvpn-fingerprint"
install -Dm755 "$MPVPN_SRC/deploy/mpvpn-dhcp-hostname" "$r/usr/local/bin/mpvpn-dhcp-hostname"
install -Dm644 "$MPVPN_SRC/deploy/mpvpn-update.sh" "$r/etc/profile.d/mpvpn-update.sh"
install -Dm644 "$MPVPN_SRC/deploy/mpvpn.confd" "$r/etc/conf.d/mpvpn"
[ -f "$MPVPN_SRC/config.example.yaml" ] \
	&& install -Dm644 "$MPVPN_SRC/config.example.yaml" "$r/usr/share/mpvpn/config.example.yaml"
FIREWALL=""
if [ -f "$MPVPN_SRC/deploy/mpvpn-firewall.initd" ]; then
	install -Dm755 "$MPVPN_SRC/deploy/mpvpn-firewall.initd" "$r/etc/init.d/mpvpn-firewall"
	# The rules live in /etc/mpvpn (restored by mpvpn-import), load them after it.
	echo 'rc_after="mpvpn-import"' | mk 644 etc/conf.d/mpvpn-firewall
	FIREWALL=mpvpn-firewall
fi

# Private image only: bake the duress hash (SALTHEX$SHA256HEX from
# mpvpn-duress-hash) into the boot settings – /etc changes on the running
# RAM-disk are lost on reboot. Never for a public image.
if [ -n "${MPVPN_DURESS_HASH:-}" ]; then
	case "$MPVPN_DURESS_HASH" in
	*[!0-9a-f\$]* | *'$'*'$'*) die "MPVPN_DURESS_HASH must be SALTHEX\$SHA256HEX" ;;
	esac
	printf "\n# Baked in at build time (private image)\nDURESS_HASH='%s'\n" "$MPVPN_DURESS_HASH" >>"$r/etc/conf.d/mpvpn-ramdisk"
fi

echo "$HOSTNAME" | mk 644 etc/hostname
printf '127.0.0.1\tlocalhost %s\n' "$HOSTNAME" | mk 644 etc/hosts

# Root is the initramfs (tmpfs). Logs get their own size-limited tmpfs; no
# swap entry ever (keys must not reach a disk).
mk 644 etc/fstab <<'EOT'
# MPVPN ramdisk: everything lives in RAM. Root = initramfs (tmpfs).
# No swap – keys and config must never be paged out to a disk.
tmpfs	/var/log	tmpfs	nosuid,nodev,noexec,mode=0755,size=64m	0 0
tmpfs	/tmp	tmpfs	nosuid,nodev,mode=1777,size=256m	0 0
EOT

printf 'tun\naf_packet\nnf_tables\n8021q\n' | mk 644 etc/modules

mk 644 etc/sysctl.d/90-mpvpn.conf <<'EOT'
net.ipv4.ip_forward = 1
kernel.panic = 10
# no swap in this image; never prefer paging out
vm.swappiness = 0
EOT
# IPv6 hard off: sysctl file from mpvpn-full (same as deploy/install.sh) plus
# ipv6.disable=1 on the kernel command line (MPVPN_CMDLINE).
if [ -f "$MPVPN_SRC/deploy/90-mpvpn-disable-ipv6.conf" ]; then
	install -Dm644 "$MPVPN_SRC/deploy/90-mpvpn-disable-ipv6.conf" "$r/etc/sysctl.d/90-mpvpn-disable-ipv6.conf"
else
	mk 644 etc/sysctl.d/90-mpvpn-disable-ipv6.conf <<'EOT'
# MPVPN tunnels IPv4 only; IPv6 stays off (the kernel is also booted with ipv6.disable=1).
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOT
fi

if [ "$MPVPN_APKOVL_WORLD" = yes ]; then
	# shellcheck disable=SC2086
	printf '%s\n' $MPVPN_PACKAGES $MPVPN_FIRMWARE "linux-$KERNEL_FLAVOR" | sort -u | mk 644 etc/apk/world
fi

# --- OpenRC runlevels --------------------------------------------------------
rl() { # runlevel service...
	_lvl="$1"
	shift
	mkdir -p "$r/etc/runlevels/$_lvl"
	for _s in "$@"; do
		ln -sf "/etc/init.d/$_s" "$r/etc/runlevels/$_lvl/$_s"
	done
}
SSHD=""
[ "$MPVPN_WITH_SSH" = yes ] && SSHD=sshd
rl sysinit devfs dmesg mdev hwdrivers
rl boot modules sysctl hostname bootmisc syslog localmount
# mpvpn-verify → mpvpn-unlock → mpvpn-import → (mpvpn-firewall) → mpvpn-netcfg → networking → mpvpn
# shellcheck disable=SC2086
# mpvpn-fingerprint (random MAC, DHCP identity) runs after the import and
# before networking; mpvpn-usbwatch only arms with PANIC_ON_USB_PULL=yes.
rl default mpvpn-verify mpvpn-unlock mpvpn-import mpvpn-fingerprint $FIREWALL mpvpn-netcfg networking mpvpn-export mpvpn \
	mpvpn-usbwatch chronyd crond acpid $SSHD
rl shutdown killprocs savecache mount-ro

# --- pack (root-owned, reproducible order) -------------------------------------
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	(cd "$r" && find . -mindepth 1 | LC_ALL=C sort | tar -c --owner=0 --group=0 --numeric-owner \
		--no-recursion ${SOURCE_DATE_EPOCH:+--mtime=@$SOURCE_DATE_EPOCH} -T - | gzip -9n >"$OUT")
else
	(cd "$r" && tar -c ./* | gzip -9n >"$OUT")
fi
echo "$OUT"
