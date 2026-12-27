#!/bin/bash
# build-image.sh – build the stateless MPVPN boot images
#
# Output (dist/), all from one build:
#   mpvpn-<arch>.iso      hybrid ISO: BIOS + UEFI, CD/DVD, `dd` to USB stick, KVM/QEMU
#   mpvpn-<arch>.qcow2    the same image as KVM disk (virt-install --import)
#   vmlinuz-mpvpn         kernel        \  PXE / iPXE / KVM direct kernel boot
#   initramfs-mpvpn       complete OS    > (the initramfs IS the root filesystem,
#   mpvpn.ipxe            iPXE script   /   all modules inside: no modloop needed)
#   SHA256SUMS, build-info.txt, packages.txt (installed Alpine packages)
#
# The whole Alpine system lives in the initramfs and runs from RAM (tmpfs);
# nothing is written to any disk, there is no swap. State (config, DB, keys)
# comes from the encrypted USB key – see overlay/etc/init.d/mpvpn-unlock.
# Package list and kernel command line: build/mkimg.mpvpn.sh (also usable as
# Alpine aports mkimage profile); services, sysctl, fstab: build/genapkovl-mpvpn.sh.
#
# Requirements (Debian/Ubuntu): root, go >= 1.25, curl, cpio, xz-utils, qemu-img,
#   grub-common grub-pc-bin grub-efi-amd64-bin xorriso mtools (zstd optional)
#
# Usage: sudo ./build/build-image.sh [--out dist] [--alpine latest-stable|v3.24] [--with-ssh] [--without-tailscale]
# Env:   ARCH, ALPINE_BRANCH, MIRROR, OUT_DIR, WORKDIR, MPVPN_SRC,
#        EXTRA_PKGS, FIRMWARE (apk names), KERNEL_FLAVOR, MPVPN_WITH_SSH=yes, MPVPN_WITH_TAILSCALE=no, MPVPN_WITH_FREMD=no
set -euo pipefail

ARCH="${ARCH:-x86_64}"
ALPINE_BRANCH="${ALPINE_BRANCH:-latest-stable}"
MIRROR="${MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
KERNEL_FLAVOR="${KERNEL_FLAVOR:-lts}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
OUT_DIR="${OUT_DIR:-$PROJECT_ROOT/dist}"
WORKDIR="${WORKDIR:-$PROJECT_ROOT/.work}"
# mpvpn-full source: ramdisk/ inside mpvpn-full, or the exported tree in
# upstream/mpvpn-full when this is the mpvpn-ramdisk repository.
if [ -z "${MPVPN_SRC:-}" ]; then
    if [ -d "$PROJECT_ROOT/upstream/mpvpn-full/cmd/mpvpn" ]; then MPVPN_SRC="$PROJECT_ROOT/upstream/mpvpn-full"
    else MPVPN_SRC="$(dirname "$PROJECT_ROOT")"; fi
fi
EXTRA_PKGS="${EXTRA_PKGS:-}"
MPVPN_WITH_SSH="${MPVPN_WITH_SSH:-no}"
MPVPN_WITH_TAILSCALE="${MPVPN_WITH_TAILSCALE:-yes}"
MPVPN_WITH_FREMD="${MPVPN_WITH_FREMD:-yes}"

while [[ $# -gt 0 ]]; do
    case "$1" in
    --out | -o) OUT_DIR="$2"; shift 2 ;;
    --alpine) ALPINE_BRANCH="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --workdir) WORKDIR="$2"; shift 2 ;;
    --with-ssh) MPVPN_WITH_SSH=yes; shift ;;
    --without-tailscale) MPVPN_WITH_TAILSCALE=no; shift ;;
    --without-fremd) MPVPN_WITH_FREMD=no; shift ;;
    -h | --help) sed -n '2,27p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

# Package list + kernel command line (single source: the mkimage profile).
[ -n "${FIRMWARE:-}" ] && MPVPN_FIRMWARE="$FIRMWARE"
# shellcheck source=build/mkimg.mpvpn.sh
. "$SCRIPT_DIR/mkimg.mpvpn.sh"
FIRMWARE="$MPVPN_FIRMWARE"
PACKAGES="linux-${KERNEL_FLAVOR} ${MPVPN_PACKAGES} ${FIRMWARE} ${EXTRA_PKGS}"

case "$ARCH" in
x86_64) GOARCH=amd64; GRUB_TARGETS="i386-pc x86_64-efi" ;;
aarch64) GOARCH=arm64; GRUB_TARGETS="arm64-efi" ;;
*) echo "unsupported arch: $ARCH" >&2; exit 2 ;;
esac

CYAN='\033[0;36m'; GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${CYAN}[BUILD]${NC} $*"; }
ok() { echo -e "${GREEN}[OK]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (device nodes, chroot for package scripts)"
for t in curl cpio xz go grub-mkrescue xorriso mformat tar qemu-img; do
    command -v "$t" >/dev/null || die "missing tool: $t"
done
[ -d "$MPVPN_SRC/cmd/mpvpn" ] || die "mpvpn-full source not found at $MPVPN_SRC (run from mpvpn-full/ramdisk or set MPVPN_SRC)"
# The image ships the complete mpvpn-full application (admin web UI and setup
# wizard are embedded in the binary) – refuse a partial source tree.
for f in go.mod cmd/mpvpn internal/web internal/setup deploy/mpvpn.initd deploy/mpvpn-fingerprint.initd deploy/mpvpn-dhcp-hostname deploy/mpvpn.confd; do
    [ -e "$MPVPN_SRC/$f" ] || die "incomplete mpvpn-full tree: $MPVPN_SRC/$f missing (MPVPN_SRC)"
done

ROOTFS="$WORKDIR/rootfs"
DL="$WORKDIR/download"
mkdir -p "$DL" "$OUT_DIR"

cleanup() {
    for m in dev/pts dev proc sys; do
        mountpoint -q "$ROOTFS/$m" 2>/dev/null && umount -l "$ROOTFS/$m" || true
    done
}
trap cleanup EXIT

# --- 1. Alpine release -------------------------------------------------------
resolve_alpine() {
    local yaml newest
    newest=$(MIRROR="$MIRROR" ARCH="$ARCH" "$SCRIPT_DIR/alpine.sh" newest) || die "cannot find the newest Alpine release"
    if [ "$ALPINE_BRANCH" = latest-stable ]; then ALPINE_BRANCH="$newest"
    elif [ "$ALPINE_BRANCH" != "$newest" ]; then log "warning: building with $ALPINE_BRANCH, the newest release is $newest"; fi
    yaml=$(curl -fsSL "$MIRROR/$ALPINE_BRANCH/releases/$ARCH/latest-releases.yaml") \
        || die "cannot read $MIRROR/$ALPINE_BRANCH/releases/$ARCH/latest-releases.yaml"
    ALPINE_VERSION=$(echo "$yaml" | awk '/flavor: alpine-minirootfs/{f=1} f&&/version:/{print $2; exit}')
    MINIROOTFS=$(echo "$yaml" | awk '/flavor: alpine-minirootfs/{f=1} f&&/file:/{print $2; exit}')
    MINIROOTFS_SHA=$(echo "$yaml" | awk '/flavor: alpine-minirootfs/{f=1} f&&/sha256:/{print $2; exit}')
    [ -n "$ALPINE_VERSION" ] && [ -n "$MINIROOTFS" ] || die "could not parse latest-releases.yaml"
    ALPINE_REPO_BRANCH="v${ALPINE_VERSION%.*}"
    log "Alpine $ALPINE_VERSION ($ALPINE_REPO_BRANCH, $ARCH)"
}

download_minirootfs() {
    local f="$DL/$MINIROOTFS"
    if [ ! -f "$f" ]; then
        log "Downloading $MINIROOTFS"
        curl -fsSL -o "$f.part" "$MIRROR/$ALPINE_BRANCH/releases/$ARCH/$MINIROOTFS"
        mv "$f.part" "$f"
    fi
    if [ -n "$MINIROOTFS_SHA" ]; then
        echo "$MINIROOTFS_SHA  $f" | sha256sum -c --quiet || { rm -f "$f"; die "checksum mismatch: $MINIROOTFS"; }
    fi
}

fetch_apk_static() {
    if command -v apk >/dev/null && apk --version >/dev/null 2>&1; then
        APK=apk
        return
    fi
    local idx ver
    idx="$MIRROR/$ALPINE_REPO_BRANCH/main/$ARCH"
    ver=$(curl -fsSL "$idx/APKINDEX.tar.gz" | tar -xzO APKINDEX 2>/dev/null \
        | awk -v RS= '/(^|\n)P:apk-tools-static\n/' | sed -n 's/^V://p' | head -n1)
    [ -n "$ver" ] || die "apk-tools-static not found in $idx"
    APK="$DL/apk-$ver/sbin/apk.static"
    if [ ! -x "$APK" ]; then
        log "Fetching apk-tools-static $ver"
        mkdir -p "$DL/apk-$ver"
        curl -fsSL "$idx/apk-tools-static-$ver.apk" | tar -xz -C "$DL/apk-$ver" 2>/dev/null || true
        [ -x "$APK" ] || die "could not extract apk.static"
    fi
}

# --- 2. Binaries -------------------------------------------------------------
# Commit of the mpvpn-full source used: submodule checkout, else the .ref file
# of an older vendored copy (mpvpn-ramdisk repo).
upstream_commit() {
    if [ -e "$MPVPN_SRC/.git" ]; then
        git -C "$MPVPN_SRC" rev-parse HEAD 2>/dev/null && return 0
    fi
    sed -n 's/^commit=//p' "$PROJECT_ROOT/upstream/mpvpn-full.ref" 2>/dev/null
}

build_binaries() {
    # The binary carries the image version: the updater compares it with the
    # release (YYYY.MM.DD.N from CI) and knows the image is current.
    MPVPN_VERSION="${IMAGE_VERSION}"
    log "Building mpvpn-pro ($MPVPN_VERSION, static)"
    # -tags obfs: the image includes the obfuscation relay.
    (cd "$MPVPN_SRC" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath -tags obfs \
        -ldflags "-s -w -X main.version=${MPVPN_VERSION} -X main.buildTime=${BUILD_TIME} -X main.commit=$(git -C "$MPVPN_SRC" rev-parse --short=7 HEAD 2>/dev/null || true)" \
        -o "$WORKDIR/mpvpn-pro" ./cmd/mpvpn)
    log "Building mpvpn-vault"
    (cd "$PROJECT_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath \
        -ldflags "-s -w -X main.version=${IMAGE_VERSION}" -o "$WORKDIR/mpvpn-vault" ./cmd/vault)
    ok "Binaries: mpvpn-pro $(du -h "$WORKDIR/mpvpn-pro" | cut -f1), mpvpn-vault $(du -h "$WORKDIR/mpvpn-vault" | cut -f1)"
}

# --- 3. Root filesystem ------------------------------------------------------
assemble_rootfs() {
    log "Assembling root filesystem"
    cleanup
    rm -rf "${WORKDIR:?}/rootfs"
    mkdir -p "$ROOTFS"
    tar -xzf "$DL/$MINIROOTFS" -C "$ROOTFS"

    cat >"$ROOTFS/etc/apk/repositories" <<EOF
$MIRROR/$ALPINE_REPO_BRANCH/main
$MIRROR/$ALPINE_REPO_BRANCH/community
EOF
    # The image has its own boot path; skip Alpine's initramfs generator.
    mkdir -p "$ROOTFS/etc/mkinitfs"
    echo 'disable_trigger=yes' >"$ROOTFS/etc/mkinitfs/mkinitfs.conf"

    cp -L /etc/resolv.conf "$ROOTFS/etc/resolv.conf"
    mount -t proc proc "$ROOTFS/proc"
    mount --rbind /dev "$ROOTFS/dev"
    mount --make-rslave "$ROOTFS/dev"
    mount -t sysfs sys "$ROOTFS/sys"

    log "Installing packages"
    # shellcheck disable=SC2086
    "$APK" --root "$ROOTFS" --arch "$ARCH" --no-cache --update-cache --no-progress add $PACKAGES \
        || die "apk add failed"
    upgrade_packages
    cleanup

    # MPVPN overlay: scripts, binaries, OpenRC files of mpvpn-full, runlevels,
    # sysctl, fstab (genapkovl-mpvpn.sh – same overlay as the aports profile).
    log "Applying MPVPN overlay (genapkovl-mpvpn.sh)"
    rm -rf "${WORKDIR:?}/apkovl"
    mkdir -p "$WORKDIR/apkovl"
    (cd "$WORKDIR/apkovl" && MPVPN_RAMDISK_DIR="$PROJECT_ROOT" MPVPN_SRC="$MPVPN_SRC" \
        MPVPN_BIN_DIR="$WORKDIR" MPVPN_WITH_SSH="$MPVPN_WITH_SSH" MPVPN_APKOVL_WORLD=no \
        MPVPN_PACKAGES="$MPVPN_PACKAGES" MPVPN_FIRMWARE="$FIRMWARE" KERNEL_FLAVOR="$KERNEL_FLAVOR" \
        "$SCRIPT_DIR/genapkovl-mpvpn.sh" mpvpn >/dev/null) || die "genapkovl-mpvpn.sh failed"
    tar -xzf "$WORKDIR/apkovl/mpvpn.apkovl.tar.gz" -C "$ROOTFS"

    configure_system
    prune_rootfs
    ok "Root filesystem: $(du -sh "$ROOTFS" | cut -f1)"
}

# "apk add" keeps the packages of the minirootfs (musl, busybox, OpenSSL, apk)
# at the state of the last Alpine point release. Bring them up to date and
# check the result against the repository index – an image with an outdated
# package is not finished. Repeated in case the mirror changes in between.
upgrade_packages() {
    local try rc
    for try in 1 2 3; do
        "$APK" --root "$ROOTFS" --arch "$ARCH" --no-cache --update-cache --no-progress upgrade --available \
            || die "apk upgrade failed"
        "$APK" --root "$ROOTFS" --arch "$ARCH" --no-network info -v 2>/dev/null \
            | sed -n 's/^\(.*\)-\([^-]*-r[0-9]*\)$/\1 \2/p' | LC_ALL=C sort >"$WORKDIR/packages.txt"
        grep -q '^musl ' "$WORKDIR/packages.txt" || die "cannot read the installed packages"
        rc=0
        MIRROR="$MIRROR" ARCH="$ARCH" "$SCRIPT_DIR/alpine.sh" compare "$WORKDIR/packages.txt" "$ALPINE_REPO_BRANCH" || rc=$?
        case "$rc" in
        0) ok "$(wc -l <"$WORKDIR/packages.txt") packages, all current ($ALPINE_REPO_BRANCH)"; return ;;
        10) log "outdated packages (attempt $try)"; sleep 20 ;;
        *) die "package check failed" ;;
        esac
    done
    die "the image has outdated packages (see above)"
}

configure_system() {
    local r="$ROOTFS"
    : >"$r/etc/resolv.conf"
    rm -f "$r/etc/network/interfaces" # written at boot by mpvpn-netcfg

    # Console login as root without password (local/serial console only: no
    # SSH in the image, /etc/securetty limits root). `passwd` + mpvpn-save
    # makes a password persistent through the vault.
    sed -i 's/^root:[^:]*:/root::/' "$r/etc/shadow"

    # Console on screen and on the first serial port (KVM: virsh console).
    if ! grep -q '^ttyS0:' "$r/etc/inittab"; then
        sed -i 's|^#ttyS0::respawn.*|ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100|' "$r/etc/inittab"
        grep -q '^ttyS0:' "$r/etc/inittab" || echo 'ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100' >>"$r/etc/inittab"
    fi
    grep -qx ttyS0 "$r/etc/securetty" 2>/dev/null || echo ttyS0 >>"$r/etc/securetty"

    # PID 1 of the initramfs: the initramfs is the final root (tmpfs).
    cat >"$r/init" <<'EOF'
#!/bin/sh
mount -t devtmpfs devtmpfs /dev 2>/dev/null
exec /sbin/init "$@"
EOF
    chmod 755 "$r/init"
    [ -c "$r/dev/console" ] || mknod -m 600 "$r/dev/console" c 5 1
    [ -c "$r/dev/null" ] || mknod -m 666 "$r/dev/null" c 1 3

    # OpenRC runlevels come from the overlay: every service must exist, and
    # nothing may turn on swap.
    local l
    for l in "$r"/etc/runlevels/*/*; do
        [ -e "$r/etc/init.d/${l##*/}" ] || die "service ${l##*/} (runlevel $(basename "$(dirname "$l")")) missing"
    done
    rm -f "$r"/etc/runlevels/*/swap
    if grep -Eq '^[^#]*[[:space:]]swap[[:space:]]' "$r/etc/fstab"; then die "swap entry in fstab"; fi

    sed -i 's/^#\?rc_logger=.*/rc_logger="NO"/' "$r/etc/rc.conf"
    # chrony: plain pool, no RTC trust
    if [ -f "$r/etc/chrony/chrony.conf" ]; then
        grep -q '^makestep' "$r/etc/chrony/chrony.conf" || echo 'makestep 1 -1' >>"$r/etc/chrony/chrony.conf"
    fi

    cat >"$r/etc/mpvpn-ramdisk-release" <<EOF
IMAGE_VERSION=$IMAGE_VERSION
BUILD_TIME=$BUILD_TIME
ALPINE_VERSION=$ALPINE_VERSION
MPVPN_VERSION=$MPVPN_VERSION
MPVPN_FULL_COMMIT=$(upstream_commit)
KERNEL=$KVER
RELEASE_SIGNED=$([ -n "${MPVPN_SIGNING_KEY:-}" ] && echo yes || echo no)
EOF
}

prune_rootfs() {
    local r="$ROOTFS" m
    case "$r" in
    /?*/rootfs) ;;
    *) die "refusing to prune unexpected rootfs path '$r'" ;;
    esac
    KVER=$(find "$r/lib/modules" -mindepth 1 -maxdepth 1 -printf '%f\n' | head -n1)
    [ -n "$KVER" ] || die "no kernel modules found"
    cp "$r/boot/vmlinuz-$KERNEL_FLAVOR" "$WORKDIR/vmlinuz"
    for KCONFIG in "$r/boot/config-$KERNEL_FLAVOR" "$r/boot/config-$KVER" "$r"/boot/config-*; do
        [ -f "$KCONFIG" ] && { cp "$KCONFIG" "$WORKDIR/kernel.config"; break; }
    done
    for f in CONFIG_DEVTMPFS CONFIG_TMPFS CONFIG_BLK_DEV_INITRD; do
        grep -q "^$f=y" "$WORKDIR/kernel.config" 2>/dev/null || log "warning: kernel lacks $f=y"
    done

    m="$r/lib/modules/$KVER/kernel"
    rm -rf "${m:?}"/drivers/gpu "$m"/drivers/media "$m"/drivers/net/wireless "$m"/drivers/infiniband \
        "$m"/sound "$m"/drivers/staging "$m"/drivers/iio "$m"/drivers/bluetooth "$m"/net/bluetooth \
        "$m"/net/mac80211 "$m"/net/wireless "$m"/drivers/isdn "$m"/drivers/video "$m"/drivers/comedi \
        "$m"/drivers/net/can "$m"/net/can "$m"/drivers/nfc "$m"/net/nfc "$m"/drivers/input/touchscreen \
        "$m"/drivers/input/joystick "$m"/drivers/input/tablet "$m"/drivers/hwmon "$m"/drivers/leds \
        "$m"/drivers/mtd "$m"/drivers/w1 "$m"/drivers/power/supply "$m"/drivers/scsi/qla2xxx \
        "$m"/drivers/scsi/lpfc "$m"/drivers/scsi/bfa "$m"/drivers/target "$m"/drivers/firewire
    for fsdir in "$m"/fs/*; do
        case "${fsdir##*/}" in
        ext4 | jbd2 | fat | vfat | exfat | nls | isofs | mbcache* | fscache | netfs | fuse | overlayfs | squashfs) ;;
        *) [ -d "$fsdir" ] && rm -rf "$fsdir" ;;
        esac
    done
    chroot "$r" /sbin/depmod -a "$KVER" 2>/dev/null || depmod -b "$r" "$KVER" || die "depmod failed"

    rm -rf "${r:?}/boot" "${r:?}/usr/share/man" "${r:?}/usr/share/doc" "${r:?}/usr/share/info"
    rm -rf "${r:?}/etc/mkinitfs" "${r:?}/usr/share/mkinitfs"
    find "$r/lib/firmware" -type d -empty -delete 2>/dev/null || true
    # No apk cache in the image (packages were added with --no-cache).
    rm -rf "${r:?}/var/cache/apk" "${r:?}/etc/apk/cache"
    mkdir -p "$r/var/cache"
    [ -z "$(find "$r" -name '*.apk' -print -quit)" ] || die "apk files left in the image"
    # No swap tools in the image either.
    rm -f "$r/sbin/mkswap" "$r/sbin/swapon" "$r/sbin/swapoff"
}

# --- 4. Images ---------------------------------------------------------------
make_initramfs() {
    local comp="xz"
    if command -v zstd >/dev/null && grep -q '^CONFIG_RD_ZSTD=y' "$WORKDIR/kernel.config" 2>/dev/null; then
        comp="zstd"
    fi
    log "Packing initramfs ($comp)"
    (
        cd "$ROOTFS"
        if [ "$comp" = zstd ]; then
            find . -mindepth 1 -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --quiet | zstd -q -f -19 -T0 -o "$WORKDIR/initramfs"
        else
            find . -mindepth 1 -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --quiet | xz -T0 -9 --check=crc32 >"$WORKDIR/initramfs"
        fi
    )
    ok "initramfs: $(du -h "$WORKDIR/initramfs" | cut -f1)"
}

CMDLINE_BASE="$MPVPN_CMDLINE"

# Boot verification (mpvpn-verify): SHA-256 of kernel, initramfs, GRUB menu and
# release file, signed with the release key (MPVPN_SIGNING_KEY) at build time,
# placed on the boot medium. The running system checks them before the vault
# is unlocked. Without the key the image is "unsigned" (development builds).
sign_boot_files() {
    local root="$1"
    (cd "$root" && sha256sum boot/vmlinuz boot/initramfs boot/grub/grub.cfg mpvpn-release.txt >boot/BOOTSUMS)
    rm -f "$root/boot/BOOTSUMS.sig"
    if [ -n "${MPVPN_SIGNING_KEY:-}" ]; then
        (cd "$MPVPN_SRC" && go run ./cmd/relsign sign -in "$root/boot/BOOTSUMS" -out "$root/boot/BOOTSUMS.sig" >/dev/null) \
            || die "signing BOOTSUMS failed"
        (cd "$MPVPN_SRC" && go run ./cmd/relsign verify -in "$root/boot/BOOTSUMS" -sig "$root/boot/BOOTSUMS.sig" >/dev/null) \
            || die "BOOTSUMS signature check failed"
        ok "Boot files signed (BOOTSUMS.sig)"
    else
        log "MPVPN_SIGNING_KEY not set – boot files unsigned (image reports 'unsigned' at boot)"
    fi
    cp "$root/boot/BOOTSUMS" "$OUT_DIR/BOOTSUMS"
    if [ -f "$root/boot/BOOTSUMS.sig" ]; then cp "$root/boot/BOOTSUMS.sig" "$OUT_DIR/BOOTSUMS.sig"; else rm -f "$OUT_DIR/BOOTSUMS.sig"; fi
}

make_iso() {
    local iso="$WORKDIR/iso"
    log "Creating hybrid ISO (BIOS + UEFI, USB-bootable)"
    rm -rf "${WORKDIR:?}/iso"
    mkdir -p "$iso/boot/grub"
    cp "$WORKDIR/vmlinuz" "$iso/boot/vmlinuz"
    cp "$WORKDIR/initramfs" "$iso/boot/initramfs"
    cp "$WORKDIR/mpvpn-ramdisk-release" "$iso/mpvpn-release.txt"
    cat >"$iso/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0
insmod all_video
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal_input console serial
terminal_output console serial

menuentry "MPVPN ${IMAGE_VERSION} (RAM)" {
    linux /boot/vmlinuz ${CMDLINE_BASE}
    initrd /boot/initramfs
}
menuentry "MPVPN (RAM, German keyboard)" {
    linux /boot/vmlinuz ${CMDLINE_BASE} mpvpn.keymap=de
    initrd /boot/initramfs
}
menuentry "MPVPN (RAM, serial console primary - KVM)" {
    linux /boot/vmlinuz ipv6.disable=1 console=tty0 console=ttyS0,115200
    initrd /boot/initramfs
}
menuentry "MPVPN (RAM, do not save state)" {
    linux /boot/vmlinuz ${CMDLINE_BASE} mpvpn.nosave
    initrd /boot/initramfs
}
EOF
    sign_boot_files "$iso"
    local t
    for t in $GRUB_TARGETS; do
        [ -d "/usr/lib/grub/$t" ] || die "GRUB platform $t missing (install grub-pc-bin / grub-efi-amd64-bin)"
    done
    grub-mkrescue -o "$OUT_DIR/mpvpn-$ARCH.iso" "$iso" -- -volid MPVPN 2>"$WORKDIR/grub-mkrescue.log" \
        || { cat "$WORKDIR/grub-mkrescue.log" >&2; die "grub-mkrescue failed"; }
    ok "ISO: $OUT_DIR/mpvpn-$ARCH.iso ($(du -h "$OUT_DIR/mpvpn-$ARCH.iso" | cut -f1))"
}

# qcow2 for KVM: the hybrid ISO is also a bootable disk image (BIOS and UEFI),
# so the qcow2 boots exactly the same system. It is only read at boot – keep
# the vault on a second disk / USB key.
make_qcow2() {
    log "Creating qcow2 (KVM disk)"
    qemu-img convert -q -f raw -O qcow2 -c "$OUT_DIR/mpvpn-$ARCH.iso" "$OUT_DIR/mpvpn-$ARCH.qcow2" \
        || die "qemu-img convert failed"
    ok "qcow2: $OUT_DIR/mpvpn-$ARCH.qcow2 ($(du -h "$OUT_DIR/mpvpn-$ARCH.qcow2" | cut -f1))"
}

make_pxe() {
    log "Writing PXE files"
    cp "$WORKDIR/vmlinuz" "$OUT_DIR/vmlinuz-mpvpn"
    cp "$WORKDIR/initramfs" "$OUT_DIR/initramfs-mpvpn"
    cat >"$OUT_DIR/mpvpn.ipxe" <<EOF
#!ipxe
# MPVPN ${IMAGE_VERSION} – network boot, runs entirely in RAM.
# Put vmlinuz-mpvpn and initramfs-mpvpn next to this script on an HTTP server.
# Optional: set the vault URL in your DHCP/iPXE config before chaining, e.g.
#   set mpvpn-vault https://10.0.0.1/mpvpn/state.vault
# Headless USB key unlock: LUKS keyfile from the network, e.g.
#   set mpvpn-keyfile https://10.0.0.1/mpvpn/usb.key
isset \${mpvpn-vault} && set vaultarg mpvpn.vault=\${mpvpn-vault} || set vaultarg
isset \${mpvpn-keyfile} && set keyarg mpvpn.keyfile=\${mpvpn-keyfile} || set keyarg
kernel vmlinuz-mpvpn ${CMDLINE_BASE} \${vaultarg} \${keyarg}
initrd initramfs-mpvpn
boot
EOF
}

finish() {
    cp "$WORKDIR/mpvpn-ramdisk-release" "$OUT_DIR/build-info.txt"
    cp "$WORKDIR/packages.txt" "$OUT_DIR/packages.txt"
    {
        echo "PACKAGES=$(echo "$PACKAGES" | tr -s ' \n' '  ')"
        echo "CMDLINE=$CMDLINE_BASE"
        echo "WITH_SSH=$MPVPN_WITH_SSH"
        echo "INITRAMFS_SIZE=$(stat -c %s "$OUT_DIR/initramfs-mpvpn")"
    } >>"$OUT_DIR/build-info.txt"
    local sums=("mpvpn-$ARCH.iso" "mpvpn-$ARCH.qcow2" vmlinuz-mpvpn initramfs-mpvpn mpvpn.ipxe build-info.txt packages.txt BOOTSUMS)
    [ -f "$OUT_DIR/BOOTSUMS.sig" ] && sums+=(BOOTSUMS.sig)
    (cd "$OUT_DIR" && sha256sum "${sums[@]}" >SHA256SUMS)
    ok "Build complete: $IMAGE_VERSION"
    ls -lh "$OUT_DIR"
}

main() {
    BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    local own up
    own=$(git -C "$PROJECT_ROOT" rev-parse --short HEAD 2>/dev/null || echo dev)
    up=$(upstream_commit | cut -c1-7)
    IMAGE_VERSION="${IMAGE_VERSION:-$(date -u +%Y.%m.%d)-${up:-dev}-${own}}"
    log "=== MPVPN ramdisk image $IMAGE_VERSION ==="

    resolve_alpine
    download_minirootfs
    fetch_apk_static
    build_binaries
    KVER=""
    assemble_rootfs
    sed -i "s/^KERNEL=.*/KERNEL=$KVER/" "$ROOTFS/etc/mpvpn-ramdisk-release"
    cp "$ROOTFS/etc/mpvpn-ramdisk-release" "$WORKDIR/mpvpn-ramdisk-release"
    make_initramfs
    make_iso
    make_qcow2
    make_pxe
    finish
}

main
