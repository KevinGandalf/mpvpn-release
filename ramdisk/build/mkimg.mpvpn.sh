# shellcheck shell=sh
# shellcheck disable=SC2034 # profile variables are read by aports mkimage.sh
# mkimg.mpvpn.sh – Alpine mkimage profile of the stateless MPVPN image.
#
# Single source of truth for the package list and the kernel command line:
#   * build/build-image.sh sources this file (MPVPN_* variables) – that is the
#     builder CI uses (minirootfs + apk.static, initramfs as root, ISO/PXE/qcow2).
#   * the same file works as profile for Alpine's official aports mkimage:
#       git clone --depth 1 https://gitlab.alpinelinux.org/alpine/aports.git
#       cp build/mkimg.mpvpn.sh build/genapkovl-mpvpn.sh aports/scripts/
#       MPVPN_RAMDISK_DIR=$PWD sh aports/scripts/mkimage.sh --profile mpvpn \
#         --arch x86_64 --outdir dist-aports \
#         --repository https://dl-cdn.alpinelinux.org/alpine/latest-stable/main \
#         --repository https://dl-cdn.alpinelinux.org/alpine/latest-stable/community
#     → Alpine diskless ISO + netboot (vmlinuz, initramfs, modloop) with the
#       MPVPN overlay as apkovl (see genapkovl-mpvpn.sh). Needs an Alpine host.
#
# Only packages from the official Alpine repositories (main, community).
# No apk cache in the image, no SSH unless MPVPN_WITH_SSH=yes.

: "${KERNEL_FLAVOR:=lts}"
: "${MPVPN_WITH_SSH:=no}"
# tailscale (Alpine community, BSD-3-Clause): Tailscale/Headscale uplinks and
# the exit node (docs/tailscale.md). MPVPN starts tailscaled itself; the
# package's own OpenRC service stays off. MPVPN_WITH_TAILSCALE=no leaves it
# out (about 30 MB less in RAM).
: "${MPVPN_WITH_TAILSCALE:=yes}"
# Provider clients as uplinks (docs/fremd-client.md): the clients themselves
# are not in the image (non-free, installed by the admin below
# /etc/mpvpn/fremd/bin); glibc clients such as NordVPN's need gcompat and
# these libraries (all Alpine main, about 4 MB). MPVPN_WITH_FREMD=no leaves
# them out (AdGuard's static client still works).
: "${MPVPN_WITH_FREMD:=yes}"
# NIC firmware; Intel e1000e/igb/ixgbe, virtio, ... need none.
: "${MPVPN_FIRMWARE:=linux-firmware-rtl_nic linux-firmware-bnx2}"

# Core of the ramdisk model: iproute2 (policy routing), cryptsetup (LUKS key),
# openrc, ca-certificates, nftables (MPVPN kill switch / IPv6 drop).
MPVPN_PACKAGES_CORE="iproute2 cryptsetup openrc ca-certificates nftables"
# Base system and tools the boot scripts need (all from Alpine main).
MPVPN_PACKAGES_BASE="alpine-base kmod e2fsprogs blkid lsblk wipefs sfdisk
  kbd-bkeymaps curl chrony ethtool"
MPVPN_PACKAGES="$MPVPN_PACKAGES_CORE $MPVPN_PACKAGES_BASE"
if [ "$MPVPN_WITH_SSH" = yes ]; then
	MPVPN_PACKAGES="$MPVPN_PACKAGES openssh-server"
fi
if [ "$MPVPN_WITH_TAILSCALE" = yes ]; then
	MPVPN_PACKAGES="$MPVPN_PACKAGES tailscale"
fi
if [ "$MPVPN_WITH_FREMD" = yes ]; then
	MPVPN_PACKAGES="$MPVPN_PACKAGES gcompat libgcc libidn2 libnl3 sqlite-libs libxslt"
fi

# Kernel command line: IPv6 off in the kernel (in addition to the sysctl file
# 90-mpvpn-disable-ipv6.conf), consoles on screen and serial (KVM).
MPVPN_CMDLINE="ipv6.disable=1 console=ttyS0,115200 console=tty0 quiet"

# --- aports mkimage profile ---------------------------------------------------
# (only used by aports/scripts/mkimage.sh, which defines profile_standard etc.)
profile_mpvpn() {
	profile_standard
	title="MPVPN"
	desc="Stateless MPVPN gateway: runs from RAM, config on an encrypted USB key."
	profile_abbrev="mpvpn"
	image_ext="iso"
	arch="x86_64 aarch64"
	kernel_flavors="$KERNEL_FLAVOR"
	kernel_cmdline="$MPVPN_CMDLINE"
	syslinux_serial="0 115200"
	# shellcheck disable=SC2086
	apks="$MPVPN_PACKAGES $(for f in $MPVPN_FIRMWARE; do printf '%s ' "$f"; done)"
	apkovl="genapkovl-mpvpn.sh"
	hostname="mpvpn"
	# netboot output: vmlinuz + initramfs + modloop (PXE)
	output_format="iso"
}
