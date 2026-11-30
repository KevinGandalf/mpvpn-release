#!/bin/sh
# run-kvm.sh [ISO] [VAULT_DISK] – run the MPVPN image as KVM VM.
#
# The VM runs from RAM; the only persistent thing is VAULT_DISK (qcow2, created
# on first run). First boot: log in as root on the console and run
#   mpvpn-usb-init /dev/vda && mpvpn-vault-sync
# Ports: setup wizard https://localhost:9090, admin localhost:8443. Quit: Ctrl-a x
# (or `poweroff` in the VM, which runs mpvpn-vault-sync first).
set -eu
ISO="${1:-dist/mpvpn-x86_64.iso}"
DISK="${2:-mpvpn-vault.qcow2}"
[ -f "$ISO" ] || { echo "ISO not found: $ISO (make image)" >&2; exit 1; }
[ -f "$DISK" ] || qemu-img create -q -f qcow2 "$DISK" 256M
ACCEL=""
[ -w /dev/kvm ] && ACCEL="-enable-kvm -cpu host"
# shellcheck disable=SC2086
exec qemu-system-x86_64 $ACCEL -m "${MEM:-1024}" -smp 2 -nographic \
	-cdrom "$ISO" -boot d \
	-drive "file=$DISK,if=virtio,format=qcow2" \
	-netdev "user,id=n0,hostfwd=tcp::9090-:9090,hostfwd=tcp::8443-:8443" \
	-device virtio-net-pci,netdev=n0
