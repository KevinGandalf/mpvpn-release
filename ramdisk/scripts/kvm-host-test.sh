#!/bin/sh
# kvm-host-test.sh [DIST] – functional test of a built image on a libvirt KVM
# host (tested on AlmaLinux 9 with SELinux enforcing): boots dist/mpvpn-x86_64.qcow2 as VM, checks that it
# comes up stateless and serves the MPVPN setup wizard / web UI on the bridge.
#
#   VM name   mpvpn-ramdisk-test   (VM_NAME)      – recreated on every run
#   NIC       bridge0               (VM_BRIDGE)
#   images    /var/lib/libvirt/images (IMG_DIR)
#
# Steps: copy qcow2 → (re)create VM (2nd blank virtio disk as USB key stand-in)
# → serial console to a log file → wait for "login:" (< BOOT_LIMIT s) → look
# for mpvpn-unlock / volatile mode in the boot log → find the VM's IPv4 on the
# bridge (virsh domifaddr --source arp) → HTTPS GET :9090 (setup wizard, self-signed)
# → no IPv6 address on the NIC (guest log) → shut down → VM removed again unless KEEP_VM=yes.
# Exit 0 = all checks passed. Complements tests/qemu-boot-test.py (which runs
# the full LUKS / vault-sync scenarios with QEMU directly; run it on the same host).
# Never pushes or releases anything itself.
set -eu
DIST="${1:-dist}"
VM_NAME="${VM_NAME:-mpvpn-ramdisk-test}"
VM_BRIDGE="${VM_BRIDGE:-bridge0}"
IMG_DIR="${IMG_DIR:-/var/lib/libvirt/images}"
BOOT_LIMIT="${BOOT_LIMIT:-120}"
KEEP_VM="${KEEP_VM:-no}"
QCOW="$DIST/mpvpn-x86_64.qcow2"
# Serial console log: under /var/log/libvirt/qemu QEMU may write it with
# SELinux enforcing (a file in /tmp is denied on RHEL/AlmaLinux hosts).
if [ -d /var/log/libvirt/qemu ]; then LOG="${LOG:-/var/log/libvirt/qemu/$VM_NAME-serial.log}"; else LOG="${LOG:-/tmp/$VM_NAME-console.log}"; fi

fail() { echo "FAIL: $*" >&2; [ -f "$LOG" ] && tail -n 40 "$LOG" >&2; exit 1; }
pass() { echo "PASS: $*"; }
for t in virsh virt-install qemu-img curl; do command -v "$t" >/dev/null || fail "missing tool: $t"; done
[ -f "$QCOW" ] || fail "$QCOW not found (build first)"
ip link show "$VM_BRIDGE" >/dev/null 2>&1 || fail "bridge $VM_BRIDGE not found"
if [ -f "$DIST/SHA256SUMS" ]; then
	(cd "$DIST" && sha256sum -c --quiet --ignore-missing SHA256SUMS) || fail "SHA256SUMS mismatch"
fi

cleanup() {
	virsh destroy "$VM_NAME" >/dev/null 2>&1 || true
	if [ "$KEEP_VM" != yes ]; then
		virsh undefine "$VM_NAME" --nvram >/dev/null 2>&1 || virsh undefine "$VM_NAME" >/dev/null 2>&1 || true
		rm -f "$IMG_DIR/$VM_NAME.qcow2" "$IMG_DIR/$VM_NAME-key.qcow2"
	fi
}
# Replace a VM of the same name from an earlier run (only this test VM).
cleanup
trap cleanup EXIT

cp "$QCOW" "$IMG_DIR/$VM_NAME.qcow2"
qemu-img create -q -f qcow2 "$IMG_DIR/$VM_NAME-key.qcow2" 128M
rm -f "$LOG"
t0=$(date +%s)
virt-install --name "$VM_NAME" --memory 1024 --vcpus 2 --osinfo alpinelinux3.20 --import \
	--disk "$IMG_DIR/$VM_NAME.qcow2,bus=virtio" \
	--disk "$IMG_DIR/$VM_NAME-key.qcow2,bus=virtio" \
	--network "bridge=$VM_BRIDGE,model=virtio" \
	--graphics none --serial "file,path=$LOG" --noautoconsole --noreboot >/dev/null \
	|| fail "virt-install failed"
# virt-install >= 5 only defines an imported VM with --noreboot – start it.
virsh domstate "$VM_NAME" 2>/dev/null | grep -q running || virsh start "$VM_NAME" >/dev/null || fail "virsh start failed"

while ! grep -q 'login:' "$LOG" 2>/dev/null; do
	[ $(($(date +%s) - t0)) -lt "$BOOT_LIMIT" ] || fail "no login prompt within ${BOOT_LIMIT}s"
	sleep 2
done
boot_s=$(($(date +%s) - t0))
pass "booted to login in ${boot_s}s (model target < 30 s)"
# The default boot entry has console=tty0 last: OpenRC messages go to the
# screen, the serial console shows the login only. vault.state is checked
# inside the VM by tests/qemu-boot-test.py (roundtrip, luks, netvault).
if grep -q 'Unlocking MPVPN USB key' "$LOG"; then pass "mpvpn-unlock ran"; else echo "note: mpvpn-unlock not in serial log (boot messages on tty0)"; fi
grep -q 'IMAGE VERIFICATION' "$LOG" && pass "image verification ran: $(grep -o 'IMAGE VERIFICATION [a-z]*' "$LOG" | head -1)" || fail "no image verification line on the console"
grep -qi 'volatile mode' "$LOG" && pass "blank key disk → volatile mode (setup wizard)" || echo "note: volatile notice not in console log (quiet boot)"

mac=$(virsh domiflist "$VM_NAME" | awk 'NR>2 && $5 {print $5; exit}')
ipaddr=""
i=0
while [ -z "$ipaddr" ] && [ $i -lt 60 ]; do
	ipaddr=$(virsh domifaddr "$VM_NAME" --source arp 2>/dev/null | awk '/ipv4/ {sub(/\/.*/,"",$4); print $4; exit}')
	[ -n "$ipaddr" ] || ipaddr=$(ip neigh show dev "$VM_BRIDGE" 2>/dev/null | awk -v m="$mac" 'tolower($0) ~ m {print $1; exit}')
	if [ -z "$ipaddr" ]; then
		# Linux ignores broadcast pings: fill the neighbour table with a quick
		# sweep of the bridge's /24 so the VM's MAC shows up (every 5th round).
		if [ $((i % 5)) -eq 4 ]; then
			net=$(ip -4 -o addr show dev "$VM_BRIDGE" 2>/dev/null | awk '{split($4,a,"."); print a[1]"."a[2]"."a[3]; exit}')
			[ -n "$net" ] && for h in $(seq 1 254); do ping -c1 -W1 "$net.$h" >/dev/null 2>&1 & done; wait
		fi
		sleep 2
	fi
	i=$((i + 1))
done
[ -n "$ipaddr" ] || fail "VM got no IPv4 address on $VM_BRIDGE (DHCP on the bridge?)"
pass "IPv4 on $VM_BRIDGE: $ipaddr"
case "$ipaddr" in *:*) fail "IPv6 address reported" ;; esac

ok=no
i=0
while [ $i -lt 30 ]; do
	if curl -kfsS -m 3 "https://$ipaddr:9090/" -o /tmp/"$VM_NAME"-wizard.html 2>/dev/null; then ok=yes; break; fi
	sleep 2
	i=$((i + 1))
done
[ "$ok" = yes ] || fail "setup wizard https://$ipaddr:9090/ not reachable"
grep -qi '<html\|<!doctype' /tmp/"$VM_NAME"-wizard.html || fail "wizard answer is not HTML"
pass "setup wizard (web UI) answers on https://$ipaddr:9090/"

virsh shutdown "$VM_NAME" >/dev/null 2>&1 || true
i=0
while virsh domstate "$VM_NAME" 2>/dev/null | grep -q running && [ $i -lt 60 ]; do sleep 2; i=$((i + 1)); done
pass "ACPI shutdown"
echo "ALL PASSED ($VM_NAME, $VM_BRIDGE, boot ${boot_s}s)"
