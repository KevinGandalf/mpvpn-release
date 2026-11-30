#!/usr/bin/env python3
"""Boot tests for the MPVPN ramdisk images in QEMU (uses KVM when available).

  tests/qemu-boot-test.py [--dist dist] [scenario ...]

Scenarios (default: all):
  roundtrip  direct kernel boot (KVM style) with a legacy plain vault disk
             (LABEL=MPVPN_VAULT): stateless checks (tmpfs root + /var/log, no
             swap, IPv6 off, no apk cache) -> setup wizard answers ->
             mpvpn-vault-sync -> key closed -> reboot -> state restored after the
             passphrase on the console, .prev kept, shutdown/ACPI sync
  luks       blank disk -> mpvpn-usb-init (GPT partition + LUKS2, LABEL=MPVPN-KEY)
             -> mpvpn-vault-sync -> reboot -> mpvpn-unlock: LUKS + master
             passphrase -> state restored, USB key closed (no /dev/mapper entry)
             -> change + vault-sync -> config files + .prev on the key ->
             3x wrong LUKS passphrase -> volatile mode, nothing overwritten
  netvault   vault downloaded via mpvpn.vault=URL (PXE mode), restored; no USB
             key -> vault-sync refuses, persist-status volatile
  iso-prompt ISO default entry + vault disk: passphrase prompt on serial console
  iso-bios   ISO via legacy BIOS (CD-ROM), reaches login
  usb-bios   ISO as a USB stick image (dd), reaches login
  iso-uefi   ISO via UEFI (OVMF), reaches login
  qcow2      mpvpn-x86_64.qcow2 as KVM virtio disk, reaches login
  pxe        iPXE over HTTP (mpvpn.ipxe), reaches login
  verify     boot-medium check (mpvpn-verify): USB stick image -> status ok
             (signed release) or unsigned (no key), login hint; ISO with a
             modified grub.cfg -> status failed, the USB key (vault disk) is
             NOT unlocked, vault-sync refuses; direct kernel boot -> unverifiable

Requires: qemu-system-x86_64, python3-pexpect, mkfs.ext4, OVMF (for iso-uefi); go or MPVPN_VAULT_BIN (prebuilt mpvpn-vault) for netvault/iso-prompt.
"""
import argparse
import functools
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import pexpect

# MPVPN_TEST_NO_KVM=1 forces TCG (e.g. nested hosts where /dev/kvm exists but hangs)
KVM = os.access("/dev/kvm", os.W_OK) and os.environ.get("MPVPN_TEST_NO_KVM", "") != "1"
BOOT_TIMEOUT = 300 if KVM else 900
PASS = "correct horse battery staple"  # contains spaces on purpose
PROMPT = r"[\w-]+:~# "
CMDLINE = "ipv6.disable=1 console=ttyS0,115200"


def vault_tool(work):
    """mpvpn-vault for the vault tests: MPVPN_VAULT_BIN (a prebuilt binary,
    e.g. on a KVM host without Go) or built from ./cmd/vault."""
    pre = os.environ.get("MPVPN_VAULT_BIN")
    if pre:
        return os.path.abspath(pre)
    vault_bin = os.path.join(work, "mpvpn-vault")
    subprocess.run(["go", "build", "-o", vault_bin, "./cmd/vault"], check=True,
                   cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return vault_bin


def qemu_base(mem="1024"):
    args = ["qemu-system-x86_64", "-m", mem, "-smp", "2", "-nographic", "-no-reboot"]
    if KVM:
        args += ["-enable-kvm", "-cpu", "host"]
    return args


def spawn(args, log):
    print("+", " ".join(args), flush=True)
    child = pexpect.spawn(args[0], args[1:], encoding="utf-8", codec_errors="replace", timeout=BOOT_TIMEOUT)
    child.logfile_read = log
    return child


def login(child):
    child.expect("login: ", timeout=BOOT_TIMEOUT)
    child.sendline("root")
    child.expect(PROMPT, timeout=60)
    run(child, "stty cols 200")


def run(child, cmd, timeout=120):
    marker = "__RC__"
    child.sendline(f"{cmd}; echo {marker}$?")
    child.expect(marker + r"(\d+)", timeout=timeout)
    rc = int(child.match.group(1))
    out = child.before
    child.expect(PROMPT, timeout=30)
    # drop the echoed command line
    out = out.split("\n", 1)[1] if "\n" in out else ""
    return rc, out.strip()


def check(child, cmd, want_in=None, timeout=120):
    rc, out = run(child, cmd, timeout)
    ok = rc == 0 and (want_in is None or want_in in out)
    print(f"\n[{'PASS' if ok else 'FAIL'}] {cmd} -> rc={rc} {out[-300:]!r}", flush=True)
    if not ok:
        raise AssertionError(f"{cmd}: rc={rc} out={out!r}")
    return out


def poweroff(child):
    child.sendline("poweroff")
    child.expect(pexpect.EOF, timeout=180)


def acpi_powerdown(child):
    """Like `virsh shutdown`: ACPI power button via the QEMU monitor."""
    child.send("\x01c")
    child.expect(r"\(qemu\)", timeout=30)
    child.sendline("system_powerdown")
    child.expect(pexpect.EOF, timeout=240)


def key_closed(child):
    """The USB key must not stay mapped or mounted after boot / vault-sync."""
    check(child, "test ! -e /dev/mapper/mpvpn_vault && ! mountpoint -q /mnt/mpvpn && ! lsblk -rno TYPE | grep -q crypt")


def on_key(child, cmd, want_in=None):
    """Run cmd with the USB key mounted for a moment (mpvpn-usb-mount/umount)."""
    out = check(child, f"mpvpn-usb-mount >/dev/null && {{ {cmd}; }}; rc=$?; mpvpn-usb-umount >/dev/null; (exit $rc)", want_in)
    key_closed(child)
    return out


def make_vault_disk(path):
    tree = tempfile.mkdtemp()
    os.makedirs(os.path.join(tree, "vault"), mode=0o700)
    subprocess.run(["truncate", "-s", "64M", path], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "MPVPN_VAULT", "-d", tree, path], check=True)
    shutil.rmtree(tree)


def scenario_roundtrip(dist, work, log):
    disk = os.path.join(work, "vault.img")
    make_vault_disk(disk)
    args = qemu_base() + [
        "-kernel", os.path.join(dist, "vmlinuz-mpvpn"),
        "-initrd", os.path.join(dist, "initramfs-mpvpn"),
        "-append", f"{CMDLINE} mpvpn.timeout=300",
        "-drive", f"file={disk},if=virtio,format=raw",
        "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
    ]
    # Boot 1: no vault yet
    c = spawn(args, log)
    login(c)
    check(c, "cat /etc/mpvpn-ramdisk-release", "IMAGE_VERSION=")
    # stateless: root and logs in RAM, no swap, IPv6 off, no apk cache
    check(c, "awk '$2==\"/\"{print $3}' /proc/mounts", "rootfs")
    check(c, "awk '$2==\"/var/log\"{print $3}' /proc/mounts", "tmpfs")
    check(c, "test $(cat /proc/swaps 2>/dev/null | wc -l) -le 1 && ! grep -v '^#' /etc/fstab | grep -qw swap")
    check(c, "test -z \"$(ip -6 addr 2>/dev/null)\" && grep -q ipv6.disable=1 /proc/cmdline")
    check(c, "test -f /etc/sysctl.d/90-mpvpn-disable-ipv6.conf")
    check(c, "test ! -e /var/cache/apk && test ! -e /etc/apk/cache")
    check(c, "cat /run/mpvpn/vault.state", "status=fresh")
    check(c, "cat /run/mpvpn/persist-status", "persistent")
    key_closed(c)
    check(c, "ip -4 addr show eth0", "inet ")
    # VLANs (docs/vlan.md): 802.1Q works on the image
    check(c, "ip link add link eth0 name eth0.4093 type vlan id 4093 && grep -q 'eth0.4093.*4093' /proc/net/vlan/config && ip link del eth0.4093 && echo vlan-ok", "vlan-ok")
    check(c, "/usr/local/bin/mpvpn-pro -version", "mpvpn-pro")
    check(c, "for i in $(seq 30); do curl -ksf -m 3 -o /tmp/w https://$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1):9090/ && break; sleep 2; done; head -c 300 /tmp/w", "<")
    check(c, "echo hello > /etc/mpvpn/test-marker && echo gw-test > /etc/hostname")
    c.sendline("mpvpn-vault-sync")
    c.expect("New vault master passphrase: ")
    c.sendline(PASS)
    c.expect("Repeat passphrase: ")
    c.sendline(PASS)
    c.expect("saved to (\\S+)", timeout=180)
    c.expect(PROMPT)
    key_closed(c)
    on_key(c, "ls -l /mnt/mpvpn/vault/", "state.vault")
    check(c, "mpvpn-vault-sync", "unchanged")
    check(c, "echo changed > /etc/mpvpn/test-marker2")
    poweroff(c)  # shutdown save must pick up test-marker2

    # Boot 2: passphrase prompt on the console, state restored
    c = spawn(args, log)
    c.expect("MPVPN master passphrase: ", timeout=BOOT_TIMEOUT)
    c.sendline("wrong passphrase")
    c.expect("MPVPN master passphrase: ", timeout=180)
    c.sendline(PASS)
    login(c)
    check(c, "cat /run/mpvpn/vault.state", "status=imported")
    check(c, "cat /etc/mpvpn/test-marker", "hello")
    check(c, "cat /etc/mpvpn/test-marker2", "changed")
    check(c, "hostname", "gw-test")
    check(c, "stat -c %a /etc/mpvpn/test-marker", "600")
    check(c, "rc-service mpvpn status", "started")
    key_closed(c)
    check(c, "cat /run/mpvpn/persist-status", "persistent")
    on_key(c, "ls /mnt/mpvpn/vault/", "state.vault.prev")
    on_key(c, "ls /mnt/mpvpn/vault/", "state.vault.bak")
    check(c, "echo acpi > /etc/mpvpn/test-marker3")
    acpi_powerdown(c)  # ACPI shutdown (virsh shutdown) must save as well

    c = spawn(args, log)
    c.expect("MPVPN master passphrase: ", timeout=BOOT_TIMEOUT)
    c.sendline(PASS)
    login(c)
    check(c, "cat /etc/mpvpn/test-marker3", "acpi")
    poweroff(c)


def scenario_luks(dist, work, log):
    disk = os.path.join(work, "luks.img")
    subprocess.run(["truncate", "-s", "128M", disk], check=True)  # blank disk, prepared in the VM
    luks = "usb pass phrase"
    args = qemu_base("1536") + [
        "-kernel", os.path.join(dist, "vmlinuz-mpvpn"),
        "-initrd", os.path.join(dist, "initramfs-mpvpn"),
        "-append", f"{CMDLINE} mpvpn.timeout=300",
        "-drive", f"file={disk},if=virtio,format=raw",
        "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
    ]
    c = spawn(args, log)
    login(c)
    check(c, "cat /run/mpvpn/vault.state", "status=fresh")
    check(c, "cat /run/mpvpn/persist-status", "volatile")
    c.sendline("mpvpn-usb-init /dev/vda")
    c.expect("type 'YES' to confirm")
    c.sendline("YES")
    c.expect("Disk passphrase: ", timeout=120)
    c.sendline(luks)
    c.expect("Repeat: ", timeout=60)
    c.sendline(luks)
    c.expect("USB key ready", timeout=900)
    c.expect(PROMPT)
    check(c, "blkid /dev/vda1", "MPVPN-KEY")
    check(c, "blkid /dev/vda1", "crypto_LUKS")
    key_closed(c)
    check(c, "echo luks-ok > /etc/mpvpn/test-marker && echo env-v1 > /etc/mpvpn/vault.env")
    c.sendline("mpvpn-vault-sync")
    c.expect("New vault master passphrase: ", timeout=120)
    c.sendline(PASS)
    c.expect("Repeat passphrase: ")
    c.sendline(PASS)
    c.expect("Passphrase for encrypted vault disk", timeout=600)
    c.sendline(luks)
    c.expect("saved to", timeout=600)
    c.expect(PROMPT)
    key_closed(c)
    check(c, "cat /run/mpvpn/persist-status", "persistent")
    poweroff(c)

    # Boot 2: mpvpn-unlock opens the key, copies to /run, closes it
    c = spawn(args, log)
    c.expect("Passphrase for encrypted vault disk", timeout=BOOT_TIMEOUT)
    c.sendline(luks)
    c.expect("MPVPN master passphrase: ", timeout=600)
    c.sendline(PASS)
    login(c)
    check(c, "cat /run/mpvpn/vault.state", "status=imported")
    check(c, "cat /etc/mpvpn/test-marker", "luks-ok")
    check(c, "cat /etc/mpvpn/vault.env", "env-v1")
    check(c, "stat -c %a /run/mpvpn", "700")
    key_closed(c)
    check(c, "cat /run/mpvpn/persist-status", "persistent")
    # change -> vault-sync (key reopened with the passphrase remembered in RAM)
    check(c, "echo env-v2 > /etc/mpvpn/vault.env")
    check(c, "mpvpn-vault-sync", "saved to", timeout=600)
    key_closed(c)
    on_key(c, "cat /mnt/mpvpn/vault.env", "env-v2")
    on_key(c, "cat /mnt/mpvpn/vault.env.prev", "env-v1")
    on_key(c, "ls /mnt/mpvpn/", "state.vault.prev")
    on_key(c, "test -d /mnt/mpvpn/backup && ! ls /mnt/mpvpn/ | grep -q '\\.tmp$'")
    poweroff(c)

    # Boot 3: wrong LUKS passphrase 3x -> volatile mode, no hang, nothing written
    c = spawn(args, log)
    for _ in range(3):
        c.expect("Passphrase for encrypted vault disk", timeout=BOOT_TIMEOUT)
        c.sendline("wrong")
    login(c)
    check(c, "cat /run/mpvpn/vault.state", "status=locked")
    check(c, "cat /run/mpvpn/persist-status", "volatile")
    key_closed(c)
    rc, out = run(c, "mpvpn-vault-sync </dev/null")
    print(f"\n[{'PASS' if rc != 0 else 'FAIL'}] vault-sync after failed unlock refuses -> {out[-120:]!r}")
    assert rc != 0
    poweroff(c)


def scenario_netvault(dist, work, log):
    """Vault fetched over HTTP (PXE style, mpvpn.vault=URL), passphrase on console."""
    root = os.path.join(work, "netroot")
    os.makedirs(os.path.join(root, "etc/mpvpn"), exist_ok=True)
    with open(os.path.join(root, "etc/mpvpn/test-marker"), "w") as f:
        f.write("from-network\n")
    srvdir = os.path.join(work, "srv")
    os.makedirs(srvdir, exist_ok=True)
    vault_bin = vault_tool(work)
    subprocess.run([vault_bin, "export", "-o", os.path.join(srvdir, "state.vault"), "--root", root],
                   check=True, env={**os.environ, "MPVPN_MASTER_KEY": PASS})
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=srvdir)
    handler.log_message = lambda *x: None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        c = spawn(qemu_base() + [
            "-kernel", os.path.join(dist, "vmlinuz-mpvpn"),
            "-initrd", os.path.join(dist, "initramfs-mpvpn"),
            "-append", f"{CMDLINE} mpvpn.vault=http://10.0.2.2:{port}/state.vault",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0"], log)
        c.expect("MPVPN master passphrase: ", timeout=BOOT_TIMEOUT)
        c.sendline(PASS)
        login(c)
        check(c, "cat /run/mpvpn/vault.state", "status=imported")
        check(c, "cat /etc/mpvpn/test-marker", "from-network")
        check(c, "ip -4 addr show eth0", "inet ")
        rc, out = run(c, "mpvpn-save")  # old name of mpvpn-vault-sync
        print(f"\n[{'PASS' if rc != 0 else 'FAIL'}] mpvpn-save without USB key refuses -> {out[-120:]!r}")
        assert rc != 0
        check(c, "cat /run/mpvpn/persist-status", "volatile")
        check(c, "test -f /run/mpvpn/volatile")
        poweroff(c)
    finally:
        srv.shutdown()


def scenario_iso_prompt(dist, work, log):
    """ISO default boot entry (screen + serial) with an existing vault disk:
    the passphrase prompt must appear on the serial console too."""
    root = os.path.join(work, "isoroot")
    os.makedirs(os.path.join(root, "etc/mpvpn"), exist_ok=True)
    with open(os.path.join(root, "etc/mpvpn/test-marker"), "w") as f:
        f.write("iso-ok\n")
    tree = os.path.join(work, "isotree")
    os.makedirs(os.path.join(tree, "vault"), exist_ok=True)
    vault_bin = vault_tool(work)
    subprocess.run([vault_bin, "export", "-o", os.path.join(tree, "vault/state.vault"), "--root", root],
                   check=True, env={**os.environ, "MPVPN_MASTER_KEY": PASS})
    disk = os.path.join(work, "isovault.img")
    subprocess.run(["truncate", "-s", "64M", disk], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "MPVPN_VAULT", "-d", tree, disk], check=True)
    c = spawn(qemu_base() + ["-cdrom", os.path.join(dist, "mpvpn-x86_64.iso"), "-boot", "d",
                             "-drive", f"file={disk},if=virtio,format=raw"], log)
    c.expect("MPVPN master passphrase: ", timeout=BOOT_TIMEOUT)
    c.sendline(PASS)
    login(c)
    check(c, "cat /run/mpvpn/vault.state", "status=imported")
    check(c, "cat /etc/mpvpn/test-marker", "iso-ok")
    poweroff(c)


def scenario_verify(dist, work, log):
    iso = os.path.join(dist, "mpvpn-x86_64.iso")
    signed = os.path.exists(os.path.join(dist, "BOOTSUMS.sig"))
    want = "status=ok" if signed else "status=unsigned"
    # 1. original image as USB stick
    usb = os.path.join(work, "verify-usb.img")
    shutil.copy(iso, usb)
    subprocess.run(["truncate", "-s", "512M", usb], check=True)
    c = spawn(qemu_base() + ["-drive", f"file={usb},format=raw,if=none,id=stick",
                             "-device", "qemu-xhci", "-device", "usb-storage,drive=stick,bootindex=0"], log)
    login(c)
    run(c, "cat /proc/cmdline; ls -l /dev/sd* /dev/sr* 2>&1; blkid; for d in /dev/sd*; do blkid -p $d; done; lsmod | grep -i -e usb -e iso")
    check(c, "cat /run/mpvpn/image-verify", want)
    check(c, "cat /run/mpvpn/image-verify", "device=/dev/sd")
    check(c, "test ! -e /run/mpvpn/image-untrusted")
    check(c, "sh -l -c true 2>&1 | grep 'Image:'", "VERIFIED" if signed else "UNSIGNED")
    check(c, "! mountpoint -q /mnt/mpvpn-boot")
    poweroff(c)

    # 2. modified grub.cfg on an otherwise original ISO + a vault disk
    # patch grub.cfg in place (same length, ISO9660 stores files contiguously)
    bad = os.path.join(work, "tampered.iso")
    with open(iso, "rb") as f:
        data = bytearray(f.read())
    n = data.count(b"set timeout=5")
    if n != 1:
        raise AssertionError(f"grub.cfg marker found {n} times in the ISO")
    i = data.index(b"set timeout=5")
    data[i:i + 13] = b"set timeout=1"
    with open(bad, "wb") as f:
        f.write(data)
    del data
    disk = os.path.join(work, "verify-vault.img")
    make_vault_disk(disk)
    c = spawn(qemu_base() + ["-cdrom", bad, "-boot", "d", "-drive", f"file={disk},if=virtio,format=raw"], log)
    c.expect("IMAGE VERIFICATION failed", timeout=BOOT_TIMEOUT)
    login(c)
    check(c, "cat /run/mpvpn/image-verify", "status=failed")
    check(c, "cat /run/mpvpn/image-verify", "boot/grub/grub.cfg")
    check(c, "cat /run/mpvpn/image-untrusted", "grub.cfg")
    check(c, "cat /run/mpvpn/vault.state", "status=untrusted")
    check(c, "cat /run/mpvpn/persist-status", "volatile")
    check(c, "test ! -e /run/mpvpn/state.vault")
    rc, out = run(c, "mpvpn-vault-sync </dev/null")
    print(f"[{'PASS' if rc != 0 else 'FAIL'}] vault-sync refuses on an untrusted image (rc {rc})")
    if rc == 0:
        raise AssertionError("vault-sync wrote from an untrusted image")
    check(c, "sh -l -c true 2>&1 | grep 'Image:'", "NOT TRUSTED")
    poweroff(c)

    # 3. direct kernel boot: nothing to verify, no waiting
    c = spawn(qemu_base() + ["-kernel", os.path.join(dist, "vmlinuz-mpvpn"), "-initrd", os.path.join(dist, "initramfs-mpvpn"),
                             "-append", CMDLINE], log)
    login(c)
    check(c, "cat /run/mpvpn/image-verify", "status=unverifiable")
    check(c, "test ! -e /run/mpvpn/image-untrusted")
    poweroff(c)


def scenario_login(args, log):
    c = spawn(args, log)
    login(c)
    check(c, "cat /etc/mpvpn-ramdisk-release", "IMAGE_VERSION=")
    check(c, "cat /run/mpvpn/vault.state", "status=fresh")
    check(c, "mpvpn-persist-status; true", "volatile")
    check(c, "test -z \"$(ip -6 addr 2>/dev/null)\"")
    check(c, "rc-service mpvpn status", "started")
    poweroff(c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", default="dist")
    ap.add_argument("scenarios", nargs="*")
    a = ap.parse_args()
    dist = os.path.abspath(a.dist)
    iso = os.path.join(dist, "mpvpn-x86_64.iso")
    scen = a.scenarios or ["roundtrip", "luks", "netvault", "iso-prompt", "iso-bios", "usb-bios", "iso-uefi", "qcow2", "pxe", "verify"]
    print(f"KVM: {KVM}, boot timeout {BOOT_TIMEOUT}s", flush=True)
    work = tempfile.mkdtemp(prefix="mpvpn-qemu-")
    log = open(os.path.join(work, "console.log"), "w")
    results = {}
    for s in scen:
        print(f"\n===== {s} =====", flush=True)
        t0 = time.time()
        try:
            if s == "roundtrip":
                scenario_roundtrip(dist, work, log)
            elif s == "verify":
                scenario_verify(dist, work, log)
            elif s == "iso-prompt":
                scenario_iso_prompt(dist, work, log)
            elif s == "netvault":
                scenario_netvault(dist, work, log)
            elif s == "luks":
                scenario_luks(dist, work, log)
            elif s == "iso-bios":
                scenario_login(qemu_base() + ["-cdrom", iso, "-boot", "d"], log)
            elif s == "usb-bios":
                usb = os.path.join(work, "usb.img")
                shutil.copy(iso, usb)
                subprocess.run(["truncate", "-s", "512M", usb], check=True)
                scenario_login(qemu_base() + ["-drive", f"file={usb},format=raw,if=none,id=stick",
                                              "-device", "qemu-xhci", "-device", "usb-storage,drive=stick,bootindex=0"], log)
            elif s == "iso-uefi":
                vars_ = os.path.join(work, "OVMF_VARS.fd")
                shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", vars_)
                scenario_login(qemu_base() + [
                    "-machine", "q35",
                    "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                    "-drive", f"if=pflash,format=raw,file={vars_}",
                    "-cdrom", iso, "-boot", "d"], log)
            elif s == "qcow2":
                scenario_login(qemu_base() + [
                    "-drive", f"file={os.path.join(dist, 'mpvpn-x86_64.qcow2')},if=virtio,format=qcow2,snapshot=on",
                    "-boot", "c"], log)
            elif s == "pxe":
                handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=dist)
                handler.log_message = lambda *x: None
                srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                port = srv.server_address[1]
                try:
                    scenario_login(qemu_base() + [
                        "-netdev", f"user,id=n0,bootfile=http://10.0.2.2:{port}/mpvpn.ipxe",
                        "-device", "virtio-net-pci,netdev=n0", "-boot", "n"], log)
                finally:
                    srv.shutdown()
            else:
                raise SystemExit(f"unknown scenario {s}")
            results[s] = f"PASS ({time.time() - t0:.0f}s)"
        except Exception as e:  # noqa: BLE001
            results[s] = f"FAIL: {e}"
    log.close()
    print("\n===== results =====")
    for s, r in results.items():
        print(f"{s:10} {r}")
    print(f"console log: {os.path.join(work, 'console.log')}")
    sys.exit(0 if all(r.startswith("PASS") for r in results.values()) else 1)


if __name__ == "__main__":
    main()
