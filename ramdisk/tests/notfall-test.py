#!/usr/bin/env python3
"""Notfall-Tests (Fork mpvpn-full-kiro) im RAM-Disk-Image unter QEMU.

USB-Pull-Watcher, mpvpn-panic, Duress-Passphrase, Dead-Man-Switch.
Nutzt die Helfer aus qemu-boot-test.py. Jede Abweichung ist ein Fehler.
"""
import hashlib, importlib.util, os, subprocess, sys, tempfile, time, pexpect

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bt", os.path.join(here, "qemu-boot-test.py"))
bt = importlib.util.module_from_spec(spec); spec.loader.exec_module(bt)
check, run, login, spawn, PROMPT = bt.check, bt.run, bt.login, bt.spawn, bt.PROMPT

LUKS = "usb pass phrase"
DURESS = "duress words here"
FINDINGS = []

def finding(msg):
    FINDINGS.append(msg); print(f"\n[FAIL] {msg}", flush=True)

def monitor(c, cmd):
    c.send("\x01c"); c.expect(r"\(qemu\)", timeout=30)
    c.sendline(cmd); c.expect(r"\(qemu\)", timeout=30)
    c.send("\x01c")  # back to the serial console
    time.sleep(1); c.sendline("")
    c.expect(PROMPT, timeout=30)

def args_for(dist, disk, extra=""):
    return bt.qemu_base("1536") + [
        "-kernel", os.path.join(dist, "vmlinuz-mpvpn"),
        "-initrd", os.path.join(dist, "initramfs-mpvpn"),
        "-append", f"{bt.CMDLINE} mpvpn.timeout=300 {extra}".strip(),
        "-drive", f"file={disk},if=none,id=k,format=raw",
        "-device", "virtio-blk-pci,drive=k,id=key",
        "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
    ]

def main():
    dist = sys.argv[1] if len(sys.argv) > 1 else "dist-dev"
    work = tempfile.mkdtemp()
    log = open(os.path.join(work, "notfall.log"), "w")
    disk = os.path.join(work, "luks.img")
    subprocess.run(["truncate", "-s", "128M", disk], check=True)

    # ---- Boot 1: Schlüssel anlegen, Watcher, USB ziehen -------------------
    c = spawn(args_for(dist, disk), log); login(c)
    rc, out = run(c, "rc-update show | grep -E 'usbwatch|crond'")
    print("\nrunlevels:", out)
    if "mpvpn-usbwatch" not in out:
        finding("mpvpn-usbwatch ist in keinem Runlevel – der USB-Pull-Schutz startet nie von selbst")
    check(c, "rc-service mpvpn-usbwatch status", "started")  # unbewaffnet: sauber gestartet, nicht 'failed'
    check(c, "rc-update show default | grep -q mpvpn-fingerprint")
    check(c, "grep -q '/etc/mpvpn/dhcp/' /etc/network/interfaces")
    # a duress hash in the boot settings survives the shell (it contains a "$")
    check(c, "printf \"DURESS_HASH='a1\\$9f'\\n\" >> /etc/conf.d/mpvpn-ramdisk; . /usr/local/lib/mpvpn/common.sh; load_settings; [ \"$DURESS_HASH\" = 'a1$9f' ]")
    check(c, "sed -i '/^DURESS_HASH=/d' /etc/conf.d/mpvpn-ramdisk")
    check(c, "grep -q periodic/15min /etc/crontabs/root")
    c.sendline("mpvpn-usb-init /dev/vda"); c.expect("type 'YES' to confirm"); c.sendline("YES")
    c.expect("Disk passphrase: ", timeout=120); c.sendline(LUKS)
    c.expect("Repeat: ", timeout=60); c.sendline(LUKS)
    c.expect("USB key ready", timeout=900); c.expect(PROMPT)
    c.sendline("mpvpn-vault-sync")
    c.expect("New vault master passphrase: ", timeout=120); c.sendline(bt.PASS)
    c.expect("Repeat passphrase: "); c.sendline(bt.PASS)
    c.expect("Passphrase for encrypted vault disk", timeout=600); c.sendline(LUKS)
    c.expect("saved to", timeout=600); c.expect(PROMPT)
    rc, out = run(c, "ls /run/mpvpn"); print("\n/run/mpvpn vorher:", out)
    check(c, "printf 'PANIC_ON_USB_PULL=\"yes\"\\nPANIC_POWEROFF=\"no\"\\n' >> /etc/conf.d/mpvpn-ramdisk")
    check(c, "echo geheim > /etc/mpvpn/secret-test; mkdir -p /dev/shm/mpvpn; echo db > /dev/shm/mpvpn/test.db")
    check(c, "rc-service mpvpn-usbwatch restart; sleep 2; pgrep -f /usr/local/bin/mpvpn-usbwatch")
    monitor(c, "device_del key")
    time.sleep(6)
    rc, out = run(c, "ls /run/mpvpn; cat /run/mpvpn/vault.state; cat /run/mpvpn/persist-status")
    print("\n/run/mpvpn nach USB-Pull:", out)
    for f in ("vault.pass", "usb.pass", "master.key"):
        if f in out.split():
            raise AssertionError(f"FAIL: {f} nach USB-Pull nicht gelöscht")
    check(c, "cat /run/mpvpn/vault.state", "status=wiped")
    check(c, "test ! -e /dev/mapper/mpvpn_vault")
    check(c, "grep -c 'EMERGENCY' /var/log/messages || dmesg | grep -c EMERGENCY")
    check(c, "test ! -e /etc/mpvpn/secret-test && test ! -e /dev/shm/mpvpn/test.db")
    rc, out = run(c, "pidof mpvpn-pro")
    if rc == 0:
        finding("Nach Panic ohne Poweroff läuft mpvpn-pro weiter (entschlüsselte Konfiguration im Prozessspeicher)")
    bt.poweroff(c)

    # ---- Boot 2: Duress-Passphrase + Dead-Man ----------------------------
    salt = "a1b2c3d4e5f60718"
    dh = salt + "$" + hashlib.sha256((salt + DURESS).encode()).hexdigest()
    c = spawn(args_for(dist, disk, f"mpvpn.duress_hash={dh} mpvpn.panic_poweroff=no"), log)
    c.expect("Passphrase for encrypted vault disk", timeout=bt.BOOT_TIMEOUT)
    c.sendline(DURESS)
    i = c.expect(["EMERGENCY", "MPVPN master passphrase: ", "login: "], timeout=300)
    if i == 0:
        finding("Duress-Passphrase verrät sich auf der Konsole (EMERGENCY)")
        c.expect("login: ", timeout=300)
    elif i == 1:
        raise AssertionError("FAIL: Duress-Passphrase hat den Tresor geöffnet")
    c.sendline("root"); c.expect(PROMPT, timeout=60); run(c, "stty cols 200")
    rc, out = run(c, "cat /run/mpvpn/vault.state")
    print("\nvault.state nach Duress:", out)
    if "status=fresh" not in out or "device=" in out:
        finding("Nach Duress sieht das System nicht aus wie ohne Schlüssel: " + out.replace("\r", "").replace("\n", " "))
    check(c, "cat /run/mpvpn/persist-reason", "no USB key")
    check(c, "grep -c 'duress\\|EMERGENCY' /var/log/messages | grep -qx 0")
    check(c, "cat /run/mpvpn/persist-status", "volatile")
    check(c, "test ! -e /run/mpvpn/vault.pass && test ! -e /run/mpvpn/usb.pass")
    check(c, "test ! -e /dev/mapper/mpvpn_vault && ! test -e /etc/mpvpn/test-marker")
    rc, out = run(c, "cat /etc/conf.d/mpvpn-ramdisk | grep -c DURESS_HASH=\\\"[0-9a-f]")
    # Dead-Man: seed, Check-in über UI-Datei, dann abgelaufen -> Notfall
    D = "/etc/periodic/15min/mpvpn-deadman"
    # config value (written by mpvpn-pro) arms it as well
    check(c, "echo 2 > /etc/mpvpn/deadman.days")
    check(c, f"rm -f /run/mpvpn/deadman.lastseen; {D}; test -s /run/mpvpn/deadman.lastseen")
    check(c, "echo $(( $(date +%s) - 200000 )) > /run/mpvpn/deadman.lastseen; touch -d @$(( $(date +%s) - 199000 )) /run/mpvpn/deadman.lastseen; sleep 1; date +%s > /etc/mpvpn/deadman.lastseen")
    check(c, f"{D}; test $(( $(date +%s) - $(cat /run/mpvpn/deadman.lastseen) )) -lt 60")  # UI-Check-in zählt
    check(c, "echo 1 > /run/mpvpn/vault.pass; echo $(( $(date +%s) - 200000 )) > /run/mpvpn/deadman.lastseen; touch /run/mpvpn/deadman.lastseen")
    rc, out = run(c, f"{D}; ls /run/mpvpn")
    print("\nnach Dead-Man:", out)
    if "vault.pass" in out.split():
        raise AssertionError("FAIL: Dead-Man-Switch hat nicht ausgelöst")
    print("\n[PASS] Dead-Man-Switch löst nach Ablauf aus")
    bt.poweroff(c)

    # ---- Boot 3: echte Passphrase bei gesetztem Duress-Hash entsperrt normal,
    #      dann mpvpn-panic mit Poweroff -----------------------------------
    c = spawn(args_for(dist, disk, f"mpvpn.duress_hash={dh}"), log)
    c.expect("Passphrase for encrypted vault disk", timeout=bt.BOOT_TIMEOUT); c.sendline(LUKS)
    c.expect("MPVPN master passphrase: ", timeout=600); c.sendline(bt.PASS)
    login(c)
    check(c, "cat /run/mpvpn/vault.state", "status=imported")
    c.sendline("mpvpn-panic --reason test")
    c.expect(pexpect.EOF, timeout=180)
    print("\n[PASS] mpvpn-panic schaltet das System aus")

    if FINDINGS:
        print("\n==== FEHLER ====")
        for f in FINDINGS: print(" -", f)
        sys.exit(1)
    print("==== notfall: alle Tests bestanden ====")

if __name__ == "__main__":
    main()
