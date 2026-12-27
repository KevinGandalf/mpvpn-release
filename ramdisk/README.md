# MPVPN Ramdisk – stateless, encrypted Alpine system

A bootable Alpine Linux image that runs [MPVPN](https://github.com/KevinGandalf/mpvpn-release)
**entirely from RAM**. Nothing is written to any disk. The only persistent thing is an
encrypted **USB key** (LUKS2, label `MPVPN-KEY`) with the configuration – opened only for a
few seconds at boot and during `mpvpn-vault-sync`, closed the rest of the time. Alternatively a
KVM disk or a web server holds the encrypted vault.

One build produces every boot medium:

| File | Use |
|---|---|
| `mpvpn-x86_64.iso` | hybrid ISO: CD/DVD, `dd` to a **USB stick**, **KVM**/QEMU/Proxmox/libvirt – BIOS **and** UEFI |
| `mpvpn-x86_64.qcow2` | the same system as **KVM disk image** (`virt-install --import`) |
| `vmlinuz-mpvpn` + `initramfs-mpvpn` | **PXE**/iPXE network boot, KVM direct kernel boot |
| `mpvpn.ipxe` | iPXE script for the two files above |
| `packages.txt` | every Alpine package in the image with its version |
| `SHA256SUMS`, `SHA256SUMS.sig`, `build-info.txt` | checksums, Ed25519 signature, versions (Alpine, kernel, mpvpn-full commit) |

The initramfs **is** the root filesystem (tmpfs) and contains every kernel module, so PXE needs
no separate `modloop`. Once booted, the boot medium can be removed.

Stateless by design (ramdisk model): root and `/var/log` (64 MB) are tmpfs, there is **no
swap** (no swap entry, no swap tools), IPv6 is off twice (kernel `ipv6.disable=1` plus
`/etc/sysctl.d/90-mpvpn-disable-ipv6.conf` from mpvpn-full), no apk cache and no SSH in the
image (optional: `--with-ssh`).

## Always-current images

The image is built from this repository by the workflow `ramdisk-images`
(`.github/workflows/ramdisk.yml`) and published as a release of
[KevinGandalf/mpvpn-release](https://github.com/KevinGandalf/mpvpn-release/releases).
MPVPN is open source (GPL-3.0): every feature – admin UI, OpenVPN, IPsec, persistence on
the LUKS key, obfuscation, rotation – is included, there is no license check.

**Download:**

```
https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/mpvpn-x86_64.iso
https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/mpvpn-x86_64.qcow2
https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/vmlinuz-mpvpn
https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/initramfs-mpvpn
https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/mpvpn.ipxe
https://github.com/KevinGandalf/mpvpn-release/releases/latest/download/SHA256SUMS(.sig)
```

| Trigger | What happens |
|---|---|
| push to `main` | build, boot tests, release |
| weekly, Mon 04:41 UTC | build, boot tests, release |
| daily 04:41 UTC (`mpvpn-release` only) | the same, if Alpine has a newer release or package than the latest image (`packages.txt`) |
| manual (*Run workflow*) | build, boot tests, release |

Every run boot-tests ISO BIOS/UEFI, USB, qcow2 and iPXE, `verify` (signed boot files),
persistence (LUKS key + vault-sync, network vault, roundtrip, ISO prompt) and the emergency
tests. Nothing is published unless all pass. With the secrets `MPVPN_SIGNING_KEY` and
`MPVPN_SIGNING_CERT` the release is signed; without them it is published unsigned (boxes then
do not install it automatically).

Verify a download:

```sh
sha256sum -c SHA256SUMS
go run ./cmd/relsign verify -in SHA256SUMS -sig SHA256SUMS.sig   # in a checkout; release key built into mpvpn-pro
```

Obfuscation is built in (`-tags obfs`). Step-by-step installation (USB stick, ISO, KVM, PXE,
first setup, LUKS key): `docs/anleitung/installation.md`.

## Boot flow

```
GRUB / iPXE / KVM -kernel ──► kernel (ipv6.disable=1) + initramfs (whole Alpine system) ──► tmpfs root
  mpvpn-unlock   find the key: mpvpn.vault_dev= │ LABEL=MPVPN-KEY │ legacy LABEL=MPVPN_VAULT │ KVM /dev/vdb
                 (waits up to mpvpn.wait=10 s for USB) ─► unlock LUKS (console prompt │ keyfile)
                 ─► copy config.vault, vault.env, master.key, state.vault to /run/mpvpn (tmpfs, 0700)
                 ─► umount + cryptsetup close: the key is NOT mapped while MPVPN runs
                 no key / not unlocked → volatile mode (setup wizard), nothing is ever written
  mpvpn-import   PXE: download mpvpn.vault=URL │ decrypt state.vault (master passphrase prompt)
                 restore /etc/mpvpn, /var/lib/mpvpn, /etc/network/interfaces, hostname, root password;
                 config.vault / vault.env / master.key → /etc/mpvpn
  mpvpn-firewall MPVPN kill switch / IPv6 drop (from mpvpn-full) before the network comes up
  mpvpn-netcfg   no network config restored → DHCP on every NIC
  networking ─► mpvpn   (no config yet → MPVPN setup wizard on https://<ip>:9090)
  every 15 min   mpvpn-vault-sync if something changed (key opened only then, for a moment)
  shutdown       mpvpn stops ─► mpvpn-export runs mpvpn-vault-sync ─► key closed
```

**Persistent / volatile:** `/run/mpvpn/persist-status` contains `persistent` (changes reach
the USB key) or `volatile` (changes stay in RAM and are lost on reboot), with the reason in
`/run/mpvpn/persist-reason` and a marker file `/run/mpvpn/volatile`. Written by
`mpvpn-unlock` and `mpvpn-vault-sync`; shown at login, by `mpvpn-persist-status`
(`--long`, `--json`) and as the "persistent / flüchtig" badge on the admin UI dashboard.

Passphrase prompts appear on **every console at once** (monitor + keyboard and serial /
`virsh console`); the first answer wins. After `mpvpn.timeout` seconds (default 120) without an
answer the system boots unconfigured.

**Safety:** if a vault exists but was not decrypted (wrong passphrase 3×, timeout, download
failed), the box boots in volatile mode and nothing will ever overwrite the vault – neither the
periodic nor the shutdown sync (`mpvpn-vault-sync --force` overrides). Every file is written as
`NAME.tmp` → `fsync` → atomic `rename`, the previous version stays as `NAME.prev` (rollback; also
`NAME.bak` for older tools): pulling the key during a sync leaves either the old or the new
version complete, and the old one readable.

### mpvpn-vault-sync

```
mpvpn-vault-sync             re-encrypt state.vault from RAM, open the key, write, close it
mpvpn-vault-sync -o FILE     only write state.vault to FILE (e.g. for PXE)
mpvpn-vault-sync --status    persistent|volatile + reason
mpvpn-save                   old name, same options
```

Unchanged state never opens the key. Key missing → nothing written, status `volatile`, warning
in the syslog, exit code 1. The master passphrase is asked once and kept in `/run/mpvpn/vault.pass`
(RAM, root only); the LUKS passphrase of an interactive unlock in `/run/mpvpn/usb.pass`, so the
periodic and shutdown syncs can reopen the key without a prompt. On a LUKS key without a known
master passphrase (headless with keyfile) only `config.vault`, `vault.env` and `master.key` are
written. The mpvpn-full side (`mpvpn-pro -vault-sync`, debounced after live-apply, UI button)
is not implemented here – mpvpn-full can simply call `/usr/local/bin/mpvpn-vault-sync --quiet`.

## First run

1. Boot the image. Log in on the console as `root` (no password; console only – there is no SSH).
2. Open the MPVPN setup wizard: `https://<ip>:9090` and configure MPVPN.
3. Prepare the USB key (once) and save:

   ```sh
   mpvpn-usb-init /dev/sdX         # USB stick: GPT partition "MPVPN-KEY" (64 MB), LUKS2 Argon2id + ext4
   mpvpn-usb-init /dev/vda         # KVM: the virtio vault disk (/dev/vdb when booted from the qcow2)
   mpvpn-usb-init --whole-disk /dev/sdX  # LUKS2 on the whole device, no partition table
   mpvpn-usb-init --plain /dev/sdX # no disk encryption (only the encrypted state.vault is written)
   mpvpn-vault-sync                # asks for a new master passphrase + the disk passphrase
   ```

   Key contents: `config.vault`, `vault.env`, `master.key` (mpvpn-full), `state.vault` (whole
   state, encrypted with the master passphrase), `backup/`, `*.prev`.
   Old sticks (`mpvpn-usb-setup`, label `MPVPN_VAULT`, `vault/state.vault`) keep working;
   `mpvpn-usb-setup` is now an alias of `mpvpn-usb-init --whole-disk`.

   Optional: `passwd` (root password is kept in the vault), edit `/etc/network/interfaces`
   (kept if changed), `echo gw1 > /etc/hostname`, then `mpvpn-vault-sync` again.
4. Reboot: enter disk and master passphrase on the console → everything is back, the key is
   closed again (`lsblk`: no crypt device) and can be pulled.

## Deployment

### USB stick (bare metal)

```bash
sudo dd if=mpvpn-x86_64.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

Use a **second** stick (or disk) as USB key (`mpvpn-usb-init`). BIOS and UEFI work; Secure Boot
must be off. GRUB entries: default, German keyboard (`mpvpn.keymap=de`), serial console primary,
"do not save state".

### KVM / QEMU / libvirt / Proxmox

Quick start (creates `mpvpn-vault.qcow2`, forwards ports 9090/8443):

```bash
./scripts/run-kvm.sh dist/mpvpn-x86_64.iso
```

libvirt with the qcow2 image (no CD drive needed):

```bash
cp mpvpn-x86_64.qcow2 /var/lib/libvirt/images/
qemu-img create -f qcow2 /var/lib/libvirt/images/mpvpn-vault.qcow2 256M
virt-install --name mpvpn --memory 1024 --vcpus 2 --osinfo alpinelinux3.20 --import \
  --disk /var/lib/libvirt/images/mpvpn-x86_64.qcow2,bus=virtio \
  --disk /var/lib/libvirt/images/mpvpn-vault.qcow2,bus=virtio \
  --network bridge=br0,model=virtio --graphics none --console pty,target_type=serial
```

libvirt with the ISO:

```bash
qemu-img create -f qcow2 /var/lib/libvirt/images/mpvpn-vault.qcow2 256M
virt-install --name mpvpn --memory 1024 --vcpus 2 --osinfo alpinelinux3.20 \
  --cdrom /var/lib/libvirt/images/mpvpn-x86_64.iso --boot cdrom \
  --disk /var/lib/libvirt/images/mpvpn-vault.qcow2,bus=virtio \
  --network bridge=br0,model=virtio --network bridge=br1,model=virtio \
  --graphics none --console pty,target_type=serial
virsh console mpvpn       # passphrase prompts appear here too
virsh shutdown mpvpn      # ACPI → state is saved before power-off
```

Without a CD drive (direct kernel boot): `--boot kernel=vmlinuz-mpvpn,initrd=initramfs-mpvpn,kernel_args="ipv6.disable=1 console=ttyS0,115200 console=tty0"`.
Proxmox: upload the ISO, add a VirtIO disk (vault) and VirtIO NICs, set *Serial port 0* for the console.

Updating a VM = replace the ISO (or kernel/initramfs) and reboot. The state is in the vault disk.

### PXE / iPXE

Put `vmlinuz-mpvpn`, `initramfs-mpvpn`, `mpvpn.ipxe` (and optionally `state.vault`) on an HTTP
server. dnsmasq example (chains to iPXE, then loads the script):

```
enable-tftp
tftp-root=/srv/tftp                        # contains undionly.kpxe + ipxe.efi
dhcp-match=set:ipxe,175
dhcp-boot=tag:!ipxe,undionly.kpxe
dhcp-match=set:efi64,option:client-arch,7
dhcp-boot=tag:!ipxe,tag:efi64,ipxe.efi
dhcp-boot=tag:ipxe,http://10.0.0.1/mpvpn/mpvpn.ipxe
```

Headless unlock of a USB key: set `mpvpn-keyfile` in iPXE (`set mpvpn-keyfile
https://10.0.0.1/mpvpn/usb.key`, i.e. `mpvpn.keyfile=<url|path>`) – the LUKS keyfile is fetched
into RAM and no one has to type at the console (add it as LUKS key slot first:
`cryptsetup luksAddKey /dev/sdX1 usb.key`; serve it over HTTPS on a trusted network only).

Vault over the network: set `mpvpn-vault` in iPXE before chaining
(`set mpvpn-vault https://10.0.0.1/mpvpn/state.vault`) or add `mpvpn.vault=<url>` to the kernel
command line. The vault is downloaded at boot and decrypted after the master passphrase prompt.
A network vault is read-only (status `volatile`): save with `mpvpn-vault-sync -o /tmp/state.vault`
and upload it yourself (or attach a USB key).

Plain PXELINUX/GRUB also work: kernel `vmlinuz-mpvpn`, initrd `initramfs-mpvpn`, append
`ipv6.disable=1 console=tty0 console=ttyS0,115200 [mpvpn.vault=URL]` – TFTP of the ~70 MB initramfs is slow, HTTP
is recommended.

## Kernel command line

| Parameter | Meaning |
|---|---|
| `mpvpn.vault=URL` | download the vault at boot (http/https) |
| `mpvpn.vault_dev=DEV` | USB key / vault disk: `/dev/sdb1`, `LABEL=…`, `UUID=…` |
| `mpvpn.keyfile=PATH\|URL` | LUKS keyfile for the USB key (headless / PXE) |
| `ipv6.disable=1` | always set by the image (IPv6 off in the kernel) |
| `mpvpn.keymap=de` | console keyboard layout for the passphrase prompts |
| `mpvpn.timeout=SEC` | how long prompts wait (default 120) |
| `mpvpn.wait=SEC` | how long to wait for the USB key to appear (default 10) |
| `mpvpn.nosave` | never save (read-only appliance) |

The same settings (plus unattended `USB_KEYFILE` / `USB_PASSPHRASE` / `MPVPN_MASTER_KEY` for
private images on trusted hardware) live in `overlay/etc/conf.d/mpvpn-ramdisk`.

## Encryption

| Layer | Cipher | KDF | Key |
|---|---|---|---|
| USB key (`MPVPN-KEY`) | LUKS2 AES-256-XTS | Argon2id 256 MB | disk passphrase or keyfile |
| Vault file | XChaCha20-Poly1305 | Argon2id (t=4, 128 MB, p=4) | master passphrase |

The vault contains `/etc/mpvpn/` (config.vault/yaml, vault.env, master.key),
`/var/lib/mpvpn/` (database, TLS certificate), `/etc/hostname`, `/etc/shadow` and a changed
`/etc/network/interfaces`. Import only writes below those paths (no path traversal); restored
files are mode 0600. During runtime the master passphrase is kept in `/run/mpvpn/vault.pass`
(RAM, root only) so the periodic and shutdown syncs work (`/run/mpvpn/master.key` is the
mpvpn-full file copied from the key during boot, moved to `/etc/mpvpn` by `mpvpn-import`).

### mpvpn-vault CLI

```
mpvpn-vault export -o state.vault [--root /] [--include PATH]...   # whole state
mpvpn-vault import -i state.vault [--root /]
mpvpn-vault list   -i state.vault                                  # decrypt + list
mpvpn-vault info   -i state.vault                                  # header only
mpvpn-vault put    -i SRC -o DST    # DST.tmp + fsync + rename, keeps DST.prev (vault-sync)
  --key-file FILE | MPVPN_MASTER_KEY=… | prompt (passphrases may contain spaces)
```

Bundles of older versions (`config.yaml`, `mpvpn.db` at the top level) are still
imported (mapped to their standard paths).

## Building locally

Debian/Ubuntu, root needed (device nodes, chroot for package scripts):

```bash
sudo apt-get install golang cpio xz-utils zstd xorriso mtools qemu-utils grub-common grub-pc-bin grub-efi-amd64-bin
make image          # → dist/   ISO + qcow2 + PXE (latest Alpine stable, kernel linux-lts)
make boot-test      # QEMU: KVM-style boot + vault round trip, LUKS key + vault-sync, network vault,
                    #       ISO BIOS/UEFI, USB stick, qcow2, iPXE  (apt: qemu-system-x86 ovmf python3-pexpect)
make sign           # Ed25519 signature over dist/SHA256SUMS (MPVPN_SIGNING_KEY)
```

Options: `ALPINE_BRANCH=v3.24`, `--with-ssh` / `MPVPN_WITH_SSH=yes` (adds openssh-server + sshd),
`EXTRA_PKGS=…`, `FIRMWARE="linux-firmware-rtl_nic …"`, `OUT_DIR=…` – see the header of
`build/build-image.sh`. Packages (official Alpine repos only): `build/mkimg.mpvpn.sh` – core
`iproute2 cryptsetup openrc ca-certificates nftables`, plus alpine-base, kernel, kmod,
e2fsprogs, blkid/lsblk/wipefs/sfdisk, kbd-bkeymaps, curl, chrony, ethtool and NIC firmware.

**Official aports mkimage:** `build/mkimg.mpvpn.sh` is also an aports profile and
`build/genapkovl-mpvpn.sh` the matching overlay generator (both used by `build-image.sh` too,
so services/sysctl/fstab/package list exist once). On an Alpine host, see the header of
`mkimg.mpvpn.sh` – that path produces Alpine's diskless ISO plus netboot files including
`modloop` (not used by CI; not boot-tested).

### Test on the KVM host

The functional test VM is named **`mpvpn-ramdisk-test`** with its NIC on a bridge
(`BRIDGE`, default `bridge0`). Example (qcow2 + vault disk, serial console):

```bash
virt-install --name mpvpn-ramdisk-test --memory 1024 --vcpus 2 --osinfo alpinelinux3.20 --import \
  --disk /var/lib/libvirt/images/mpvpn-x86_64.qcow2,bus=virtio \
  --disk /var/lib/libvirt/images/mpvpn-ramdisk-test-key.qcow2,bus=virtio \
  --network bridge=bridge0,model=virtio --graphics none --console pty,target_type=serial --noautoconsole
virsh console mpvpn-ramdisk-test
```

Acceptance (ramdisk model): boot < 30 s; reboot → wizard again (stateless); `ip -6 addr` empty;
key → config back, `lsblk` shows no open crypt device; change → `mpvpn-vault-sync` → reboot →
change present; key pulled during sync → `config.vault.prev` readable; wrong passphrase 3× →
volatile mode, no hang. `tests/qemu-boot-test.py` automates these in QEMU.

`scripts/kvm-host-test.sh dist` runs the libvirt part automatically on the host: it recreates
`mpvpn-ramdisk-test` from the fresh qcow2 (plus a blank key disk), NIC on `bridge0`, waits for the
login prompt, checks that `mpvpn-unlock` ran, finds the VM's IPv4 on the bridge, fetches the setup
wizard on `https://…:9090` (self-signed TLS), shuts the VM down and removes it again (`KEEP_VM=yes` keeps it). Exit 0 = passed.

### Update → build → test → release

```bash
cd ramdisk
sudo ./build/build-image.sh                                        # ISO + qcow2 + PXE from this source tree
sudo python3 tests/qemu-boot-test.py --dist dist                   # stateless / LUKS / sync scenarios
sudo ./scripts/kvm-host-test.sh dist                               # on the KVM host: mpvpn-ramdisk-test
git push                                                           # only if all of the above passed → CI signs + releases
```

The release itself is done by CI (`.github/workflows/ramdisk.yml`) on the push, which repeats build and
boot tests and publishes only if they pass.

## Layout

```
build/build-image.sh            image builder (minirootfs + apk.static → initramfs, ISO, qcow2, PXE)
build/mkimg.mpvpn.sh            package list + kernel cmdline; Alpine aports mkimage profile
build/genapkovl-mpvpn.sh        overlay: services, runlevels, sysctl, fstab, scripts, binaries
overlay/                        files copied into the image
  etc/init.d/mpvpn-unlock       boot: find USB key, unlock, copy to /run/mpvpn, close
  etc/init.d/mpvpn-import       boot: decrypt/restore from /run/mpvpn (or PXE URL)
  etc/init.d/mpvpn-netcfg       default DHCP network config
  etc/init.d/mpvpn-export       shutdown hook of mpvpn-vault-sync
  etc/periodic/15min/mpvpn-save periodic mpvpn-vault-sync
  etc/profile.d/mpvpn-persist.sh login notice persistent / volatile
  usr/local/bin/mpvpn-vault-sync, mpvpn-usb-init, mpvpn-persist-status,
                mpvpn-usb-mount, mpvpn-usb-umount, mpvpn-save + mpvpn-usb-setup (old names)
  usr/local/lib/mpvpn/common.sh shared helpers
cmd/vault, internal/vault       mpvpn-vault (Go)
(MPVPN source: the mpvpn-full tree around this directory, MPVPN_SRC to override)
tests/qemu-boot-test.py         boot tests
scripts/run-kvm.sh              local KVM run
scripts/kvm-host-test.sh        libvirt functional test (VM mpvpn-ramdisk-test, bridge0)
scripts/sign-release.sh         Ed25519 signature over SHA256SUMS
```
