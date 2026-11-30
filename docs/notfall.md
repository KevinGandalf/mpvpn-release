# Notfall (emergency features)

MPVPN ships four emergency mechanisms that let an operator cut off, wipe or
lock down the appliance under duress. Everything is **OFF / opt-in by default**.
No secrets are read, printed or stored (the duress passphrase is only ever kept
as a salted hash). IPv6 is never touched or re-enabled.

| Feature | Where |
|---------|-------|
| Panic button | Admin UI (`POST /api/panic`), shell `mpvpn-pro -panic` |
| USB-pull = shutdown + RAM wipe | RAM-disk watcher |
| Duress passphrase for LUKS | RAM-disk unlock path |
| Dead-man switch after X days | Admin UI check-in + RAM-disk timer |

## 1. Panic button (admin UI)
`POST /api/panic` (`internal/web/panicapi.go`) sits behind the admin session
and the CSRF origin check. The SPA shows it in the
**Notfall/Emergency** card with a two-step in-page confirm (no browser dialogs).

On trigger (`runPanic` in `cmd/mpvpn/main.go`):

1. the **panic state** is set first (`stack.MarkPanicked`), so nothing running
   in parallel – startup, a live-apply, the uplink retry – can build a tunnel;
2. `control.Lockdown` takes the controller lock (a sync that is building
   tunnels right now finishes first), closes **every** uplink and refuses all
   later starts;
3. the kill switch is forced closed (`stack.PanicLockdown`: blackhole in the
   capture policy table + kill-switch firewall);
4. on the RAM-disk appliance `mpvpn-panic --from-ui` runs (below).

While in the panic state the status endpoints answer `503 {"status":"panic"}`,
saving settings does not rebuild uplinks, and **stopping the service keeps the
host closed** – even with `tun.kill_switch: false`. Recovery: restart the
service (`rc-service mpvpn restart`) or reboot.

## 2. USB-pull = shutdown + RAM wipe (optional, RAM-disk)
`mpvpn-usbwatch` is in the default runlevel of the image. Unarmed it is simply
"started" without a watcher process; it arms only with `PANIC_ON_USB_PULL=yes`
and a USB key recorded at boot. Two consecutive missed polls (1 s apart) run
the emergency script **`mpvpn-panic`**, which

1. stops MPVPN (its memory holds the decrypted configuration; the kill-switch
   rules stay loaded),
2. zeroes over their full size and removes the RAM secrets: `/run/mpvpn`
   (`vault.pass`, `usb.pass`, `state.vault`, `master.key`, `config.vault`,
   `vault.env`, `usb.keyfile`), the imported configuration in `/etc/mpvpn`
   (RAM on the appliance; the persistent copy is the encrypted vault) and the
   admin database in `/dev/shm/mpvpn`,
3. closes the LUKS mapper and
4. powers off (unless `--no-poweroff` / `PANIC_POWEROFF="no"`).

```sh
PANIC_ON_USB_PULL="no"    # [mpvpn.panic_on_usb_pull=yes]
PANIC_POWEROFF="yes"      # [mpvpn.panic_poweroff=no]
```

## 3. Duress passphrase for LUKS (RAM-disk)
A duress passphrase entered at the LUKS prompt does **not** unlock the vault.
It is checked in `common.sh` `luks_open()` before `cryptsetup` (it is never a
keyslot) and runs `mpvpn-panic` **silently**: nothing on the console or in the
syslog mentions it, and afterwards the box reports exactly what a box without
USB key reports (`status=fresh`, "no USB key at boot", no device recorded).

Only a salted hash is stored (`SALTHEX$SHA256HEX`). Create it on the appliance:

```sh
mpvpn-duress-hash        # prompts twice, prints the hash (never the passphrase)
```

`/etc/conf.d/mpvpn-ramdisk` is part of the image (RAM) – an edit there is gone
after a reboot. Put the hash where the next boot reads it:

- kernel command line of your boot medium: `mpvpn.duress_hash=SALTHEX$SHA256HEX`
- or a **private** image: `MPVPN_DURESS_HASH='SALTHEX$SHA256HEX' ./build/build-image.sh`
  (written as `DURESS_HASH='…'` – single quotes, the `$` must not be expanded).

> **Threat model / best-effort:** this only protects the interactive prompt on
> the live box. An attacker who images the key offline can still try the real
> LUKS passphrase. Never store the passphrase itself, never build a duress hash
> into a public image.

## 4. Dead-man switch after X days
Fires the emergency action when nobody checked in for X days. **0 = off, never
fires.** One setting arms it everywhere:

- admin UI → Settings → Dead-man switch (setting `deadman_days`, applies live),
  i.e. `emergency.dead_mans_switch_days` in the MPVPN config, or
- on the RAM-disk `DEADMAN_DAYS` / `mpvpn.deadman_days=N` – the larger value wins.

Switching it on starts a fresh period (an old `deadman.lastseen` from an
earlier armed period never fires at once); switching it off removes the stamp.
The dashboard shows the emergency card with the panic button, the countdown
and **Check in** (`POST /api/deadman`, audit-logged); `GET /api/deadman`
returns `days`, `last_check_in` and `fires_at`.

- **Normal install:** MPVPN itself is the timer (checks every 5 minutes). The
  last check-in is the persistent `/etc/mpvpn/deadman.lastseen` (a reboot does
  not reset it). When it is older than X days the panic lockdown above runs –
  and again at every start until somebody checks in (the admin UI stays
  reachable from the LAN).
- **RAM-disk:** `/etc/periodic/15min/mpvpn-deadman` is the timer (RAM stamp
  `/run/mpvpn/deadman.lastseen`, seeded at boot); a newer
  `/etc/mpvpn/deadman.lastseen` from the UI counts as check-in, as does
  `mpvpn-deadman --checkin`. MPVPN writes the configured days to
  `/etc/mpvpn/deadman.days` for it. On expiry it runs `mpvpn-panic`.

## Constraints

- **Alpine / OpenRC / BusyBox ash.** All shell is POSIX/ash, sources
  `common.sh`, no systemd-only constructs.
- **IPv6 stays off.** Nothing here references or re-enables IPv6.
- **No secrets.** Duress keeps only a salted hash; nothing reads, copies or
  prints a passphrase, key or token.

## Runbooks (hardware / VM)

These need a real Alpine test VM / KVM host and could not be executed in CI.
Build the image + binary from the same commit, boot the Alpine test VM, keep
IPv6 disabled. Keep log excerpts short and secret-free.

### A — Panic button
1. Open the admin UI (HTTPS), log in. Note active
   uplinks on the Dashboard.
2. Settings → Notfall/Emergency card. Click **Panik/Panic**; the button changes
   to *Click again to confirm* and a Cancel button appears; confirm within 5 s.
3. Expect: all uplinks drop (Dashboard degraded), the kill switch is closed
   (verify from a LAN client that external connectivity is cut), and the Audit
   tab shows `action=panic entity=system`. On a RAM-disk appliance the box also
   wipes `/run/mpvpn` secrets and powers off (see Runbook B step 5).
4. Recover: restart the mpvpn service (or reboot).

### B — PANIC_ON_USB_PULL (USB/virtio key pull)
1. In `/etc/conf.d/mpvpn-ramdisk` set `PANIC_ON_USB_PULL="yes"` (or boot with
   `mpvpn.panic_on_usb_pull=yes`). Optionally `PANIC_POWEROFF="no"` for a first
   dry run that wipes but keeps the box up.
2. Boot with the LUKS USB key (KVM: the second virtio disk `/dev/vdb`) attached
   and unlocked; confirm `pgrep -f mpvpn-usbwatch` shows the watcher and the
   console showed `armed – watching <dev>`.
3. Pull the key: remove the USB stick, or on the KVM host
   `virsh detach-disk <vm-name> vdb --live`.
4. Expect within ~2 s (two missed polls): `mpvpn-panic` runs
   (`EMERGENCY (USB key … pulled)`).
5. If `PANIC_POWEROFF=yes` the VM powers off. Force a power cycle
   (`virsh destroy` then `virsh start`) and verify no plaintext remains: it comes
   up volatile/fresh. With `PANIC_POWEROFF=no`, inspect that
   `/run/mpvpn/{vault.pass,usb.pass,state.vault,master.key,config.vault,vault.env}`,
   the files in `/etc/mpvpn` and `/dev/shm/mpvpn` are gone, `mpvpn-pro` is not
   running and `/dev/mapper/mpvpn_vault` is closed — without printing contents.
6. Reset: set `PANIC_ON_USB_PULL=no` (or remove the cmdline arg) to disarm.

### C — Duress passphrase
1. On the appliance run `mpvpn-duress-hash`, enter a duress passphrase twice (it
   is never echoed). Add the printed hash to the kernel command line of the
   boot medium (`mpvpn.duress_hash=…`) or build a private image with
   `MPVPN_DURESS_HASH`.
2. Reboot so `mpvpn-unlock` prompts for the USB-key LUKS passphrase.
3. Enter the duress passphrase. Expect: it does **not** unlock, nothing on the
   console mentions an emergency, the box continues like one without USB key
   (or powers off with `PANIC_POWEROFF=yes`). The real vault is never mounted.
4. Confirm `cat /run/mpvpn/vault.state` shows `status=fresh` and no `device=`. Reboot again and enter the real
   passphrase to confirm normal unlock still works.
5. Operator caveat: best-effort; an attacker who images the disk offline can
   still try the real LUKS passphrase against the header.

### D — Dead-man switch
1. Set `emergency.dead_mans_switch_days` in the MPVPN config (or `DEADMAN_DAYS`
   on the RAM-disk) to a short test value. Normal install: back-date
   `/etc/mpvpn/deadman.lastseen` and restart MPVPN – it locks down at once. For a fast test, temporarily edit
   `/etc/periodic/15min/mpvpn-deadman`'s `max=$(( DEADMAN_DAYS * 86400 ))` to a
   few seconds, or set `DEADMAN_DAYS=1` and back-date the stamp:
   `date -d '2 days ago' +%s > /run/mpvpn/deadman.lastseen`.
2. Force a run: `run-parts /etc/periodic/15min` (or
   `/etc/periodic/15min/mpvpn-deadman`). With a stale timestamp and the switch
   armed, expect `trigger_panic` to fire
   (`EMERGENCY - dead-man switch: no check-in …`).
3. Check-in path: before it fires, click **Check in now** in the admin UI
   (`POST /api/deadman`) or run `mpvpn-deadman --checkin`; confirm
   `/run/mpvpn/deadman.lastseen` is updated to now and the next run does not fire.
4. Disabled test: set `DEADMAN_DAYS=0`, back-date or delete the stamp, run the
   script, and confirm it never fires. Restore your real settings afterwards.

## Tested (2026-11-08)

- **QEMU (CI, `ramdisk/tests/notfall-test.py`, every image build):** watcher in
  the runlevel; USB pull wipes `/run/mpvpn`, `/etc/mpvpn`, `/dev/shm/mpvpn` and
  stops MPVPN; duress silent and "no USB key" afterwards, real passphrase still
  unlocks; dead-man armed only via `deadman.days` fires, UI check-in resets it;
  `mpvpn-panic` powers off; a `$` in the hash survives the shell.
- **Gateway VM with LAN client:** panic → host and LAN client cut off, status
  `panic`, a live-apply builds no tunnel, `rc-service mpvpn stop` with
  `kill_switch: false` keeps everything closed, restart recovers. Dead-man with
  an old check-in at startup → lockdown, LAN client cut off (a race that let
  tunnels started in parallel survive was found and fixed: `Lockdown`).
