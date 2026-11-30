# shellcheck shell=sh
# Shared helpers for the MPVPN ramdisk scripts (sourced, POSIX sh / BusyBox ash).

MPVPN_RUN=/run/mpvpn
MPVPN_MNT=/mnt/mpvpn
MPVPN_MAPPER=mpvpn_vault
# USB key label (ramdisk model). Sticks prepared by older images carry the
# legacy label MPVPN_VAULT and are still found.
MPVPN_LABEL=MPVPN-KEY
MPVPN_LABEL_LEGACY=MPVPN_VAULT
MPVPN_STATE="$MPVPN_RUN/vault.state"
# Vault master passphrase (RAM only). Not master.key: that name belongs to the
# mpvpn-full file copied from the USB key into /run/mpvpn.
MPVPN_KEYFILE="$MPVPN_RUN/vault.pass"
# LUKS passphrase of the USB key, remembered after an interactive unlock so
# mpvpn-vault-sync can reopen the key for a moment (RAM only, root only).
MPVPN_USBPASS="$MPVPN_RUN/usb.pass"
# Files of the ramdisk model on the (LUKS) USB key, next to state.vault.
MPVPN_KEY_FILES="config.vault vault.env master.key"
# "persistent" or "volatile" – read by the console/motd (and later the UI).
MPVPN_PERSIST="$MPVPN_RUN/persist-status"

# Settings: /etc/conf.d/mpvpn-ramdisk, then kernel command line (wins).
load_settings() {
	# shellcheck disable=SC1091
	[ -f /etc/conf.d/mpvpn-ramdisk ] && . /etc/conf.d/mpvpn-ramdisk
	# shellcheck disable=SC2013 # word splitting is intended
	for arg in $(cat /proc/cmdline 2>/dev/null); do
		case "$arg" in
		mpvpn.vault=*) VAULT_URL="${arg#mpvpn.vault=}" ;;
		mpvpn.vault_dev=*) VAULT_DEVICE="${arg#mpvpn.vault_dev=}" ;;
		mpvpn.keyfile=*) USB_KEYFILE="${arg#mpvpn.keyfile=}" ;;
		mpvpn.keymap=*) KEYMAP="${arg#mpvpn.keymap=}" ;;
		mpvpn.timeout=*) PROMPT_TIMEOUT="${arg#mpvpn.timeout=}" ;;
		mpvpn.wait=*) DEVICE_WAIT="${arg#mpvpn.wait=}" ;;
		mpvpn.nosave) AUTOSAVE=no; SAVE_ON_SHUTDOWN=no ;;
		mpvpn.panic_on_usb_pull=*) PANIC_ON_USB_PULL="${arg#mpvpn.panic_on_usb_pull=}" ;;
		mpvpn.panic_poweroff=*) PANIC_POWEROFF="${arg#mpvpn.panic_poweroff=}" ;;
		mpvpn.duress_hash=*) DURESS_HASH="${arg#mpvpn.duress_hash=}" ;;
		mpvpn.deadman_days=*) DEADMAN_DAYS="${arg#mpvpn.deadman_days=}" ;;
		mpvpn.verify=*) VERIFY_IMAGE="${arg#mpvpn.verify=}" ;;
		esac
	done
	: "${PROMPT_TIMEOUT:=120}"
	: "${DEVICE_WAIT:=10}"
	: "${AUTOSAVE:=yes}"
	: "${SAVE_ON_SHUTDOWN:=yes}"
	: "${VAULT_FILE:=state.vault}"
	# Notfall (emergency) group – everything OFF by default.
	: "${PANIC_ON_USB_PULL:=no}" # arm the USB-pull watcher
	: "${PANIC_POWEROFF:=yes}"   # power off after an emergency wipe
	: "${DURESS_HASH:=}"         # salted hash of the duress passphrase (never the passphrase)
	: "${DEADMAN_DAYS:=0}"       # 0 = dead-man switch off
	: "${VERIFY_IMAGE:=enforce}" # boot medium check: enforce|strict|warn|off
}

state_get() { # key
	[ -f "$MPVPN_STATE" ] || return 0
	sed -n "s/^$1=//p" "$MPVPN_STATE" | tail -n 1
}

state_set() { # key value
	mkdir -p "$MPVPN_RUN"
	chmod 700 "$MPVPN_RUN"
	touch "$MPVPN_STATE"
	sed -i "/^$1=/d" "$MPVPN_STATE"
	echo "$1=$2" >>"$MPVPN_STATE"
}

# persist_set persistent|volatile "reason" – status for console and UI badge.
#   persistent  changes reach the USB key (vault-sync)
#   volatile    changes stay in RAM and are lost on reboot
persist_set() {
	mkdir -p "$MPVPN_RUN"
	chmod 700 "$MPVPN_RUN"
	echo "$1" >"$MPVPN_PERSIST.tmp" && mv "$MPVPN_PERSIST.tmp" "$MPVPN_PERSIST"
	chmod 644 "$MPVPN_PERSIST"
	printf '%s\n' "${2:-}" >"$MPVPN_RUN/persist-reason"
	chmod 644 "$MPVPN_RUN/persist-reason"
	if [ "$1" = volatile ]; then
		: >"$MPVPN_RUN/volatile"
	else
		rm -f "$MPVPN_RUN/volatile"
	fi
	state_set persist "$1"
}

# All consoles the kernel writes to (screen and serial), as device paths.
# ASK_TTY (set by interactive tools) restricts prompts to that terminal.
console_devs() {
	if [ -n "${ASK_TTY:-}" ] && [ -c "$ASK_TTY" ]; then
		echo "$ASK_TTY"
		return 0
	fi
	_list=""
	for _c in $(cat /sys/class/tty/console/active 2>/dev/null); do
		[ "$_c" = tty0 ] && _c=tty1 # tty0 = "current VT"; boot runs on tty1
		[ -c "/dev/$_c" ] && _list="$_list /dev/$_c"
	done
	[ -n "$_list" ] || _list=/dev/console
	echo "$_list"
}

console_out() {
	for _d in $(console_devs); do echo "$*" >"$_d" 2>/dev/null; done
	return 0
}

# ask_secret "Prompt" -> prints the answer on stdout (empty on timeout/no console).
# Asks on every console at once (monitor+keyboard and serial/KVM console); the
# first answer wins.
ask_secret() {
	_devs=$(console_devs)
	_tmp=$(mktemp -d /run/mpvpn-ask.XXXXXX) || return 1
	_pids=""
	for _d in $_devs; do
		stty -echo <"$_d" 2>/dev/null
		printf '%s' "$1" >"$_d" 2>/dev/null
		(
			if read -r -t "$PROMPT_TIMEOUT" _a <"$_d"; then
				printf '%s' "$_a" >"$_tmp/a.tmp.$$" && mv "$_tmp/a.tmp.$$" "$_tmp/answer"
			fi
		) &
		_pids="$_pids $!"
	done
	while [ ! -f "$_tmp/answer" ]; do
		_alive=""
		for _p in $_pids; do kill -0 "$_p" 2>/dev/null && _alive=1; done
		[ -n "$_alive" ] || break
		sleep 0.2
	done
	for _p in $_pids; do kill "$_p" 2>/dev/null; done
	wait 2>/dev/null
	for _d in $_devs; do
		stty echo <"$_d" 2>/dev/null
		printf '\n' >"$_d" 2>/dev/null
	done
	[ -f "$_tmp/answer" ] && cat "$_tmp/answer"
	rm -rf "$_tmp"
	return 0
}

apply_keymap() {
	[ -n "${KEYMAP:-}" ] || return 0
	_map=$(find /usr/share/bkeymaps -name "${KEYMAP}.bmap.gz" 2>/dev/null | head -n 1)
	if [ -n "$_map" ]; then
		zcat "$_map" | loadkmap 2>/dev/null
	else
		console_out "mpvpn: keymap '$KEYMAP' not found"
	fi
}

# fetch_url url dest – bring up DHCP just long enough to download (PXE mode).
fetch_url() {
	_url="$1"
	_dest="$2"
	for _p in /sys/class/net/*; do
		_if=${_p##*/}
		[ "$_if" = lo ] && continue
		ip link set "$_if" up 2>/dev/null
	done
	sleep 2
	_n=0
	while [ $_n -lt 3 ]; do
		for _p in /sys/class/net/*; do
			_if=${_p##*/}
			[ "$_if" = lo ] && continue
			[ "$(cat /sys/class/net/"$_if"/carrier 2>/dev/null)" = 1 ] || continue
			udhcpc -i "$_if" -n -q -t 4 -T 2 -s /usr/share/udhcpc/default.script >/dev/null 2>&1 || continue
			if wget -q -T 20 -O "$_dest" "$_url" 2>/dev/null || curl -fsSL --max-time 30 -o "$_dest" "$_url" 2>/dev/null; then
				ip addr flush dev "$_if" 2>/dev/null
				return 0
			fi
			ip addr flush dev "$_if" 2>/dev/null
		done
		_n=$((_n + 1))
		sleep 2
	done
	rm -f "$_dest"
	return 1
}

# Resolve a device spec (/dev/x, LABEL=x, UUID=x) to a block device.
resolve_dev() {
	case "$1" in
	LABEL=* | UUID=*) blkid -l -t "$1" -o device 2>/dev/null ;;
	*) [ -b "$1" ] && echo "$1" ;;
	esac
}

# find_vault_device -> block device of the USB key (LUKS or plain), waits up to
# DEVICE_WAIT seconds for USB enumeration. Order: VAULT_DEVICE, LABEL=MPVPN-KEY
# (LUKS2 header label or filesystem label), legacy LABEL=MPVPN_VAULT, KVM /dev/vdb.
find_vault_device() {
	_i=0
	while :; do
		if [ -n "${VAULT_DEVICE:-}" ]; then
			_d=$(resolve_dev "$VAULT_DEVICE")
		else
			_d=$(blkid -l -t LABEL="$MPVPN_LABEL" -o device 2>/dev/null)
			[ -n "$_d" ] || _d=$(blkid -l -t PARTLABEL="$MPVPN_LABEL" -o device 2>/dev/null)
			[ -n "$_d" ] || _d=$(blkid -l -t LABEL="$MPVPN_LABEL_LEGACY" -o device 2>/dev/null)
			# KVM: second virtio disk
			if [ -z "$_d" ] && [ -b /dev/vdb ]; then
				_d=/dev/vdb
			fi
		fi
		if [ -n "$_d" ]; then
			echo "$_d"
			return 0
		fi
		[ "$_i" -ge "$DEVICE_WAIT" ] && return 1
		_i=$((_i + 1))
		mdev -s 2>/dev/null
		sleep 1
	done
}

# mount_fs DEV [ro] -> mount with the detected type (BusyBox mount does not load modules)
mount_fs() {
	_t=$(blkid -o value -s TYPE "$1" 2>/dev/null)
	[ -n "$_t" ] || return 2
	modprobe -q "$_t" 2>/dev/null
	[ "$_t" = vfat ] && modprobe -q nls_cp437 2>/dev/null && modprobe -q nls_iso8859-1 2>/dev/null
	if [ "${2:-}" = ro ]; then
		mount -t "$_t" -o ro "$1" "$MPVPN_MNT"
	else
		mount -t "$_t" "$1" "$MPVPN_MNT"
	fi
}

# luks_open DEV – unlock with keyfile, configured/remembered passphrase or a
# console prompt (3 attempts). An interactively entered passphrase is kept in
# $MPVPN_USBPASS so vault-sync can reopen the key later without a prompt.
luks_open() {
	_dev="$1"
	[ -e "/dev/mapper/$MPVPN_MAPPER" ] && return 0
	if [ -n "${USB_KEYFILE:-}" ] && [ -f "$USB_KEYFILE" ]; then
		cryptsetup open "$_dev" "$MPVPN_MAPPER" --key-file "$USB_KEYFILE" && return 0
	fi
	if [ -n "${USB_PASSPHRASE:-}" ]; then
		printf '%s' "$USB_PASSPHRASE" | cryptsetup open "$_dev" "$MPVPN_MAPPER" --key-file=- && return 0
	fi
	if [ -s "$MPVPN_USBPASS" ]; then
		cryptsetup open "$_dev" "$MPVPN_MAPPER" --key-file "$MPVPN_USBPASS" 2>/dev/null && return 0
	fi
	[ "${NO_PROMPT:-}" = yes ] && return 1
	_n=0
	while [ $_n -lt 3 ]; do
		_pw=$(ask_secret "Passphrase for encrypted vault disk $_dev: ")
		[ -z "$_pw" ] && return 1
		# Duress check BEFORE cryptsetup: a duress passphrase is never a real
		# LUKS keyslot, so this must divert before any unlock attempt. The
		# passphrase is piped in, never passed as an argument or logged.
		if [ -n "${DURESS_HASH:-}" ] && printf '%s' "$_pw" | duress_match; then
			unset _pw
			# Silent: nothing on the console may tell the person at the
			# keyboard that the passphrase was a duress one. mpvpn-unlock
			# then reports the same as "no USB key" (see .duress).
			mkdir -p "$MPVPN_RUN"
			: >"$MPVPN_RUN/.duress"
			MPVPN_PANIC_QUIET=1 trigger_panic "duress passphrase entered"
			return 1
		fi
		if printf '%s' "$_pw" | cryptsetup open "$_dev" "$MPVPN_MAPPER" --key-file=- 2>/dev/null; then
			mkdir -p "$MPVPN_RUN"
			chmod 700 "$MPVPN_RUN"
			(umask 077 && printf '%s' "$_pw" >"$MPVPN_USBPASS")
			unset _pw
			return 0
		fi
		console_out "Wrong passphrase."
		_n=$((_n + 1))
	done
	unset _pw
	return 1
}

# mount_vault_device DEV [ro] -> mounts at $MPVPN_MNT (unlocking LUKS if needed).
# Returns 2 for a disk without filesystem (not prepared yet).
mount_vault_device() {
	_dev="$1"
	mkdir -p "$MPVPN_MNT"
	modprobe -q dm-crypt 2>/dev/null
	if mountpoint -q "$MPVPN_MNT"; then
		return 0
	fi
	if cryptsetup isLuks "$_dev" 2>/dev/null; then
		luks_open "$_dev" || return 1
		mount_fs "/dev/mapper/$MPVPN_MAPPER" "${2:-}" || { cryptsetup close "$MPVPN_MAPPER" 2>/dev/null; return 1; }
	else
		mount_fs "$_dev" "${2:-}"
		_rc=$?
		[ $_rc -eq 0 ] || return $_rc
	fi
	return 0
}

# Unmount and lock: after this no /dev/mapper entry and no mount is left.
umount_vault_device() {
	sync
	mountpoint -q "$MPVPN_MNT" && umount "$MPVPN_MNT"
	[ -e "/dev/mapper/$MPVPN_MAPPER" ] && cryptsetup close "$MPVPN_MAPPER"
	return 0
}

# Is the mounted vault device LUKS-encrypted (raw key files are only ever
# written to an encrypted key)?
vault_is_luks() {
	[ -e "/dev/mapper/$MPVPN_MAPPER" ] && mountpoint -q "$MPVPN_MNT"
}

# Directory of the vault files on the mounted device (legacy sticks: vault/).
vault_dir_on_mount() {
	if [ -d "$MPVPN_MNT/vault" ]; then
		echo "$MPVPN_MNT/vault"
	else
		echo "$MPVPN_MNT"
	fi
}

# Where the vault bundle lives on the mounted device.
vault_path_on_mount() {
	echo "$(vault_dir_on_mount)/$VAULT_FILE"
}


# --- Notfall (emergency) helpers -------------------------------------------
# Duress passphrase: only a SALTED HASH is ever stored or compared, never the
# passphrase and never printed. The hash is "SALTHEX$SHA256HEX" where the
# sha256 is taken over SALTHEX followed by the passphrase. A duress passphrase
# is NEVER a real LUKS keyslot – it is detected around luks_open and diverts to
# mpvpn-panic, so the box appears to boot fresh/volatile. Best effort: an
# offline attacker with the disk can still try the real passphrase.

# duress_hash_make SALTHEX PASSPHRASE -> prints "SALTHEX$SHA256HEX" on stdout.
# Reads the passphrase from stdin (never as an argument, never echoed).
duress_hash_make() { # SALTHEX  (passphrase on stdin)
	_salt="$1"
	_h=$( { printf '%s' "$_salt"; cat; } | sha256sum | cut -d' ' -f1 )
	printf '%s$%s' "$_salt" "$_h"
}

# duress_match PASSPHRASE -> exit 0 if the passphrase matches the configured
# DURESS_HASH. Reads the passphrase from stdin. Returns non-zero (no match)
# when no duress hash is configured, so duress is only ever active opt-in.
duress_match() { # passphrase on stdin
	[ -n "${DURESS_HASH:-}" ] || { cat >/dev/null; return 1; }
	_salt="${DURESS_HASH%%\$*}"
	_want="${DURESS_HASH#*\$}"
	[ -n "$_salt" ] && [ -n "$_want" ] && [ "$_salt" != "$DURESS_HASH" ] || { cat >/dev/null; return 1; }
	_got=$( { printf '%s' "$_salt"; cat; } | sha256sum | cut -d' ' -f1 )
	# NOTE: this is a plain shell string compare, NOT constant-time. That is
	# acceptable for this best-effort threat model (an offline attacker with
	# the disk can try the real passphrase anyway); the timing of a hash
	# comparison on a boot console leaks nothing useful here.
	[ "$_got" = "$_want" ]
}

# trigger_panic REASON – run the emergency script if it exists, else best-effort
# inline wipe. Used by luks_open (duress) and the USB-pull watcher.
trigger_panic() { # reason
	[ "${MPVPN_PANIC_QUIET:-0}" = 1 ] || console_out "mpvpn: EMERGENCY – ${1:-triggered}"
	if command -v mpvpn-panic >/dev/null 2>&1; then
		mpvpn-panic --reason "${1:-emergency}"
	else
		wipe_run_secrets
		umount_vault_device 2>/dev/null
		[ "${PANIC_POWEROFF:-yes}" = yes ] && poweroff -f 2>/dev/null
	fi
}

# shred_file PATH – overwrite a file with zeros over its full size, then
# remove it. Never prints its contents.
shred_file() {
	[ -f "$1" ] || { rm -f "$1"; return 0; }
	_sz=$(wc -c <"$1" 2>/dev/null || echo 0)
	_bl=$(( (_sz + 4095) / 4096 ))
	[ "$_bl" -gt 0 ] && dd if=/dev/zero of="$1" bs=4096 count="$_bl" conv=notrunc 2>/dev/null
	rm -f "$1"
}

# wipe_run_secrets – zero and remove the RAM secrets: the unlock material in
# /run/mpvpn, the imported configuration in /etc/mpvpn (on the appliance it
# lives in RAM; the persistent copy is the encrypted vault on the key) and the
# admin database in /dev/shm/mpvpn. Never prints their contents. Safe to call
# more than once.
wipe_run_secrets() {
	for _f in vault.pass usb.pass state.vault master.key config.vault vault.env usb.keyfile; do
		shred_file "$MPVPN_RUN/$_f"
	done
	for _d in /etc/mpvpn /dev/shm/mpvpn; do
		[ -d "$_d" ] || continue
		find "$_d" -type f 2>/dev/null | while read -r _f; do shred_file "$_f"; done
	done
	sync
}
