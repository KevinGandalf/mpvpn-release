#!/bin/sh
# mpvpn-hostcheck – checks (and fixes) the host settings MPVPN needs on
# distributions other than Alpine. On Alpine and the RAM-disk there is
# nothing to do; the script says so.
#
#   mpvpn-hostcheck            check only, change nothing (exit 1 if something is off)
#   mpvpn-hostcheck --fix      set everything as install.sh does
#   mpvpn-hostcheck --revert   undo the DNS changes (systemd-resolved, /etc/resolv.conf)
#   mpvpn-hostcheck --leaktest also watch the LAN interface for DNS while resolving (needs tcpdump)
#
# What it covers (found in the live tests on Debian 13, Ubuntu 24.04,
# AlmaLinux 10 – docs/support-matrix.md):
#   1. systemd-resolved holds 127.0.0.53:53. MPVPN listens next to it (since
#      2026.11.08.34); older versions did not start in gateway mode.
#   2. The host's own DNS: resolved sends queries for "link" DNS servers
#      straight out of the LAN interface, past MPVPN's routing. Fix: resolved
#      asks MPVPN (DNS=127.0.0.1, Domains=~.) and /etc/resolv.conf has no
#      "search" line (glibc would otherwise send name.fritz.box to the router).
#   3. RHEL family: sudo's secure_path lacks /usr/local/bin – symlink
#      /usr/sbin/mpvpn-pro so "sudo mpvpn-pro …" works.
set -u
MODE=check
LEAK=no
for a in "$@"; do
	case "$a" in
	--fix) MODE=fix ;;
	--revert) MODE=revert ;;
	--leaktest) LEAK=yes ;;
	-h | --help) sed -n '2,22p' "$0"; exit 0 ;;
	*) echo "unknown option $a (--fix, --revert, --leaktest)" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo mpvpn-hostcheck)" >&2; exit 2; }

BIN=/usr/local/bin/mpvpn-pro
DROPIN=/etc/systemd/resolved.conf.d/mpvpn.conf
ORIG=/etc/mpvpn/resolv.conf.link-orig
bad=0
ok()   { echo "  ok    $*"; }
warn() { echo "  FIX   $*"; bad=1; }
info() { echo "  info  $*"; }

. /etc/os-release 2>/dev/null || true
echo "MPVPN host check – ${PRETTY_NAME:-unknown system}"

if [ "${ID:-}" = alpine ]; then
	ok "Alpine Linux: reference platform, nothing to adjust (OpenRC, no systemd-resolved)"
	exit 0
fi

resolved_active() {
	command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null
}

# --- revert ---------------------------------------------------------------
if [ "$MODE" = revert ]; then
	rm -f "$DROPIN" && echo "removed $DROPIN"
	if grep -q '^# MPVPN' /etc/resolv.conf 2>/dev/null; then
		t=$(cat "$ORIG" 2>/dev/null)
		[ -n "$t" ] || t=../run/systemd/resolve/stub-resolv.conf
		ln -sf "$t" /etc/resolv.conf && echo "/etc/resolv.conf -> $t (restored)"
	fi
	resolved_active && systemctl restart systemd-resolved
	echo "done – the host's own DNS lookups no longer go through MPVPN"
	exit 0
fi

# --- 1 + 2: systemd-resolved ----------------------------------------------
echo "DNS (systemd-resolved):"
if resolved_active; then
	if [ -f "$DROPIN" ] && grep -q '^DNS=127.0.0.1' "$DROPIN" && grep -q '^Domains=~\.' "$DROPIN"; then
		ok "resolved asks MPVPN ($DROPIN)"
	elif [ "$MODE" = fix ]; then
		mkdir -p /etc/systemd/resolved.conf.d
		printf '# MPVPN: host DNS through the tunnel (mpvpn-hostcheck / install.sh)\n[Resolve]\nDNS=127.0.0.1\nDomains=~.\nDNSOverTLS=no\nDNSSEC=no\n' >"$DROPIN"
		systemctl restart systemd-resolved
		ok "set: resolved asks MPVPN ($DROPIN)"
	else
		warn "resolved does not ask MPVPN – the host's own lookups bypass the tunnel (mpvpn-hostcheck --fix)"
	fi
	# "search ." (only the root domain) is harmless
	if grep '^search' /etc/resolv.conf 2>/dev/null | grep -qv '^search[[:space:]]*\.[[:space:]]*$'; then
		if [ "$MODE" = fix ] && [ -L /etc/resolv.conf ] && readlink /etc/resolv.conf | grep -q 'systemd/resolve/stub-resolv.conf'; then
			mkdir -p /etc/mpvpn
			readlink /etc/resolv.conf >"$ORIG"
			printf '# MPVPN (mpvpn-hostcheck / install.sh): systemd-resolved stub without search domains\n# original: ln -sf %s /etc/resolv.conf\nnameserver 127.0.0.53\noptions edns0 trust-ad\n' "$(cat "$ORIG")" >/etc/resolv.conf.mpvpn
			mv -f /etc/resolv.conf.mpvpn /etc/resolv.conf
			ok "set: /etc/resolv.conf without search domains (old link in $ORIG)"
		elif [ "$MODE" = fix ]; then
			warn "/etc/resolv.conf has a search line but is not resolved's stub link – remove the search line by hand"
		else
			warn "/etc/resolv.conf has a search line ($(grep '^search' /etc/resolv.conf | cut -c8-)) – names can leak to the router as name.<domain> (mpvpn-hostcheck --fix)"
		fi
	else
		ok "/etc/resolv.conf without search domains"
	fi
else
	ok "systemd-resolved not active – MPVPN routes all DNS (port 53) into the tunnel itself"
fi

if command -v ss >/dev/null 2>&1; then
	if ss -lun 2>/dev/null | grep -q ':53 .*' && ss -lunp 2>/dev/null | grep ':53 ' | grep -q mpvpn-pro; then
		ok "MPVPN answers DNS: $(ss -lunp 2>/dev/null | grep mpvpn-pro | awk '{print $4}' | tr '\n' ' ')"
	elif pidof mpvpn-pro >/dev/null 2>&1; then
		warn "MPVPN runs but does not listen on port 53 – see the log (dns listen …); update to 2026.11.08.34 or later"
	else
		info "MPVPN is not running – DNS listener not checked"
	fi
fi

# --- 3: sudo path -----------------------------------------------------------
echo "Command path:"
sp=$(sudo -l 2>/dev/null | sed -n 's/.*secure_path=\([^,]*\).*/\1/p' | head -1 | tr -d '\\')
if [ -n "$sp" ] && ! echo ":$sp:" | grep -q ':/usr/local/bin:'; then
	if [ -e /usr/sbin/mpvpn-pro ]; then
		ok "sudo secure_path lacks /usr/local/bin, /usr/sbin/mpvpn-pro is there"
	elif [ "$MODE" = fix ]; then
		ln -s "$BIN" /usr/sbin/mpvpn-pro && ok "set: /usr/sbin/mpvpn-pro -> $BIN"
	else
		warn "\"sudo mpvpn-pro\" will not find the program (secure_path without /usr/local/bin) – mpvpn-hostcheck --fix"
	fi
else
	ok "\"sudo mpvpn-pro\" finds $BIN"
fi

# --- optional leak test -----------------------------------------------------
if [ "$LEAK" = yes ]; then
	echo "DNS leak test:"
	if ! command -v tcpdump >/dev/null 2>&1; then
		info "tcpdump missing (apt install tcpdump / dnf install tcpdump)"
	elif ! pidof mpvpn-pro >/dev/null 2>&1; then
		info "MPVPN is not running – nothing to test"
	else
		dev=$(ip -o route get 192.0.2.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')
		lan=$(ip -o -4 route show default table main 2>/dev/null | awk '{print $5; exit}')
		[ -n "$lan" ] && [ "$lan" != mpvpn0 ] || lan=$(ip -o link | awk -F': ' '$2!~/^(lo|mpvpn)/{print $2; exit}')
		f=$(mktemp)
		timeout 10 tcpdump -ni "$lan" -c 1 'udp port 53 or tcp port 53' >"$f" 2>/dev/null &
		sleep 1
		for n in wikipedia.org kernel.org debian.org; do getent hosts "$n" >/dev/null; done
		wait
		if grep -q ' IP ' "$f"; then
			warn "DNS left on $lan past the tunnel: $(head -1 "$f" | cut -c1-120)"
		else
			ok "no DNS on $lan while resolving (lookups go through MPVPN${dev:+, route via $dev})"
		fi
		rm -f "$f"
	fi
fi

if [ "$bad" = 1 ]; then
	echo "Something needs attention (see FIX)."
	exit 1
fi
echo "All fine."
