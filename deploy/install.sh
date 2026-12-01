#!/bin/sh
# Install mpvpn-pro as a service. Detects OpenRC (Alpine) or systemd.
#   ./deploy/install.sh [path-to-mpvpn-pro]
set -eu
PREFIX="${PREFIX:-/usr/local}"
BIN_SRC="${1:-}"
if [ -z "$BIN_SRC" ]; then
  if [ -x ./mpvpn-pro ]; then BIN_SRC=./mpvpn-pro
  elif [ -x ./build/mpvpn-pro ]; then BIN_SRC=./build/mpvpn-pro
  else
    echo "usage: $0 [path-to-mpvpn-pro]" >&2
    exit 1
  fi
fi
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
HERE=$(dirname "$0")

install -d -m 0700 /etc/mpvpn /var/lib/mpvpn
install -d "$PREFIX/bin"
# "mpvpn-pro -install" run from the target path itself: nothing to copy.
if [ "$(readlink -f "$BIN_SRC")" != "$(readlink -f "$PREFIX/bin/mpvpn-pro" 2>/dev/null)" ]; then
  install -m 0755 "$BIN_SRC" "$PREFIX/bin/mpvpn-pro"
fi
# RHEL family: sudo's secure_path has no /usr/local/bin – "sudo mpvpn-pro …"
# must still work (the symlink follows signed updates of the real file).
[ "$PREFIX" = /usr/local ] && [ ! -e /usr/sbin/mpvpn-pro ] && ln -s "$PREFIX/bin/mpvpn-pro" /usr/sbin/mpvpn-pro 2>/dev/null || true

# A binary linked against glibc does not start on Alpine (musl).
if ! "$PREFIX/bin/mpvpn-pro" -version >/dev/null 2>&1; then
  echo "error: $PREFIX/bin/mpvpn-pro does not run here – build it static: make build (CGO_ENABLED=0)" >&2
  exit 1
fi

# --- packages: policy routing (iproute2) and the kill switch (nftables) ----
# BusyBox ip cannot do the policy routing MPVPN needs.
need_pkgs() {
  _n=""
  ip -V 2>/dev/null | grep -q iproute2 || _n="$_n iproute2"
  command -v nft >/dev/null 2>&1 || _n="$_n nftables"
  command -v sysctl >/dev/null 2>&1 || _n="$_n procps"   # minimal Debian/RHEL images
  # TLS to VPN providers and GitHub (updates) needs the CA bundle.
  [ -s /etc/ssl/certs/ca-certificates.crt ] || [ -s /etc/pki/tls/certs/ca-bundle.crt ] || [ -s /etc/ssl/ca-bundle.pem ] || _n="$_n ca-certificates"
  echo "$_n"
}
need=$(need_pkgs)
# shellcheck disable=SC2046,SC2086 # package lists are split on purpose
if [ -n "$need" ]; then
  if command -v apk >/dev/null 2>&1; then
    apk add --no-cache $need
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q $need
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q $(echo "$need" | sed 's/iproute2/iproute/; s/procps/procps-ng/')
  elif command -v zypper >/dev/null 2>&1; then
    zypper -n install $need
  fi
  need=$(need_pkgs)
  [ -z "$need" ] || echo "warning: please install:$need (capture mode and the kill switch need them)" >&2
fi

# IPv6 stays off for good (MPVPN is IPv4-only): applied now and on every boot.
install -d /etc/sysctl.d
install -m 0644 "$HERE/90-mpvpn-disable-ipv6.conf" /etc/sysctl.d/90-mpvpn-disable-ipv6.conf
if [ -d /proc/sys/net/ipv6 ]; then
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -q -p /etc/sysctl.d/90-mpvpn-disable-ipv6.conf || { echo "error: could not disable IPv6" >&2; exit 1; }
  else
    for k in all default lo; do echo 1 >"/proc/sys/net/ipv6/conf/$k/disable_ipv6" || { echo "error: could not disable IPv6" >&2; exit 1; }; done
  fi
fi

# --- distribution specifics (Debian/Ubuntu/RHEL family) ----------------------
host_checks() {
  # systemd-resolved: its stub on 127.0.0.53:53 blocks a wildcard DNS listener
  # (dns.local ":53" / LAN address in gateway mode). MPVPN's default
  # 127.0.0.1:53 works next to it.
  # systemd-resolved (host DNS through the tunnel, resolv.conf without
  # search) and the sudo path on RHEL: same logic as mpvpn-hostcheck,
  # installed for later checks (mpvpn-hostcheck, --revert undoes the DNS part).
  install -D -m 0755 "$HERE/mpvpn-hostcheck.sh" /usr/sbin/mpvpn-hostcheck
  if [ "${MPVPN_RESOLVED:-yes}" = yes ]; then
    /usr/sbin/mpvpn-hostcheck --fix | sed 's/^/  /'
  else
    echo "note: MPVPN_RESOLVED=no – systemd-resolved unchanged; the host's own DNS may bypass the tunnel (check: mpvpn-hostcheck)"
  fi
  # firewalld: the admin ports must be reachable from the LAN. MPVPN's own
  # nftables tables (inet mpvpn*) live next to firewalld's.
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "${MPVPN_FIREWALLD:-yes}" = yes ]; then
      for p in 9090/tcp 8443/tcp 53/udp 53/tcp 67/udp; do
        firewall-cmd -q --permanent --add-port="$p" || true
      done
      firewall-cmd -q --reload || true
      echo "firewalld: opened 9090/tcp (setup), 8443/tcp (admin UI), 53 (DNS), 67/udp (DHCP) – MPVPN_FIREWALLD=no skips this"
    else
      echo "note: firewalld is active – open 9090/tcp and 8443/tcp yourself" >&2
    fi
  fi
  # SELinux: the unit runs as unconfined_service_t; restore the file labels
  # of what we installed.
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" != Disabled ]; then
    command -v restorecon >/dev/null 2>&1 && restorecon -R "$PREFIX/bin/mpvpn-pro" /etc/mpvpn /var/lib/mpvpn /etc/systemd/system/mpvpn*.service 2>/dev/null || true
    echo "SELinux: $(getenforce) – file labels restored"
  fi
}

if command -v openrc-run >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
  # Alpine / OpenRC (packages: see above).
  install -m 0755 "$HERE/mpvpn-firewall.initd" /etc/init.d/mpvpn-firewall
  rc-update add mpvpn-firewall boot >/dev/null 2>&1 || true
  # Applies /etc/sysctl.d at boot; part of the boot runlevel on normal installs.
  rc-update add sysctl boot >/dev/null 2>&1 || true
  # WAN fingerprint (random MAC, DHCP identity) before networking; a no-op
  # unless the fingerprint: section of the config is set.
  install -m 0755 "$HERE/mpvpn-fingerprint.initd" /etc/init.d/mpvpn-fingerprint
  install -m 0755 "$HERE/mpvpn-dhcp-hostname" /usr/local/bin/mpvpn-dhcp-hostname
  if [ -f "$HERE/mpvpn-update.sh" ]; then install -Dm 0644 "$HERE/mpvpn-update.sh" /etc/profile.d/mpvpn-update.sh; fi
  rc-update add mpvpn-fingerprint boot >/dev/null 2>&1 || true
  install -m 0755 "$HERE/mpvpn.initd" /etc/init.d/mpvpn
  [ -f /etc/conf.d/mpvpn ] || install -m 0644 "$HERE/mpvpn.confd" /etc/conf.d/mpvpn
  rc-update add mpvpn default
  echo "Installed (OpenRC). First start runs the setup wizard on LAN:9090"
  echo "  rc-service mpvpn start && tail -f /var/log/mpvpn.log"
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  install -m 0644 "$HERE/mpvpn.service" /etc/systemd/system/mpvpn.service
  install -m 0644 "$HERE/mpvpn-firewall.service" /etc/systemd/system/mpvpn-firewall.service
  install -m 0644 "$HERE/mpvpn-fingerprint.service" /etc/systemd/system/mpvpn-fingerprint.service
  systemctl daemon-reload
  if [ -f "$HERE/mpvpn-update.sh" ]; then install -Dm 0644 "$HERE/mpvpn-update.sh" /etc/profile.d/mpvpn-update.sh; fi
  systemctl enable mpvpn-firewall mpvpn-fingerprint mpvpn
  host_checks
  echo "Installed (systemd). First start runs the setup wizard on LAN:9090"
  echo "  systemctl start mpvpn && journalctl -u mpvpn -f"
else
  echo "Installed $PREFIX/bin/mpvpn-pro; no OpenRC or systemd found – start it yourself:" >&2
  echo "  mpvpn-pro -config /etc/mpvpn/config.vault" >&2
fi
