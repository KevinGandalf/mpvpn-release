#!/bin/bash
# Live test of a normal install on one distribution (run as root on a fresh VM).
#
#   distro-live.sh NAME
#
# Expects in /tmp/dt: mpvpn-pro (built with an OLD version, e.g.
# VERSION=2026.11.08.20, so the update from the update server is tested),
# deploy/ (from this repo) and config-NAME.yaml with two WireGuard uplinks to
# a test server ($WGSRV) that runs an echo service on 10.77.0.1:8000 (answers
# with the source address – 10.77/10.78 = came through the tunnel) and NATs to
# the internet. updates.url in the config points at the update server.
# Checks: install.sh, service, multipath, routing, tunnel exit, DNS + leak,
# kill switch on stop, panic, update check + signed update + service after it.
# Results 08.11.2026: Debian 13, Ubuntu 24.04, AlmaLinux 10 – 18/18 each
# (docs/support-matrix.md).
N=$1; cd /tmp/dt; pass=0; fail=0; WGSRV=${WGSRV:-192.168.178.64}
ok(){ if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass+1)); else echo "FAIL $2"; fail=$((fail+1)); fi; }
sed -i "s/192.168.178.62:/$WGSRV:/" config-$N.yaml
command -v tcpdump >/dev/null || { apt-get install -qy tcpdump >/dev/null 2>&1 || dnf -qy install tcpdump >/dev/null 2>&1; }
./deploy/install.sh ./mpvpn-pro > install.log 2>&1; ok $? "install.sh ($(grep -o 'Installed ([a-z]*)' install.log))"
command -v nft >/dev/null; ok $? "nftables installed"
[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 1 ]; ok $? "IPv6 off"
install -m 600 config-$N.yaml /etc/mpvpn/config.vault
systemctl restart mpvpn; sleep 12
systemctl is-active -q mpvpn; ok $? "service active (systemd)"
[ "$(journalctl -u mpvpn --since -1min | grep -c 'health: uplink up')" -ge 2 ]; ok $? "both uplinks up (multipath)"
ip route get 1.1.1.1 | grep -q mpvpn0; ok $? "default route via mpvpn0"
src=$(curl -s -m 8 http://10.77.0.1:8000/); echo "  echo server sees: $src"; echo "$src" | grep -q '^10\.7[78]\.'; ok $? "traffic leaves through the tunnel"
curl -s -m 10 -o /dev/null https://1.1.1.1; ok $? "internet through the tunnels"
getent hosts example.com >/dev/null; ok $? "host DNS resolves (system resolver)"
if command -v tcpdump >/dev/null; then
  gw=$(ip route show table main | awk '/^default/{print $5; exit}'); [ -n "$gw" ] || gw=$(ip -o link | awk -F': ' '$2!~/lo|mpvpn/{print $2; exit}')
  timeout 8 tcpdump -ni "$gw" -c 1 'udp port 53 or tcp port 53' > dnsleak.log 2>/dev/null & sleep 1
  getent hosts wikipedia.org >/dev/null; getent hosts debian.org >/dev/null; getent hosts kernel.org >/dev/null; wait
  ! grep -q "IP " dnsleak.log; ok $? "no DNS leak on $gw (host lookups go through MPVPN)"
fi
systemctl stop mpvpn; sleep 2
! curl -s -m 6 -o /dev/null https://1.1.1.1; ok $? "kill switch: no internet while stopped"
systemctl start mpvpn; sleep 12
curl -s -m 10 -o /dev/null https://1.1.1.1; ok $? "internet again after start"
/usr/local/bin/mpvpn-pro -panic >/dev/null 2>&1; sleep 3
journalctl -u mpvpn --since -1min | grep -q PANIC; ok $? "panic (-panic) received"
! curl -s -m 6 -o /dev/null https://1.1.1.1; ok $? "panic: traffic cut"
systemctl restart mpvpn; sleep 12
curl -s -m 10 -o /dev/null https://1.1.1.1; ok $? "recovered after restart"
/usr/local/bin/mpvpn-pro -update-check -config /etc/mpvpn/config.vault > upd.log 2>&1; grep -q "2026.11.08" upd.log; ok $? "update check: $(grep -o '2026\.11\.08\.[0-9]*' upd.log | tail -1)"
/usr/local/bin/mpvpn-pro -update-apply -config /etc/mpvpn/config.vault > upa.log 2>&1; sleep 15
v=$(/usr/local/bin/mpvpn-pro -version 2>/dev/null | tail -1 | awk '{print $2}'); echo "  version now: $v"
[ "$v" != "2026.11.08.20" ] && [ -n "$v" ]; ok $? "signed update installed"
systemctl is-active -q mpvpn && sleep 8 && curl -s -m 10 -o /dev/null https://1.1.1.1; ok $? "service runs after update"
echo "RESULT $N: $pass passed, $fail failed"
