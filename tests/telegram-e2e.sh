#!/bin/sh
# shellcheck disable=SC2319 # ok takes the result of the condition before it
# telegram-e2e.sh – the Telegram proxy (docs/telegram-proxy.md) with the real
# binary, a stand-in for Telegram, a phone with WireGuard and a real browser as
# Telegram's WebView. Runs completely inside network namespaces (root).
#
#   tg-lan 192.168.50.10 ── tg-box (MPVPN) ── tg-world: providers A and B (SOCKS5),
#                                             Telegram, the phone outside
#
# Usage: BIN=./mpvpn-pro sh tests/telegram-e2e.sh   (ip, nft, go, curl, openssl;
# optionally node with playwright for the access from outside)
set -u
BIN=$(readlink -f "${BIN:-./mpvpn-pro}")
HERE=$(readlink -f "$(dirname "$0")")
W=$(mktemp -d)
pass=0
fail=0
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass + 1)); else echo "FAIL $2"; fail=$((fail + 1)); fi; }
is() { [ "$1" = "$2" ]; ok $? "$3 (got '$1')"; }
PIDS=
cleanup() {
	for p in $PIDS; do kill -9 "$p" 2>/dev/null; done
	for n in tg-box tg-world tg-lan; do ip netns del $n 2>/dev/null; done
	rm -rf /etc/netns/tg-box "$W"
}
trap cleanup EXIT
(cd "$HERE/.." && go build -o "$W/tool" tests/telegram/tool.go) || exit 1
cd "$W" || exit 1

for n in tg-box tg-world tg-lan; do ip netns add $n && ip -n $n link set lo up; done
ip -n tg-world link add up0 type veth peer name wan0 netns tg-box
ip -n tg-world addr add 172.30.1.2/30 dev up0 && ip -n tg-world link set up0 up
for a in 10.201.0.1 10.202.0.1 198.51.100.10 203.0.113.1 149.154.167.51 149.154.167.91; do ip -n tg-world addr add $a/32 dev lo; done
ip -n tg-box addr add 172.30.1.1/30 dev wan0 && ip -n tg-box link set wan0 up && ip -n tg-box route add default via 172.30.1.2
ip -n tg-box link add lan0 type veth peer name eth0 netns tg-lan
ip -n tg-box addr add 192.168.50.1/24 dev lan0 && ip -n tg-box link set lan0 up
ip -n tg-lan link set eth0 up && ip -n tg-lan addr add 192.168.50.10/24 dev eth0 && ip -n tg-lan route add default via 192.168.50.1
mkdir -p /etc/netns/tg-box && echo "nameserver 127.0.0.1" >/etc/netns/tg-box/resolv.conf
ip netns exec tg-world ./tool world & PIDS="$PIDS $!"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=tg.example.org -addext subjectAltName=DNS:tg.example.org 2>/dev/null

cat >config.yaml <<EOF
tun: {name: mpvpn0, mtu: 1420, address: 10.99.0.1/24, capture_default_route: true}
strategy: wrr
listen: 127.0.0.1:8080
dns: {local: "0.0.0.0:53", tunnel_dns: "198.51.100.10:53"}
health: {probe: "198.51.100.10:80", interval: 2s, timeout: 1s, fail_threshold: 2}
admin: {enabled: true, listen: ":8443", tls: true, db_path: $W/a.db, master_key: $W/m.key}
updates: {check: false}
templates: {disabled: true}
geo: {disabled: true}
uplinks:
  - {name: provA, conf: "[SOCKS5]\nServer = 172.30.1.2:1081"}
  - {name: provB, conf: "[SOCKS5]\nServer = 172.30.1.2:1082"}
EOF
export MPVPN_STATE_DIR="$W/state"
ip netns exec tg-box "$BIN" -config "$W/config.yaml" >mpvpn.log 2>&1 & M=$!; PIDS="$PIDS $M"
for _ in $(seq 60); do grep -q "MPVPN running" mpvpn.log && break; sleep 0.5; done
grep -q "MPVPN running" mpvpn.log; ok $? "MPVPN running"
cli() { ip netns exec tg-box "$BIN" -config "$W/config.yaml" "$@"; }
r=
DC=149.154.167.51:443
phone() { c=$1; shift; ip netns exec tg-world ./tool "$c" phone.conf "$@"; }
lan() { ip netns exec tg-lan ./tool socks 192.168.50.1:1080 "$@"; }

is "$(lan $DC)" closed "off from the start"
cli -set rw_wg=yes -set rw_wg_endpoint=172.30.1.1 -set tg_mode=vpn -set tg_vpn_uplinks=provA >/dev/null
cli -rw-add Handy >phone.conf 2>/dev/null; sleep 3
for _ in 1 2 3 4; do r="$r$(phone wg 10.255.78.1:1080 $DC)"; done
is "$r" "A eeeeeeee 2 helloA eeeeeeee 2 helloA eeeeeeee 2 helloA eeeeeeee 2 hello" "phone in the tunnel: always through provider A"
is "$(phone wg 10.255.78.1:1080 203.0.113.1:443)" "refused 2" "other addresses on the internet refused"
is "$(phone wg 10.255.78.1:1080 192.168.50.10:443)" "refused 2" "home network refused"
is "$(phone wg 10.255.78.1:1080 149.154.167.51:22)" "refused 2" "other ports refused"
is "$(phone wgtcp 10.255.78.1:8443)" closed "admin interface stays closed for the phone"
is "$(lan $DC)" closed "closed for the LAN"
! ip netns exec tg-world curl -s -m 2 --noproxy 172.30.1.1 telnet://172.30.1.1:1080 --interface 203.0.113.1 </dev/null; ok $? "closed from the internet"
cli -set tg_lan=yes >/dev/null; sleep 2
is "$(lan $DC)" "A eeeeeeee 2 hello" "LAN after it was allowed"
! ip netns exec tg-world curl -s -m 2 --noproxy 172.30.1.1 telnet://172.30.1.1:1080 --interface 203.0.113.1 </dev/null; ok $? "still closed from the internet"
cli -set tg_lan=no -set tg_vpn_uplinks=provB >/dev/null; sleep 2
is "$(phone wg 10.255.78.1:1080 $DC)" "B eeeeeeee 2 hello" "other tunnel chosen live"

if NODE_PATH=${NODE_PATH:-$(npm root -g 2>/dev/null)} && export NODE_PATH && node -e 'require("playwright")' 2>/dev/null; then
	out() { ip netns exec tg-world node "$HERE/telegram/browser.js" "$@"; }
	site() { ip netns exec tg-world curl -sk -m 5 --noproxy tg.example.org --resolve tg.example.org:443:172.30.1.1 "https://tg.example.org$1" -o "$2" -w '%{http_code}'; }
	cli -set rw_h3=yes -set rw_h3_domain=tg.example.org -set rw_h3_cert="$W/c.pem" -set rw_h3_key="$W/k.pem" -set tg_mode=both -set tg_web_uplinks=provA >/dev/null
	A=$(cli -tg-add Anna 2>/dev/null); B=$(cli -tg-add Ben -tg-days 7 2>/dev/null); sleep 3
	cli -tg-list | grep -q '^Ben '; ok $? "both accesses listed"
	is "$(out "$A" 172.30.1.1 msg:2 msg:-4 big:8 msg:99 | tr '\n' ';')" "A eeeeeeee 2 hello;A eeeeeeee -4 hello;same;closed;" "browser from outside: messages and 8 MiB each way through provider A"
	P=$(echo "$A" | sed 's/.*%2F\([a-z0-9]*\)&.*/\1/')
	is "$(site / root.html) $(site "/$P/" p1.html) $(site /nothing p2.html)" "200 404 404" "strangers get the website"
	cmp -s p1.html p2.html; ok $? "the secret path looks like any other missing page"
	is "$(out "$A" 172.30.1.1 msg:2 "sh:ip netns exec tg-box $BIN -config $W/config.yaml -tg-remove Anna" lost | tr '\n' ';')" "A eeeeeeee 2 hello;closed;" "removed access: its connection ends at once"
	is "$(out "$A" 172.30.1.1 msg:2)" "website 404" "removed access: only the website is left"
	is "$(out "$B" 172.30.1.1 msg:2)" "A eeeeeeee 2 hello" "the other access still works"
	cli -set tg_web_uplinks=gone >/dev/null; sleep 2
	is "$(out "$B" 172.30.1.1 msg:2)" closed "chosen tunnel missing: nothing goes out"
	cli -set tg_web_fallback=yes >/dev/null; sleep 2
	case "$(out "$B" 172.30.1.1 msg:2)" in [AB]" eeeeeeee 2 hello") true ;; *) false ;; esac; ok $? "with the fallback: another VPN tunnel"
	is "$(phone wg 10.255.78.1:1080 $DC)" "B eeeeeeee 2 hello" "both modes at the same time"
	cli -set tg_mode=vpn >/dev/null; sleep 2
	is "$(out "$B" 172.30.1.1 msg:2)" "website 404" "access from outside switched off"
else
	echo "SKIP access from outside (node with playwright is missing)"
fi
cli -set tg_mode=off >/dev/null; sleep 2
is "$(phone wg 10.255.78.1:1080 $DC)" closed "switched off"
if grep -Ei 'secret=|149\.154' mpvpn.log; then false; else true; fi; ok $? "log names neither keys nor destinations"

[ $fail -eq 0 ] || tail -"${LOG:-30}" mpvpn.log
echo "--- $pass passed, $fail failed"
[ $fail -eq 0 ]
