#!/bin/sh
# shellcheck disable=SC2319 # ok takes the result of the condition before it
# proxy-e2e.sh – the web proxy (docs/proxy.md) with the real binary: uplink per
# VLAN, isolation, refused local targets, cache, PAC file and DHCP option 252.
# Runs completely inside network namespaces (root); the host is not touched.
#
#   px-c50 LAN 192.168.50.10 ─┐
#   px-c10 VLAN 10, isolated ─┼─ px-box (MPVPN) ── px-world: SOCKS5 providers A and B,
#   px-c30 VLAN 30, no proxy ─┘                    web 203.0.113.1, DNS 198.51.100.10
#
# The VLANs are veth pairs named like VLAN interfaces, so no 8021q module is
# needed. The web server names the way a request came: A, B or WAN (a leak).
#
# Usage: BIN=./mpvpn-pro sh tests/proxy-e2e.sh   (ip, nft, python3, curl,
# busybox with udhcpc, optionally node for the PAC file)
set -u
BIN=$(readlink -f "${BIN:-./mpvpn-pro}")
W=$(mktemp -d)
pass=0
fail=0
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass + 1)); else echo "FAIL $2"; fail=$((fail + 1)); fi; }
is() { [ "$1" = "$2" ]; ok $? "$3 (got '$1')"; }
PIDS=
cleanup() {
	for p in $PIDS; do kill -9 "$p" 2>/dev/null; done
	for n in px-box px-world px-c50 px-c10 px-c30; do ip netns del $n 2>/dev/null; done
	rm -rf "/etc/netns/px-box" "$W"
}
trap cleanup EXIT
cd "$W" || exit 1

cat >world.py <<'PY'
import select, socket, struct, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
WAY = {"10.201.0.1": "A", "10.202.0.1": "B"}
def serve():
    count = [0]
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            count[0] += 1
            body = ("%s %s %d\n" % (WAY.get(self.client_address[0], "WAN"), self.headers.get("Host"), count[0])).encode()
            self.send_response(200)
            if "cache" in self.path: self.send_header("Cache-Control", "max-age=60")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    threading.Thread(target=dns, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
NAMES = {"site.example": "203.0.113.1", "inside.example": "192.168.50.10", "box.example": "10.10.0.1"}
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.51.100.10", 53))
    while True:
        q, a = s.recvfrom(4096); o, l = 12, []
        while q[o]: l.append(q[o+1:o+1+q[o]].decode()); o += 1 + q[o]
        t = struct.unpack(">H", q[o+1:o+3])[0]; ip = NAMES.get(".".join(l).lower())
        r = q[:2] + (b"\x81\x80" if ip else b"\x81\x83") + b"\0\1" + (b"\0\1" if ip and t == 1 else b"\0\0") + b"\0\0\0\0" + q[12:o+5]
        if ip and t == 1: r += b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip)
        s.sendto(r, a)
def rd(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b
def one(c, src):
    try:
        rd(c, rd(c, 2)[1]); c.sendall(b"\5\0")
        _, cmd, _, at = rd(c, 4)
        host = socket.inet_ntoa(rd(c, 4)) if at == 1 else rd(c, rd(c, 1)[0]).decode()
        port = struct.unpack(">H", rd(c, 2))[0]
        if cmd == 1:
            u = socket.create_connection((host, port), 5, (src, 0)); u.settimeout(None)
            c.sendall(b"\5\0\0\1" + b"\0" * 6)
            while True:
                for x in select.select([c, u], [], [])[0]:
                    d = x.recv(65536)
                    if not d: return
                    (u if x is c else c).sendall(d)
        me = c.getsockname()[0]
        r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind((me, 0))
        o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); o.bind((src, 0))
        c.sendall(b"\5\0\0\1" + socket.inet_aton(me) + struct.pack(">H", r.getsockname()[1])); peer = None
        while True:
            for x in select.select([c, r, o], [], [])[0]:
                if x is c:
                    if not c.recv(1): return
                elif x is r:
                    d, peer = r.recvfrom(65536); o.sendto(d[10:], (socket.inet_ntoa(d[4:8]), struct.unpack(">H", d[8:10])[0]))
                else:
                    d, f = o.recvfrom(65536); r.sendto(b"\0\0\0\1" + socket.inet_aton(f[0]) + struct.pack(">H", f[1]) + d, peer)
    except (OSError, EOFError): pass
    finally: c.close()
def socks(src, port):
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("172.30.1.2", port)); l.listen(64)
    while True: threading.Thread(target=one, args=(l.accept()[0], src), daemon=True).start()
serve() if sys.argv[1] == "serve" else socks(sys.argv[2], int(sys.argv[3]))
PY

for n in px-box px-world px-c50 px-c10 px-c30; do ip netns add $n && ip -n $n link set lo up; done
ip -n px-world link add up0 type veth peer name wan0 netns px-box
ip -n px-world addr add 172.30.1.2/30 dev up0 && ip -n px-world link set up0 up
for a in 10.201.0.1 10.202.0.1 198.51.100.10 203.0.113.1; do ip -n px-world addr add $a/32 dev lo; done
ip -n px-box addr add 172.30.1.1/30 dev wan0 && ip -n px-box link set wan0 up && ip -n px-box route add default via 172.30.1.2
link() { # NAMESPACE IFACE BOXADDR CLIENTADDR
	ip -n px-box link add "$2" type veth peer name eth0 netns "$1"
	ip -n px-box addr add "$3/24" dev "$2" && ip -n px-box link set "$2" up
	ip -n "$1" link set eth0 up && ip -n "$1" addr add "$4/24" dev eth0 && ip -n "$1" route add default via "$3"
}
link px-c50 lan0 192.168.50.1 192.168.50.10
link px-c10 lan0.10 10.10.0.1 10.10.0.5
link px-c30 lan0.30 10.30.0.1 10.30.0.5
mkdir -p /etc/netns/px-box && echo "nameserver 127.0.0.1" >/etc/netns/px-box/resolv.conf
ip netns exec px-world python3 world.py serve & PIDS="$PIDS $!"
ip netns exec px-world python3 world.py socks 10.201.0.1 1081 & A=$!; PIDS="$PIDS $A"
ip netns exec px-world python3 world.py socks 10.202.0.1 1082 & PIDS="$PIDS $!"
# a service in the LAN that the isolated VLAN must not reach
ip netns exec px-c50 python3 -m http.server 80 >/dev/null 2>&1 & PIDS="$PIDS $!"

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
proxy: {enabled: true, dhcp: true, networks: [lan, "10"]}
vlans:
  - {id: 10, name: IoT, parent: lan0, address: 10.10.0.1/24, uplinks: [provA], isolate: true,
     dhcp: {enabled: true, range_start: 10.10.0.100, range_end: 10.10.0.120}}
  - {id: 30, name: Gast, parent: lan0, address: 10.30.0.1/24, uplinks: [provB],
     dhcp: {enabled: true, range_start: 10.30.0.100, range_end: 10.30.0.120}}
EOF
export MPVPN_STATE_DIR="$W/state"
ip netns exec px-box "$BIN" -config "$W/config.yaml" >mpvpn.log 2>&1 & M=$!; PIDS="$PIDS $M"
for _ in $(seq 40); do grep -q "MPVPN running" mpvpn.log && break; sleep 0.5; done
grep -q "MPVPN running" mpvpn.log; ok $? "MPVPN running"
get() { n=$1; x=$2; shift 2; ip netns exec "$n" curl -s -m 8 --noproxy '' -x "http://$x:3128" "$@"; }
code() { get "$@" -o /dev/null -w '%{http_code}'; }
for _ in $(seq 20); do get px-c10 10.10.0.1 http://site.example/ | grep -q '^A' && break; sleep 0.5; done

many() { for _ in 1 2 3 4 5 6 7 8; do get "$@"; done | awk '{print $1}' | sort -u | tr '\n' ' '; }
is "$(many px-c50 192.168.50.1 -p http://site.example/)" "A B " "LAN: tunnels through both providers"
is "$(many px-c10 10.10.0.1 http://site.example/)" "A " "VLAN 10: HTTP only through provider A"
is "$(many px-c10 10.10.0.1 -p http://site.example/)" "A " "VLAN 10: tunnel (CONNECT) only through provider A"
is "$(many px-c10 10.10.0.1 -p http://203.0.113.1/)" "A " "VLAN 10: tunnel to a bare address only through provider A"
is "$(code px-c30 10.30.0.1 http://site.example/)" 403 "VLAN 30 may not use the proxy"
is "$(code px-c30 10.10.0.1 http://site.example/)" 403 "VLAN 30 may not use it through another address of the box"

for u in http://192.168.50.10/ http://10.10.0.1:8443/ http://127.0.0.1:8080/ http://inside.example/ http://box.example:8080/ http://172.30.1.2:1081/; do
	is "$(code px-c10 10.10.0.1 "$u")" 403 "isolated VLAN 10: $u refused"
done
ip netns exec px-c50 curl -sk -m 5 https://192.168.50.1:8443/setup | grep -qi mpvpn; ok $? "admin UI is there (LAN)"
! ip netns exec px-c10 curl -sk -m 2 https://10.10.0.1:8443/setup >/dev/null; ok $? "admin UI still closed for the isolated VLAN 10"
! ip netns exec px-world curl -s -m 2 http://172.30.1.1:3128/proxy.pac --interface 203.0.113.1 >/dev/null; ok $? "proxy not reachable from the internet"

a=$(get px-c10 10.10.0.1 http://site.example/cache)
is "$(get px-c10 10.10.0.1 http://site.example/cache)" "$a" "second request answered from the cache"
b=$(get px-c50 192.168.50.1 http://site.example/cache)
test -n "$b" && test "$a" != "$b"; ok $? "the LAN does not get VLAN 10's cached answer"

ip netns exec px-c10 curl -s -m 5 http://10.10.0.1:3128/wpad.dat >pac.js
grep -q 'PROXY 10.10.0.1:3128' pac.js; ok $? "PAC file names the box's address in VLAN 10"
if command -v node >/dev/null; then
	cat >pac.test.js <<'JS'
const vm = require('vm'), c = { isPlainHostName: h => !h.includes('.'), dnsDomainIs: (h, d) => h.endsWith(d) };
vm.createContext(c); vm.runInContext(require('fs').readFileSync('pac.js', 'utf8'), c);
const f = h => vm.runInContext('FindProxyForURL("http://x/",' + JSON.stringify(h) + ')', c);
console.log(['nas', 'nas.lan', '192.168.50.10', '10.1.2.3', '172.20.0.1', 'localhost'].every(h => f(h) === 'DIRECT') &&
  ['Site.example', '203.0.113.1', '172.32.0.1', '10.example.com'].every(h => f(h) === 'PROXY 10.10.0.1:3128') ? 'good' : 'bad');
JS
	is "$(node pac.test.js)" good "PAC file: local names and addresses direct, the rest through the proxy"
fi
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" = bound ] && echo "$wpad" >"%s/wpad.$router"\nexit 0\n' "$W" >udhcpc.sh && chmod 755 udhcpc.sh
for n in 10 30; do ip netns exec px-c$n timeout 15 busybox udhcpc -i eth0 -n -q -t 4 -T 2 -O wpad -s "$W/udhcpc.sh" >dhcp$n.log 2>&1; done
is "$(cat wpad.10.10.0.1 2>/dev/null)" "http://10.10.0.1:3128/wpad.dat" "DHCP hands out the PAC address in VLAN 10"
test -f wpad.10.30.0.1; ok $? "VLAN 30 did get a lease"
is "$(cat wpad.10.30.0.1 2>/dev/null)" "" "DHCP announces nothing in VLAN 30"

# names the DNS blocker blocks
ip netns exec px-box "$BIN" -config "$W/config.yaml" -set dns_sinkhole_lists=- -set dns_sinkhole_deny=site.example -set dns_sinkhole=yes >/dev/null; sleep 2
is "$(code px-c10 10.10.0.1 http://site.example/cache)" 502 "DNS blocker: blocked name refused, although cached"
is "$(code px-c10 10.10.0.1 -p http://site.example/)" 000 "DNS blocker: no tunnel to a blocked name"
ip netns exec px-box "$BIN" -config "$W/config.yaml" -set dns_sinkhole=no >/dev/null; sleep 2
is "$(code px-c10 10.10.0.1 http://site.example/)" 200 "DNS blocker off: reachable again"

# changed config file and reload
sed -i 's/networks: \[lan, "10"\]/networks: [all]/' config.yaml; kill -HUP $M; sleep 2
is "$(code px-c30 10.30.0.1 http://site.example/)" 200 "reload: networks of the config file apply"

# provider A gone: VLAN 10 must not leave through B or the WAN
kill -9 $A; sleep 5
is "$(code px-c10 10.10.0.1 http://site.example/)" 502 "provider A down: VLAN 10 gets an error, not another way out"
is "$(many px-c50 192.168.50.1 http://site.example/)" "B " "provider A down: the LAN uses B"

# live change from the shell
ip netns exec px-box "$BIN" -config "$W/config.yaml" -set proxy_port=8118 -set proxy_networks=all >/dev/null; sleep 2
is "$(ip netns exec px-c30 curl -s -m 5 -x http://10.30.0.1:8118 http://site.example/ | awk '{print $1}')" B "shell: new port and all networks apply live"
is "$(code px-c50 192.168.50.1 http://site.example/)" 000 "shell: the old port is closed"
ip netns exec px-box "$BIN" -config "$W/config.yaml" -set proxy_port=22 >/dev/null; sleep 2
! ip netns exec px-box ss -Hltn 'sport = :22' | grep -q .; ok $? "the SSH port is refused, even while sshd is not running"
ip netns exec px-box "$BIN" -config "$W/config.yaml" -set proxy_port=8118 >/dev/null; sleep 2
ip netns exec px-c50 curl -s -m 3 http://192.168.50.1:8118/proxy.pac >/dev/null; ok $? "runs again with a free port"
ip netns exec px-box "$BIN" -config "$W/config.yaml" -set proxy=no >/dev/null; sleep 2
! ip netns exec px-c50 curl -s -m 3 http://192.168.50.1:8118/proxy.pac >/dev/null; ok $? "shell: proxy off"

[ $fail -eq 0 ] || tail -"${LOG:-30}" mpvpn.log
echo "--- $pass passed, $fail failed"
[ $fail -eq 0 ]
