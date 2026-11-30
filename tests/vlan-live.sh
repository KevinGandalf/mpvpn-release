#!/bin/sh
# vlan-live.sh – live test of VLANs, routing per VLAN, admin VLAN, isolation,
# DHCP per VLAN and client discovery on one Linux host (root, a fresh VM:
# the test loads MPVPN's kill switch and policy routing on it).
#
#   provider A (netns provA)  wg0 10.201.0.1 ─┐         ┌─ trunk0 (untagged LAN 192.168.50.1)
#   provider B (netns provB)  wg0 10.202.0.1 ─┤ MPVPN   ├─ trunk0.10  VLAN 10 "IoT"   → provA only, isolated
#   both: 198.51.100.10 (HTTP "provider X",  │ (root)  ├─ trunk0.20  VLAN 20 "Buero" → provB only, admin VLAN
#         DNS answering 203.0.113.1 / .2)    ┘         └─ trunk0.99  foreign VLAN (must stay untouched)
#
#   switch side: netns cU (untagged client on trunk0-p), VLAN 10 and 20 devices
#   of trunk0-p moved into netns c10 and c20 (DHCP from MPVPN).
#
# Usage: BIN=./mpvpn-pro sh tests/vlan-live.sh   (needs ip, nft, wg, python3,
# busybox udhcpc, curl, nslookup; kernel with 8021q and wireguard).
# docs/vlan.md.
set -u
BIN=${BIN:-./mpvpn-pro}
W=${W:-/tmp/vlt}
pass=0
fail=0
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass + 1)); else echo "FAIL $2"; fail=$((fail + 1)); fi; }

cleanup() {
	[ -f "$W/mpvpn.pid" ] && kill "$(cat "$W/mpvpn.pid")" 2>/dev/null && sleep 2
	pkill -f "$W/srv.py" 2>/dev/null
	for ns in provA provB cU c10 c20; do ip netns del $ns 2>/dev/null; done
	for l in wanA wanB trunk0 trunk0.99; do ip link del $l 2>/dev/null; done
	for t in mpvpn mpvpn_in mpvpn_ipv6 mpvpn_mark mpvpn_ttl; do nft delete table inet $t 2>/dev/null; done
	for p in 32762 32763 32764 32765; do while ip rule del priority $p 2>/dev/null; do :; done; done
	ip route flush table 23900 2>/dev/null
	rm -rf /etc/netns/c10 /etc/netns/c20 /etc/netns/cU
}
cleanup
umask 077
rm -rf "$W" && mkdir -p "$W" && cd "$W" || exit 1
BIN=$(cd - >/dev/null && readlink -f "$BIN")
modprobe 8021q 2>/dev/null
modprobe tun 2>/dev/null
[ -c /dev/net/tun ] || { mkdir -p /dev/net && mknod /dev/net/tun c 10 200; }
modprobe wireguard 2>/dev/null

# --- helper servers: HTTP echo, DNS (A record), mDNS (PTR) ------------------
cat >srv.py <<'PY'
import socket, struct, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
mode = sys.argv[1]

def qname(b, o):
    labels = []
    while b[o]:
        n = b[o]; labels.append(b[o+1:o+1+n].decode()); o += 1 + n
    return ".".join(labels), o + 1

def enc(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0"

def dns(addr, port, answer):  # answer(name, qtype) -> (type, rdata) or None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))  # a bound address: replies come from it, not from wg0
    while True:
        b, a = s.recvfrom(1500)
        try:
            name, o = qname(b, 12); qt = struct.unpack("!H", b[o:o+2])[0]
        except Exception:
            continue
        r = answer(name, qt)
        hdr = b[:2] + struct.pack("!HHHHH", 0x8400, 1, 1 if r else 0, 0, 0)
        out = hdr + b[12:o+4]
        if r:
            t, rd = r
            out += b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 60, len(rd)) + rd
        s.sendto(out, a)

if mode == "provider":   # srv.py provider NAME LASTOCTET
    name, last = sys.argv[2], int(sys.argv[3])
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = ("provider %s %s\n" % (name, self.client_address[0])).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    threading.Thread(target=dns, args=("198.51.100.10", 53, lambda n, t: (1, bytes([203, 0, 113, last])) if t == 1 else None), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
elif mode == "mdns":     # srv.py mdns HOSTNAME SERVICE
    host, svc = sys.argv[2], sys.argv[3]
    def ans(n, t):
        if t == 12 and n.endswith("in-addr.arpa"): return (12, enc(host + ".local"))
        if t == 12 and n == "_services._dns-sd._udp.local": return (12, enc(svc + ".local"))
    dns("0.0.0.0", 5353, ans)
elif mode == "listen":   # srv.py listen PORT – stands in for the admin UI
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Length", "6"); self.end_headers(); self.wfile.write(b"admin\n")
        def log_message(self, *a): pass
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[2])), H).serve_forever()
PY

# --- providers --------------------------------------------------------------
for X in A B; do
	i=1; [ $X = B ] && i=2
	ns=prov$X
	ip netns add $ns
	ip link add wan$X type veth peer name wan$X-p
	ip link set wan$X-p netns $ns
	ip addr add 172.30.$i.1/30 dev wan$X && ip link set wan$X up
	ip -n $ns addr add 172.30.$i.2/30 dev wan$X-p
	ip -n $ns link set wan$X-p up && ip -n $ns link set lo up
	ip -n $ns addr add 198.51.100.10/32 dev lo
	wg genkey >s$X.key && wg pubkey <s$X.key >s$X.pub
	wg genkey >c$X.key && wg pubkey <c$X.key >c$X.pub
	ip -n $ns link add wg0 type wireguard
	ip netns exec $ns wg set wg0 listen-port 51820 private-key s$X.key peer "$(cat c$X.pub)" allowed-ips 10.20$i.0.2/32
	ip -n $ns addr add 10.20$i.0.1/24 dev wg0 && ip -n $ns link set wg0 up
	ip netns exec $ns python3 "$W/srv.py" provider $X $i >/dev/null 2>&1 &
done

# --- switch side: untagged client, VLAN clients ------------------------------
ip link add trunk0 type veth peer name trunk0-p
ip addr add 192.168.50.1/24 dev trunk0 && ip link set trunk0 up
for ns in cU c10 c20; do ip netns add $ns; mkdir -p /etc/netns/$ns; : >/etc/netns/$ns/resolv.conf; ip -n $ns link set lo up; done
ip link set trunk0-p netns cU
ip -n cU addr add 192.168.50.10/24 dev trunk0-p && ip -n cU link set trunk0-p up && ip -n cU route add default via 192.168.50.1
echo "nameserver 192.168.50.1" >/etc/netns/cU/resolv.conf
for v in 10 20; do
	ip -n cU link add link trunk0-p name v$v type vlan id $v
	ip -n cU link set v$v netns c$v
	ip -n c$v link set v$v address b8:27:eb:$v:00:01
	ip -n c$v link set v$v up
done
# a VLAN the admin made by hand: MPVPN must leave it alone
ip link add link trunk0 name trunk0.99 type vlan id 99

# --- MPVPN -------------------------------------------------------------------
wgconf() { printf '[Interface]\n      PrivateKey = %s\n      Address = 10.20%s.0.2/32\n      [Peer]\n      PublicKey = %s\n      Endpoint = 172.30.%s.2:51820\n      AllowedIPs = 0.0.0.0/0\n' "$(cat c$1.key)" "$2" "$(cat s$1.pub)" "$3"; }
mkcfg() { # $1 = extra VLAN 10 options, $2 = with VLAN 20 (1/0)
	cat <<EOF
tun: {name: mpvpn0, mtu: 1420, address: 10.99.0.1/24, capture_default_route: true}
strategy: wrr
pq_auto: false
listen: 127.0.0.1:8080
dns: {local: "127.0.0.1:53", tunnel_dns: "198.51.100.10:53"}
health: {probe: "198.51.100.10:80", interval: 2s, timeout: 1s, fail_threshold: 2}
admin: {enabled: false, listen: ":8443"}
uplinks:
  - name: provA
    conf: |
      $(wgconf A 1 1)
  - name: provB
    conf: |
      $(wgconf B 2 2)
vlans:
  - {id: 10, name: IoT, parent: trunk0, address: 10.10.0.1/24, uplinks: [provA], isolate: true$1,
     dhcp: {enabled: true, range_start: 10.10.0.100, range_end: 10.10.0.120, lease_time: 10m}}
EOF
	[ "$2" = 1 ] && cat <<'EOF'
  - {id: 20, name: Buero, parent: trunk0, address: 10.20.0.1/24, uplinks: [provB], admin: true,
     dhcp: {enabled: true, range_start: 10.20.0.100, range_end: 10.20.0.120}}
EOF
}
mkcfg "" 1 >config.yaml
"$BIN" -config "$W/config.yaml" >mpvpn.log 2>&1 &
echo $! >mpvpn.pid
python3 "$W/srv.py" listen 8443 >/dev/null 2>&1 &
for _ in $(seq 30); do grep -q "MPVPN running" mpvpn.log && break; sleep 1; done
sleep 6
grep -q "MPVPN running" mpvpn.log
ok $? "MPVPN running"

# --- VLAN interfaces ---------------------------------------------------------
ip -br addr show trunk0.10 | grep -q "10.10.0.1/24"
ok $? "trunk0.10 created with 10.10.0.1/24"
ip -br addr show trunk0.20 | grep -q "10.20.0.1/24"
ok $? "trunk0.20 created with 10.20.0.1/24"
grep -q "^trunk0.10 .*| 10 .*| trunk0" /proc/net/vlan/config
ok $? "trunk0.10 is 802.1Q tag 10 on trunk0"

# --- DHCP per VLAN -------------------------------------------------------------
cat >udhcpc.sh <<'EOF'
#!/bin/sh
case "$1" in bound | renew)
	ip addr add "$ip/$mask" dev "$interface"
	ip route replace default via "$router"
	echo "$dns" >"dns.$interface" ;; # in $W (the caller's directory)
esac
EOF
chmod 755 udhcpc.sh
dhcp() { ip netns exec c$1 udhcpc -i v$1 -n -q -t 6 -T 2 -s "$W/udhcpc.sh" >"dhcp$1.log" 2>&1; }
dhcp 10 && dhcp 20
ip10=$(ip -n c10 -4 -o addr show v10 | awk '{print $4}' | cut -d/ -f1)
ip20=$(ip -n c20 -4 -o addr show v20 | awk '{print $4}' | cut -d/ -f1)
echo "  c10 got $ip10, c20 got $ip20"
case "$ip10" in 10.10.0.1[0-2][0-9]) r=0 ;; *) r=1 ;; esac
ok $r "VLAN 10 client got an address from MPVPN's DHCP (range .100-.120)"
case "$ip20" in 10.20.0.1[0-2][0-9]) r=0 ;; *) r=1 ;; esac
ok $r "VLAN 20 client got an address from MPVPN's DHCP"
ip -n c10 route | grep -q "default via 10.10.0.1"
ok $? "VLAN 10: gateway is MPVPN (10.10.0.1)"
grep -qx "10.10.0.1" dns.v10
ok $? "VLAN 10: DNS server is MPVPN (10.10.0.1)"

# --- routing per VLAN ---------------------------------------------------------
via() { ip netns exec "$1" curl -s -m 5 http://198.51.100.10/ | awk '{print $2}'; }
seen() { for _ in $(seq 12); do via "$1"; done | sort -u | tr '\n' ' '; }
s10=$(seen c10)
s20=$(seen c20)
sU=$(seen cU)
echo "  VLAN 10 → $s10 | VLAN 20 → $s20 | LAN → $sU"
[ "$s10" = "A " ]
ok $? "VLAN 10 leaves only through provider A"
[ "$s20" = "B " ]
ok $? "VLAN 20 leaves only through provider B"
[ "$sU" = "A B " ]
ok $? "untagged LAN uses both providers (wrr)"

# --- DNS per VLAN --------------------------------------------------------------
d10=$(ip netns exec c10 nslookup x.example 10.10.0.1 2>/dev/null | awk '/^Address/ && !/#/ {print $2}' | tail -1)
d20=$(ip netns exec c20 nslookup y.example 10.20.0.1 2>/dev/null | awk '/^Address/ && !/#/ {print $2}' | tail -1)
echo "  DNS: VLAN 10 → $d10, VLAN 20 → $d20"
[ "$d10" = 203.0.113.1 ]
ok $? "VLAN 10 resolves through provider A's resolver"
[ "$d20" = 203.0.113.2 ]
ok $? "VLAN 20 resolves through provider B's resolver"

# --- admin VLAN and isolation ---------------------------------------------------
ip netns exec c20 curl -s -m 4 http://10.20.0.1:8443/ | grep -q admin
ok $? "admin port reachable from the admin VLAN 20"
! ip netns exec cU curl -s -m 4 http://192.168.50.1:8443/ >/dev/null
ok $? "admin port blocked from the untagged LAN"
! ip netns exec c10 curl -s -m 4 http://10.10.0.1:8443/ >/dev/null
ok $? "admin port blocked from VLAN 10"
! ip netns exec c20 curl -s -m 4 http://192.168.50.1:8443/ >/dev/null || true
ip netns exec c20 ping -c1 -W2 192.168.50.10 >/dev/null
ok $? "VLAN 20 (not isolated) reaches the LAN"
! ip netns exec c10 ping -c1 -W2 192.168.50.10 >/dev/null
ok $? "isolated VLAN 10 does not reach the LAN"
! ip netns exec cU ping -c1 -W2 "$ip10" >/dev/null
ok $? "the LAN does not reach the isolated VLAN 10"
! ip netns exec c10 ping -c1 -W2 "$ip20" >/dev/null
ok $? "isolated VLAN 10 does not reach VLAN 20"

# --- client discovery (shell) ----------------------------------------------------
ip netns exec c10 python3 "$W/srv.py" mdns kamera-flur _hap._tcp >/dev/null 2>&1 &
sleep 1
"$BIN" -config "$W/config.yaml" -clients >clients.txt 2>&1
cat clients.txt | sed 's/^/  /'
grep "$ip10" clients.txt | grep -q "IoT (VLAN 10)"
ok $? "discovery: VLAN 10 client found in its VLAN"
grep "$ip10" clients.txt | grep -q "kamera-flur" && grep "$ip10" clients.txt | grep -q "Raspberry Pi" && grep "$ip10" clients.txt | grep -q " iot "
ok $? "discovery: mDNS name, vendor from the MAC prefix and kind (iot)"
grep -q "192.168.50.10" clients.txt
ok $? "discovery: untagged LAN client found"

# --- uplinks of a VLAN down: drop (no fallback) -----------------------------------
ip -n provA link set wg0 down
sleep 8
r=$(via c10)
[ -z "$r" ]
ok $? "provider A down: VLAN 10 is offline, not rerouted (got '$r')"
[ "$(seen c20)" = "B " ]
ok $? "provider A down: VLAN 20 unaffected"

# --- live change from the file (SIGHUP): fallback, VLAN 20 removed -----------------
mkcfg ", fallback: true" 0 >config.yaml
kill -HUP "$(cat mpvpn.pid)"
sleep 4
r=$(via c10)
[ "$r" = B ]
ok $? "after reload with fallback: VLAN 10 falls back to provider B (got '$r')"
! ip link show trunk0.20 >/dev/null 2>&1
ok $? "after reload: VLAN 20 interface removed"
ip link show trunk0.99 >/dev/null 2>&1
ok $? "foreign VLAN trunk0.99 left alone"
ip netns exec cU curl -s -m 4 http://192.168.50.1:8443/ | grep -q admin
ok $? "no admin VLAN left: admin port reachable from the LAN again"
ip -n provA link set wg0 up
sleep 8
[ "$(seen c10)" = "A " ]
ok $? "provider A back: VLAN 10 back on provider A"

# --- kill switch -------------------------------------------------------------------
kill "$(cat mpvpn.pid)"
sleep 3
r=$(via c10)
[ -z "$r" ]
ok $? "MPVPN stopped: VLAN 10 has no way out (kill switch)"

echo "--- $pass passed, $fail failed"
[ "${KEEP:-}" ] || cleanup
[ $fail -eq 0 ]
