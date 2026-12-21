#!/bin/sh
# tailscale-e2e.sh – Tailscale uplink end to end (root, ip netns, nft):
# an own Headscale server, an exit node and a MPVPN Tailscale uplink, each in
# its own network namespace on one "internet" bridge. The uplink must reach a
# target (TCP and UDP) through the exit node, the box itself must not reach
# it (kill switch: only the marked packets of the mpvpn-ts user leave), and
# with the exit node gone the uplink must refuse instead of going direct.
#
#   TS_BIN=/path/with/headscale+tailscale+tailscaled tests/tailscale-e2e.sh
#
# The binaries: go install github.com/juanfont/headscale/cmd/headscale@v0.29.8
# tailscale.com/cmd/tailscale@v1.106.7 tailscale.com/cmd/tailscaled@v1.106.7
# (or apk add headscale tailscale). docs/tailscale.md.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${TS_BIN:-/usr/bin}
W=$(mktemp -d /tmp/ts-e2e.XXXXXX)
NS="tsinet tsexit tsbox"
clean() {
	for p in "$W"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
	sleep 0.5
	for n in $NS; do ip netns del $n 2>/dev/null; done
	[ -n "${KEEP:-}" ] || rm -rf "$W"
}
for n in $NS; do ip netns del $n 2>/dev/null; done
trap clean EXIT
for n in $NS; do ip netns add $n; ip -n $n link set lo up; done
ip -n tsinet link add br0 type bridge && ip -n tsinet link set br0 up
ip -n tsinet addr add 203.0.113.10/24 dev br0      # headscale

ip -n tsinet addr add 198.51.100.80/32 dev lo  # target "on the internet" (not in the box's LAN)
i=20
for n in tsexit tsbox; do
	ip -n tsinet link add v$n type veth peer name eth0 netns $n
	ip -n tsinet link set v$n master br0 up
	ip -n $n addr add 203.0.113.$i/24 dev eth0 && ip -n $n link set eth0 up
	ip -n $n route add default via 203.0.113.10   # "the internet"
	ip netns exec $n sysctl -qw net.ipv4.conf.all.rp_filter=2
	i=$((i + 10))
done

# target: TCP answers with the peer address, UDP echoes with the peer address
cat > "$W/target.py" <<'PY'
import socket, threading
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("198.51.100.80", 8081)); s.listen(16)
    while True:
        c, a = s.accept(); c.recv(1024); c.sendall(("from %s\n" % a[0]).encode()); c.close()
def udp():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("198.51.100.80", 8082))
    while True:
        d, a = u.recvfrom(2048); u.sendto(d + (" from %s" % a[0]).encode(), a)
threading.Thread(target=udp, daemon=True).start(); tcp()
PY
ip netns exec tsinet python3 "$W/target.py" & echo $! > "$W/target.pid"

# headscale
mkdir -p "$W/hs"
cat > "$W/hs/config.yaml" <<YAML
server_url: http://203.0.113.10:8080
listen_addr: 203.0.113.10:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise: { private_key_path: $W/hs/noise.key }
prefixes: { v4: 100.64.0.0/10, v6: fd7a:115c:a1e0::/48, allocation: sequential }
derp:
  server:
    enabled: true
    region_id: 999
    region_code: e2e
    region_name: e2e
    stun_listen_addr: 203.0.113.10:3478
    private_key_path: $W/hs/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 203.0.113.10
  urls: []
  paths: []
  auto_update_enabled: false
database: { type: sqlite, sqlite: { path: $W/hs/db.sqlite } }
log: { level: warn }
dns: { magic_dns: false, override_local_dns: false, nameservers: { global: [] } }
unix_socket: $W/hs/hs.sock
unix_socket_permission: "0770"
policy: { mode: database }
YAML
HS="$BIN/headscale -c $W/hs/config.yaml"
ip netns exec tsinet $HS serve > "$W/hs/log" 2>&1 & echo $! > "$W/hs.pid"
for _ in $(seq 50); do [ -S "$W/hs/hs.sock" ] && break; sleep 0.2; done
$HS users create e2e >/dev/null || { cat "$W/hs/log"; exit 1; }
# policy: everyone may use the exit node (autogroup:internet) and reach each other
echo '{"acls":[{"action":"accept","src":["*"],"dst":["*:*","autogroup:internet:*"]}]}' > "$W/hs/policy.json"
$HS policy set -f "$W/hs/policy.json" >/dev/null || exit 1
UID_HS=$($HS users list -o json | python3 -c 'import json,sys;print([u["id"] for u in json.load(sys.stdin) if u["name"]=="e2e"][0])')
KEY=$($HS preauthkeys create --user "$UID_HS" --reusable --expiration 1h -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["key"])')

# exit node (userspace, forwards from its own sockets)
mkdir -p "$W/exit"
ip netns exec tsexit env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u NO_PROXY -u no_proxy "$BIN/tailscaled" --no-logs-no-support --tun=userspace-networking --state=mem: --statedir="$W/exit" \
	--socket="$W/exit/sock" --port=41641 > "$W/exit/log" 2>&1 & echo $! > "$W/exit.pid"
for _ in $(seq 50); do [ -S "$W/exit/sock" ] && break; sleep 0.2; done
echo "$KEY" > "$W/exit/key"
ip netns exec tsexit "$BIN/tailscale" --socket="$W/exit/sock" up --login-server=http://203.0.113.10:8080 \
	--auth-key=file:"$W/exit/key" --hostname=exit-e2e --advertise-exit-node --timeout=60s || { tail -20 "$W/exit/log"; exit 1; }
NODE=$($HS nodes list -o json | python3 -c 'import json,sys;print([n["id"] for n in json.load(sys.stdin) if n["given_name"]=="exit-e2e"][0])')
$HS nodes approve-routes --identifier "$NODE" --routes 0.0.0.0/0,::/0 >/dev/null || exit 1

# the box: the kill switch is loaded by the test itself
rc=0
if ip netns exec tsbox timeout 3 python3 -c 'import socket;socket.create_connection(("198.51.100.80",8081),2)' 2>/dev/null; then
	echo "ok   box reaches the target directly before the kill switch (sanity)"
fi
cd "$ROOT" && ip netns exec tsbox env TS_E2E_BIN="$BIN" TS_E2E_SERVER=http://203.0.113.10:8080 TS_E2E_KEY="$KEY" \
	TS_E2E_EXIT=exit-e2e TS_E2E_TARGET=198.51.100.80 TS_E2E_EXITIP=203.0.113.20 TS_E2E_KILL_EXIT="kill $(cat "$W/exit.pid")" \
	go test -tags tailscale_e2e -count=1 -run TestTailscaleUplinkE2E -v ./internal/uplink/ 2>&1 | grep -E "^(---|ok|FAIL|\s+tailscale_e2e|.*(WARN|ERROR).*)" || rc=1
[ -n "${TS_E2E_UPLINK_ONLY:-}" ] && exit $rc

# --- part 2: the box as exit node -------------------------------------------
# mpvpn itself runs in the box namespace (capture mode, kill switch) with one
# SOCKS5 uplink to a proxy "at the provider"; a tailnet device uses the box as
# exit node. The target must see the proxy's address: the device's traffic went
# tailscale0 → capture → mpvpn0 → uplink, never straight out of the box.
ip -n tsinet addr add 203.0.113.11/24 dev br0
cat > "$W/socks.py" <<'PY'
import socket, struct, threading
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for x in (a, b):
            try: x.shutdown(socket.SHUT_RDWR)
            except OSError: pass
def handle(c):
    try:
        c.recv(262); c.sendall(b"\x05\x00")
        h = c.recv(4)
        if h[3] == 1: host = socket.inet_ntoa(c.recv(4))
        else: host = c.recv(c.recv(1)[0]).decode()
        port = struct.unpack(">H", c.recv(2))[0]
        o = socket.socket(); o.bind(("203.0.113.11", 0)); o.settimeout(5); o.connect((host, port)); o.settimeout(None)
        c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("203.0.113.11") + struct.pack(">H", o.getsockname()[1]))
        threading.Thread(target=pipe, args=(c, o), daemon=True).start(); pipe(o, c)
    except Exception:
        try: c.sendall(b"\x05\x01\x00\x01\0\0\0\0\0\0")
        except OSError: pass
        c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("203.0.113.10", 1080)); s.listen(64)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
ip netns exec tsinet python3 "$W/socks.py" & echo $! > "$W/socks.pid"
(cd "$ROOT" && go build -o "$W/mpvpn-pro" ./cmd/mpvpn) || exit 1
mkdir -p "$W/box/state"
cat > "$W/box/config.yaml" <<YAML
tun: { name: mpvpn0, mtu: 1420, address: 10.99.0.1/24, capture_default_route: true, kill_switch: true }
strategy: failover
listen: "127.0.0.1:8080"
admin: { enabled: false }
dns: { local: "127.0.0.1:53", tunnel_dns: "198.51.100.80:53" }
health: { interval: 3s, timeout: 2s, fail_threshold: 3, probe: "198.51.100.80:8081" }
updates: { enabled: false }
geo: { disabled: true }
templates: { disabled: true }
tailscale:
  enabled: true
  login_server: http://203.0.113.10:8080
  auth_key: $KEY
  hostname: box-exit
  ephemeral: true
uplinks:
  - name: provider
    conf: |
      [SOCKS5]
      Server = 203.0.113.10:1080
      UDP = off
YAML
ip netns exec tsbox env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy PATH="$BIN:$PATH" MPVPN_STATE_DIR="$W/box/state" \
	"$W/mpvpn-pro" -config "$W/box/config.yaml" > "$W/box/mpvpn.log" 2>&1 & echo $! > "$W/mpvpn.pid"
NODE2=""
for _ in $(seq 60); do
	NODE2=$($HS nodes list -o json 2>/dev/null | python3 -c 'import json,sys
for n in json.load(sys.stdin) or []:
    if n["given_name"]=="box-exit": print(n["id"])' 2>/dev/null)
	[ -n "$NODE2" ] && break; sleep 1
done
if [ -z "$NODE2" ]; then echo "FAIL exit node: the box did not join the tailnet"; tail -30 "$W/box/mpvpn.log"; exit 1; fi
$HS nodes approve-routes --identifier "$NODE2" --routes 0.0.0.0/0,::/0 >/dev/null || exit 1
echo "ok   exit node: mpvpn joined the tailnet as box-exit and offers 0.0.0.0/0"

# a tailnet device (in the former exit node namespace) picks the box
mkdir -p "$W/dev"
ip netns exec tsexit env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY "$BIN/tailscaled" --no-logs-no-support \
	--tun=userspace-networking --state=mem: --statedir="$W/dev" --socket="$W/dev/sock" --port=41642 --socks5-server=127.0.0.1:1055 > "$W/dev/log" 2>&1 & echo $! > "$W/dev.pid"
for _ in $(seq 50); do [ -S "$W/dev/sock" ] && break; sleep 0.2; done
echo "$KEY" > "$W/dev/key"
ip netns exec tsexit "$BIN/tailscale" --socket="$W/dev/sock" up --login-server=http://203.0.113.10:8080 --auth-key=file:"$W/dev/key" --hostname=phone --timeout=60s || exit 1
ok=""
for _ in $(seq 30); do
	ip netns exec tsexit "$BIN/tailscale" --socket="$W/dev/sock" set --exit-node=box-exit 2>/dev/null && { ok=1; break; }
	sleep 2
done
[ -n "$ok" ] || { echo "FAIL exit node: device cannot select box-exit"; exit 1; }
cat > "$W/dev/fetch.py" <<'PY'
import socket, struct, sys
for attempt in range(20):
    try:
        s = socket.create_connection(("127.0.0.1", 1055), 5); s.settimeout(8)
        s.sendall(b"\x05\x01\x00"); s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("198.51.100.80") + struct.pack(">H", 8081))
        r = s.recv(10)
        if r[1] != 0: raise OSError("socks %d" % r[1])
        s.sendall(b"hi\n"); print(s.recv(100).decode().strip()); sys.exit(0)
    except Exception as e:
        err = e
        import time; time.sleep(2)
print("error", err); sys.exit(1)
PY
got=$(ip netns exec tsexit python3 "$W/dev/fetch.py")
case "$got" in
"from 203.0.113.11") echo "ok   exit node: the device's connection left through MPVPN's uplink ($got)" ;;
*) echo "FAIL exit node: device got '$got' (want 'from 203.0.113.11' = the uplink's proxy)"; rc=1
   grep -i -E "tailscale|error|warn" "$W/box/mpvpn.log" | tail -20 ;;
esac
# tailscaled's own packets are marked (WAN), forwarded tailnet traffic is not
if ip netns exec tsbox nft list table inet mpvpn_ts 2>/dev/null | grep -q "0x00080000"; then
	echo "ok   exit node: firewall marks tailscaled's own packets (table inet mpvpn_ts)"
else
	echo "FAIL exit node: table inet mpvpn_ts missing"; rc=1
fi
[ -n "${TS_E2E_HOLD:-}" ] && { echo "holding for inspection ($W)"; sleep "$TS_E2E_HOLD"; }
exit $rc
