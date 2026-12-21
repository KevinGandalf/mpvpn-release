#!/bin/sh
# fremd-e2e.sh – client uplinks ("Fremd-Client") end to end (root, ip netns,
# nft, python3, go): the box in its own network namespace with the kill
# switch on, an "internet" namespace with a target. Inside the box, a client
# namespace like the one of a provider client:
#   - the client's own connections reach the internet, NATed to the box's
#     WAN address (the kill switch lets them pass),
#   - MPVPN's marked connections in the namespace never leave over the veth,
#   - nothing from the internet reaches the namespace,
#   - the namespace reaches no service of the box.
# Plus the namespace tests of internal/fremd (fake client with SOCKS5 server,
# -client-run, firewall reload). docs/fremd-client.md.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d /tmp/fc-e2e.XXXXXX)
NS="fcinet fcbox"
clean() {
	[ -f "$W/target.pid" ] && kill "$(cat "$W/target.pid")" 2>/dev/null
	for n in $NS; do ip netns del $n 2>/dev/null; done
	rm -rf "$W"
}
for n in $NS; do ip netns del $n 2>/dev/null; done
trap clean EXIT
for n in $NS; do ip netns add $n; ip -n $n link set lo up; done
ip -n fcinet link add eth0 type veth peer name eth0 netns fcbox
ip -n fcinet addr add 203.0.113.10/24 dev eth0 && ip -n fcinet link set eth0 up
ip -n fcinet addr add 198.51.100.80/32 dev lo    # target "on the internet"
ip -n fcbox addr add 203.0.113.20/24 dev eth0 && ip -n fcbox link set eth0 up
ip -n fcbox route add default via 203.0.113.10
ip -n fcinet route add 10.231.0.0/16 via 203.0.113.20   # tries to reach the client namespaces

cat > "$W/target.py" <<'PY'
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.80", 8081)); s.listen(16)
while True:
    c, a = s.accept(); c.recv(1024); c.sendall(("from %s\n" % a[0]).encode()); c.close()
PY
ip netns exec fcinet python3 "$W/target.py" & echo $! > "$W/target.pid"
sleep 0.5

cd "$ROOT" || exit 1
go test -c -o "$W/stack.test" ./internal/stack/ || exit 1
go test -c -o "$W/fremd.test" ./internal/fremd/ || exit 1
fail=0
echo "== box firewall with a client namespace (in netns fcbox)"
ip netns exec fcbox env MPVPN_FC_E2E=1 "$W/stack.test" -test.count=1 -test.v -test.run 'TestClientFirewallE2E|TestClientRuleset' || fail=1
echo "== client namespace with a fake provider client (in netns fcbox)"
ip netns exec fcbox "$W/fremd.test" -test.count=1 -test.v -test.run TestClientNamespace || fail=1
[ $fail = 0 ] && echo "fremd-e2e: PASS" || echo "fremd-e2e: FAIL"
exit $fail
