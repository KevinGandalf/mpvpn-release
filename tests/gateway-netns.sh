#!/bin/sh
# gateway-netns.sh – the gateway probe of the client discovery against real
# network stacks (root, ip netns): one client uses the box as gateway, one a
# router, one blocks pings. docs/vlan.md.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
clean() { for n in gwbox gwc1 gwc2 gwc3; do ip netns del $n 2>/dev/null; done; }
clean
trap clean EXIT
for n in gwbox gwc1 gwc2 gwc3; do ip netns add $n; ip -n $n link set lo up; done
ip -n gwbox link add br0 type bridge && ip -n gwbox link set br0 up
ip -n gwbox addr add 192.168.60.1/24 dev br0
ip -n gwbox addr add 10.99.0.1/32 dev lo          # the tunnel address (not in the LAN)
i=10
for c in gwc1 gwc2 gwc3; do
	ip -n gwbox link add v$c type veth peer name eth0 netns $c
	ip -n gwbox link set v$c master br0 up
	ip -n $c addr add 192.168.60.$i/24 dev eth0 && ip -n $c link set eth0 up
	i=$((i + 1))
done
ip -n gwc1 route add default via 192.168.60.1     # MPVPN as gateway
ip -n gwc2 route add default via 192.168.60.254   # another router
ip -n gwc3 route add default via 192.168.60.1
ip netns exec gwc3 sysctl -qw net.ipv4.icmp_echo_ignore_all=1   # blocks pings
cd "$ROOT" && ip netns exec gwbox env MPVPN_GW_LIVE="10.99.0.1 192.168.60.10=mpvpn 192.168.60.11=router 192.168.60.12=" \
	go test -count=1 -run TestGatewayLive -v ./internal/clients/ 2>&1 | grep -E "^(---|ok|FAIL|\s+gateway)"
