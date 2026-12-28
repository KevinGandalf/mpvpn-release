#!/bin/bash
# openwrt-e2e.sh – the OpenWrt package on a real OpenWrt userland (official
# rootfs image in Docker: procd, netifd, fw4, dnsmasq), between a LAN client
# and an "internet" with a WireGuard server (root, docker, iproute2,
# wireguard-tools, go): install, setup wizard, tunnels, DNS, kill switch,
# reboot, upgrade, removal.
#
#   tests/openwrt-e2e.sh [RELEASE]     default 25.12.6; 24.10.6 tests the .ipk
#
# KEEP=1 leaves the containers running, UPLINKS=n (default 2), REUSE=1 uses the
# packages of the last run. MEASURE=1 only prints memory and CPU use with that
# many uplinks; LIMIT=MiB sets memory_limit for it.
# The kernel is the one of this machine: kernel modules, flash and Wi-Fi of a
# router are not covered. ip-full and kmod-tun are replaced by stub packages
# with this machine's iproute2, because the test runs without the internet.
set -u
REL=${1:-25.12.6}
UPLINKS=${UPLINKS:-2}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
ID=owe2e-${REL//./}-$UPLINKS${LIMIT:-}
R=$ID-router C=$ID-client I=$ID-inet
W=$(mktemp -d /tmp/openwrt-e2e.XXXXXX) || exit 1
V1=2026.1.1.1 V2=2026.1.1.2
pass=0 fail=0
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass + 1)); else echo "FAIL $2"; fail=$((fail + 1)); fi; }
clean() {
	[ "${KEEP:-}" = 1 ] && return
	docker rm -f "$R" "$C" "$I" >/dev/null 2>&1
	rm -rf "${W:?}"
}
trap clean EXIT
docker rm -f "$R" "$C" "$I" >/dev/null 2>&1

r() { docker exec "$R" "$@"; }
c() { docker exec "$C" "$@"; }
web() { c curl -s -m "${1:-6}" http://test.example/; }
online() { web 2 | grep -q "from $1"; } # ADDRESS as seen by the web server
wait_for() { # SECONDS COMMAND…
	local n=$1; shift
	for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
	return 1
}
TUNNEL=10.77.0 DIRECT=203.0.113.2

# --- packages: two versions of mpvpn, stubs for ip-full and kmod-tun ----------
case "$REL" in 24.*) ext=ipk ;; *) ext=apk ;; esac
docker build -q -t mpvpn-openwrt-peer tests/openwrt >/dev/null || exit 1
if [ -z "${REUSE:-}" ] || [ ! -f "dist/openwrt/mpvpn_$V2-r1_x86_64.$ext" ]; then
	openwrt/build-packages.sh $V1 x86_64 >/dev/null && openwrt/build-packages.sh $V2 x86_64 >/dev/null || exit 1
fi
cp dist/openwrt/mpvpn_{$V1,$V2}-r1_x86_64.$ext "$W/"
lib="$W/stub/usr/lib/stubip"
mkdir -p "$lib"
ipbin=$(readlink -f "$(command -v ip)")
cp "$ipbin" "$lib/ip"
ldd "$ipbin" | grep -o '/[^ ]*' | xargs -I{} cp -L {} "$lib/"
# shellcheck disable=SC2016
printf '#!/bin/sh\nexec /usr/lib/stubip/ld-linux-x86-64.so.2 --library-path /usr/lib/stubip /usr/lib/stubip/ip "$@"\n' >"$W/ip"
chmod 755 "$W/ip"
if [ $ext = ipk ]; then
	for p in ip-full kmod-tun; do
		d="$W/$p"; mkdir -p "$d/c" "$d/r"
		[ $p = kmod-tun ] || cp -a "$W/stub/usr" "$d/r/"
		printf 'Package: %s\nVersion: 1\nArchitecture: x86_64\nDescription: stub\n' $p >"$d/c/control"
		echo 2.0 >"$d/debian-binary"
		tar -C "$d/r" -czf "$d/data.tar.gz" . && tar -C "$d/c" -czf "$d/control.tar.gz" . &&
			tar -C "$d" -czf "$W/$p.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz
	done
	INSTALL="opkg install" REMOVE="opkg remove mpvpn"
else
	docker run --rm --network none -v "$W:/w" alpine:3.25 sh -c '
		apk mkpkg --info name:ip-full --info version:1 --info arch:x86_64 --files /w/stub --output /w/ip-full.apk &&
		apk mkpkg --info name:kmod-tun --info version:1 --info arch:x86_64 --output /w/kmod-tun.apk' || exit 1
	INSTALL="apk add --allow-untrusted --no-network" REMOVE="apk del --no-network mpvpn"
fi

# --- three machines: client -- router -- internet -----------------------------
for n in "$C" "$I"; do docker run -d --name "$n" --network none --privileged -v "$ROOT/tests/openwrt:/t:ro" -v "$W:/w" mpvpn-openwrt-peer sleep infinity >/dev/null; done
# The router waits for its network cards, also after "docker restart".
docker run -d --name "$R" --network none --privileged -v "$W:/w" openwrt/rootfs:x86-64-"$REL" \
	/bin/sh -c 'until [ -e /sys/class/net/eth1 ]; do sleep 1; done; exec /sbin/init' >/dev/null || exit 1
pid() { docker inspect -f '{{.State.Pid}}' "$1"; }
plug() {
	c ip link del eth0 2>/dev/null
	docker exec "$I" ip link del eth0 2>/dev/null
	ip link add eth0 netns "$(pid "$C")" type veth peer name eth0 netns "$(pid "$R")"
	ip link add eth0 netns "$(pid "$I")" type veth peer name eth1 netns "$(pid "$R")"
	c sh -c 'ip addr add 192.168.1.100/24 dev eth0; ip link set eth0 up; ip route replace default via 192.168.1.1; echo nameserver 192.168.1.1 >/etc/resolv.conf'
	docker exec "$I" sh -c 'ip addr add 203.0.113.1/24 dev eth0; ip link set eth0 up'
}
plug
wait_for 40 r ubus call network.interface.lan status || { echo "router does not boot"; exit 1; }
sleep 3
r sh -c 'uci batch <<-EOF
		set network.lan.device=eth0
		set network.wan=interface
		set network.wan.device=eth1
		set network.wan.proto=static
		set network.wan.ipaddr=203.0.113.2
		set network.wan.netmask=255.255.255.0
		set network.wan.gateway=203.0.113.1
		set network.wan.dns=1.1.1.1
		set dhcp.lan.ra=server
	EOF
	uci commit; /etc/init.d/network reload; /etc/init.d/firewall reload; /etc/init.d/dnsmasq restart' >/dev/null 2>&1

GOFLAGS=-mod=mod CGO_ENABLED=0 go build -o "$W/wireguard-go" golang.zx2c4.com/wireguard || exit 1
srv=$(wg genkey) srvpub=
srvpub=$(echo "$srv" | wg pubkey)
printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n' "$srv" >"$W/wg.conf"
ups=""
for n in $(seq 2 $((UPLINKS + 1))); do
	k=$(wg genkey)
	printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.%d/32\n' "$(echo "$k" | wg pubkey)" "$n" >>"$W/wg.conf"
	ups="$ups,{\"name\":\"t$n\",\"weight\":1,\"conf\":\"[Interface]\\nPrivateKey = $k\\nAddress = 10.77.0.$n/32\\n[Peer]\\nPublicKey = $srvpub\\nEndpoint = 203.0.113.1:51820\\nAllowedIPs = 0.0.0.0/0\\nPersistentKeepalive = 5\\n\"}"
done
docker exec "$I" sh -c 'ip addr add 11.11.11.11/32 dev lo; ip addr add 1.1.1.1/32 dev lo; ip link set lo up
	/w/wireguard-go wg0 >/dev/null 2>&1 && wg setconf wg0 /w/wg.conf && ip addr add 10.77.0.1/24 dev wg0 && ip link set wg0 up' || exit 1
docker exec -d "$I" sh -c 'python3 /t/internet.py >/w/inet.log 2>&1'

wait_for 15 online $DIRECT; ok $? "before MPVPN: client online through the plain router"
[ $fail = 0 ] || { echo "the test network does not work"; exit 1; }
settings() { r sh -c 'uci export firewall; uci export dhcp; uci export network'; }
settings >"$W/before"

# --- install + wizard ---------------------------------------------------------
# shellcheck disable=SC2086 # INSTALL and REMOVE are commands with arguments
{
	r $INSTALL /w/ip-full.$ext /w/kmod-tun.$ext && r ln -sf /w/ip /sbin/ip
	r $INSTALL "/w/mpvpn_$V1-r1_x86_64.$ext"
} >"$W/install.log" 2>&1; ok $? "package installs"
r mpvpn-pro -version 2>/dev/null | grep -q "$V1"; ok $? "program runs"
! r pidof mpvpn-pro >/dev/null; ok $? "does nothing until it is enabled"
online $DIRECT; ok $? "client still online"

r sh -c "uci set mpvpn.main.enabled=1; uci set mpvpn.main.memory_limit=${LIMIT:-auto}; uci commit mpvpn; service mpvpn start"
wait_for 20 r sh -c 'service mpvpn setup_info | grep -q PIN'; ok $? "wizard started, PIN in the log"
pin=$(r service mpvpn setup_info | sed -n 's/.*PIN: *\([A-Z0-9]*\).*/\1/p' | tail -n 1)
[ "$(r netstat -ltn 2>/dev/null | awk '/:9090/ { print $4 }')" = 192.168.1.1:9090 ]; ok $? "wizard listens on the LAN address only"
c curl -sk -m 5 "https://192.168.1.1:9090/?pin=$pin" | grep -q 'value="127.0.0.1:5453"'; ok $? "wizard suggests a DNS port next to dnsmasq"
cat >"$W/setup.json" <<EOF
{"password":"e2e-vault-pw","password2":"e2e-vault-pw","admin_password":"e2e-Admin-pw-1","admin_password2":"e2e-Admin-pw-1",
 "tun_name":"mpvpn0","tun_mtu":1420,"tun_address":"10.99.0.1/24","strategy":"wrr","listen":"127.0.0.1:8080",
 "dns_local":"127.0.0.1:5453","dns_tunnel":"1.1.1.1:53","capture_default_route":true,"uplinks":[${ups#,}]}
EOF
c curl -sk -m 10 -H "X-Setup-Pin: $pin" -H 'Content-Type: application/json' -d @/w/setup.json https://192.168.1.1:9090/api/save | grep -q '"ok"'; ok $? "wizard saved"

# --- in operation ---------------------------------------------------------------
wait_for 40 online $TUNNEL; ok $? "client goes through the tunnel (right after the wizard)"
if [ -n "${MEASURE:-}" ]; then
	mem() { r sh -c 'grep -E "^Vm(HWM|RSS)" /proc/$(pidof mpvpn-pro)/status' | awk '{ printf "%s %d MiB  ", $1, $2 / 1024 }'; }
	cpu() { r sh -c 'awk "{ print \$14 + \$15 }" /proc/$(pidof mpvpn-pro)/stat'; }
	sleep 12
	echo "uplinks $UPLINKS idle: $(mem) up: $(r logread | grep -o 'uplink up. uplink=t[0-9]*' | sort -u | wc -l)"
	a=$(cpu); t=$(date +%s%N)
	for _ in 1 2 3 4 5 6 7 8; do c curl -s -m 40 -o /dev/null -w '%{size_download}\n' http://test.example/bulk & done >"$W/bulk"; wait
	ms=$((($(date +%s%N) - t) / 1000000)); bytes=$(awk '{ n += $1 } END { printf "%d", n }' "$W/bulk")
	echo "uplinks $UPLINKS load: $(mem) $((bytes / ms * 8 / 1000)) Mbit/s, $((($(cpu) - a) * 10)) ms CPU for $((bytes >> 20)) MiB"
	exit 0
fi
r ip route get 9.9.9.9 | grep -q mpvpn0; ok $? "router's own traffic goes into the tunnel"
seen=$(for _ in $(seq 12); do web; done | sort -u | wc -l)
[ "$seen" -ge 2 ] || [ "$UPLINKS" -lt 2 ]; ok $? "several tunnels in use ($seen)"
c dig +short +time=3 leak-one.example @192.168.1.1 | grep -q 11.11.11.11; ok $? "DNS through dnsmasq and MPVPN"
c dig +short +time=3 leak-two.example @1.1.1.1 | grep -q 11.11.11.11; ok $? "DNS to a foreign resolver works"
! grep "DNS $DIRECT " "$W/inet.log" | grep -q leak; ok $? "no DNS query outside the tunnel"
c curl -sk -m 5 -o /dev/null https://192.168.1.1:8443/login; ok $? "admin UI reachable from the LAN"
[ "$(r uci -q get dhcp.lan.ra)" = disabled ]; ok $? "router hands out no IPv6"

p=$(r pidof dnsmasq)
r mpvpn-openwrt apply; sleep 1
[ "$p" = "$(r pidof dnsmasq)" ]; ok $? "connecting twice changes nothing"
p=$(r pidof mpvpn-pro)
r service mpvpn reload; sleep 2
[ "$p" = "$(r pidof mpvpn-pro)" ] && r logread | grep mpvpn | grep -qi 'reload\|SIGHUP'; ok $? "reload without a restart"
r service firewall restart >/dev/null 2>&1; sleep 1
r nft list table inet mpvpn >/dev/null 2>&1 && online $TUNNEL; ok $? "firewall restart keeps kill switch and tunnel"
r killall -9 mpvpn-pro; sleep 1
! online $DIRECT; ok $? "crash: nothing leaves outside the tunnel"
wait_for 40 online $TUNNEL; ok $? "procd starts it again after a crash"
r service mpvpn stop; sleep 2
! online ""; ok $? "kill switch: no internet while stopped"
c ping -c 1 -W 2 192.168.1.1 >/dev/null; ok $? "router stays reachable while stopped"
r service mpvpn start
wait_for 40 online $TUNNEL; ok $? "online again after start"

# --- reboot -----------------------------------------------------------------------
db=$(r ls -i /etc/mpvpn/data/mpvpn.db)
docker restart -t 3 "$R" >/dev/null; plug
wait_for 40 r nft list table inet mpvpn; early=$?
! online $DIRECT; ok $((early + $?)) "reboot: kill switch is there first"
wait_for 60 online $TUNNEL; ok $? "reboot: online by itself"
[ "$db" = "$(r ls -i /etc/mpvpn/data/mpvpn.db)" ] && [ "$(r readlink /var/lib/mpvpn)" = /etc/mpvpn/data ]; ok $? "reboot: database kept"

# --- upgrade + removal --------------------------------------------------------------
# shellcheck disable=SC2086
r $INSTALL "/w/mpvpn_$V2-r1_x86_64.$ext" >"$W/upgrade.log" 2>&1
r mpvpn-pro -version 2>/dev/null | grep -q "$V2"; ok $? "upgrade to the next version"
[ "$(r uci get mpvpn.main.enabled)" = 1 ] && wait_for 60 online $TUNNEL; ok $? "upgrade keeps the settings, online again"
[ -z "${KEEP:-}" ] || cp "$W/before" "/tmp/$ID.before"
if [ -z "${STAY:-}" ]; then
	# shellcheck disable=SC2086
	r $REMOVE >"$W/remove.log" 2>&1; ok $? "package removed"
	wait_for 20 online $DIRECT; ok $? "removal: client online through the plain router again"
	settings >"$W/after"
	diff "$W/before" "$W/after"; ok $? "removal: firewall, DNS and network settings as before"
fi

if [ $fail != 0 ]; then
	r logread | grep -i 'mpvpn\|firewall' | tail -n 40
	tail -n 5 "$W"/{install,upgrade,remove}.log
fi
echo "RESULT OpenWrt $REL: $pass passed, $fail failed"
[ $fail = 0 ]
