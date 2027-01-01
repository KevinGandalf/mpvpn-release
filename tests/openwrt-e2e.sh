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
# The kernel is the one of this machine. VM=1 boots the official ARM image in
# QEMU instead (4x Cortex-A53, RAM=MiB, default 1024 like a Flint 2): OpenWrt's
# own kernel and modules, a real reboot and a firmware update. It is emulated,
# so much slower, and says nothing about speed.
# Flash and Wi-Fi of a router are not covered. ip-full, kmod-tun and their libraries come from
# downloads.openwrt.org once (dist/openwrt/deps).
set -u
REL=${1:-25.12.6}
UPLINKS=${UPLINKS:-2}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
VM=${VM:-} RAM=${RAM:-1024}
ID=owe2e-${REL//./}-$UPLINKS${LIMIT:-}${VM:+-vm$RAM}
if [ -n "$VM" ]; then ARCH=aarch64_generic TARGET=armsr/armv8 SLOW=3; else ARCH=x86_64 TARGET=x86/64 SLOW=1; fi
R=$ID-router C=$ID-client I=$ID-inet V=$ID-vlan
W=$(mktemp -d /tmp/openwrt-e2e.XXXXXX) || exit 1
V1=2026.1.1.1 V2=2026.1.1.2
pass=0 fail=0
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass + 1)); else echo "FAIL $2"; fail=$((fail + 1)); fi; }
clean() {
	[ "${KEEP:-}" = 1 ] && return
	docker rm -f "$R" "$C" "$I" "$V" >/dev/null 2>&1
	rm -rf "${W:?}"
}
trap clean EXIT
docker rm -f "$R" "$C" "$I" "$V" >/dev/null 2>&1

r() { # COMMAND… on the router
	[ -n "$VM" ] || { docker exec "$R" "$@"; return; }
	local a cmd=
	for a; do cmd+=" '${a//\'/\'\\\'\'}'"; done
	c ssh "${SSH[@]}" -n root@192.168.1.1 "$cmd"
}
SSH=(-q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=5
	-o ServerAliveCountMax=3 -o ControlMaster=auto -o ControlPersist=60 -o ControlPath=/tmp/router)
to_router() { # FILE… of $W to /w on the router (its RAM; docker shares the directory)
	[ -z "$VM" ] && return
	r sh -c 'mkdir -p /tmp/w && ln -sfn /tmp/w /w' && c sh -c "cd /w && scp -O -r ${SSH[*]} $* root@192.168.1.1:/tmp/w/"
}
c() { docker exec "$C" "$@"; }
web() { c curl -s -m "${1:-6}" http://test.example/; }
online() { web $((2 * SLOW)) | grep -q "from $1"; } # ADDRESS as seen by the web server
wait_for() { # SECONDS COMMAND…
	local n=$1; shift
	for _ in $(seq $((n * SLOW))); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
	return 1
}
TUNNEL=10.77.0 DIRECT=203.0.113.2

# --- packages: two versions of mpvpn, its dependencies from OpenWrt -----------
case "$REL" in 24.*) ext=ipk ;; *) ext=apk ;; esac
docker build -q --target peer -t mpvpn-openwrt-peer tests/openwrt >/dev/null || exit 1
if [ -z "${REUSE:-}" ] || [ ! -f "dist/openwrt/mpvpn_$V2-r1_$ARCH.$ext" ]; then
	openwrt/build-packages.sh $V1 $ARCH >/dev/null && openwrt/build-packages.sh $V2 $ARCH >/dev/null || exit 1
fi
cp dist/openwrt/mpvpn_{$V1,$V2}-r1_$ARCH.$ext "$W/"
if [ $ext = ipk ]; then
	INSTALL="opkg install" REMOVE="opkg remove mpvpn"
else
	INSTALL="apk add --allow-untrusted --no-network" REMOVE="apk del --no-network mpvpn"
fi
deps="dist/openwrt/deps/$REL/$ARCH"
fetch_deps() {
	local base=https://downloads.openwrt.org/releases/$REL dir kmods pkg file
	mkdir -p "$deps"
	kmods=$(curl -fsS "$base/targets/$TARGET/kmods/" | grep -oE 'href="[0-9][^"/]*' | cut -d'"' -f2 | head -n 1)
	for pkg in base/ip-full base/libbpf1 base/libelf1 base/libmnl0 base/zlib base/libcap packages/libzstd kmod-tun; do
		case $pkg in kmod-tun) dir=$base/targets/$TARGET/kmods/$kmods ;; *) dir=$base/packages/$ARCH/${pkg%/*} ;; esac
		file=$(curl -fsS "$dir/" | grep -oE "href=\"${pkg##*/}[-_][0-9][^\"]*" | cut -d'"' -f2 | head -n 1)
		curl -fsS -o "$deps/${pkg##*/}.$ext" "$dir/$file" || return 1
	done
}
[ -f "$deps/kmod-tun.$ext" ] || fetch_deps || { echo "cannot load ip-full and kmod-tun from downloads.openwrt.org"; exit 1; }
mkdir "$W/deps" && cp "$deps"/* "$W/deps/"
if [ -n "$VM" ]; then
	docker build -q --target vm -t mpvpn-openwrt-vm tests/openwrt >/dev/null || exit 1
	img=openwrt-$REL-armsr-armv8-generic-squashfs-combined-efi.img.gz
	url=https://downloads.openwrt.org/releases/$REL/targets/$TARGET
	[ -f "dist/openwrt/deps/$img" ] || {
		curl -fsS -o "$W/$img" "$url/$img" && (cd "$W" && curl -fsS "$url/sha256sums" | grep " \*$img\$" | sha256sum -c --quiet) &&
			mv "$W/$img" dist/openwrt/deps/
	} || { echo "cannot load the OpenWrt image"; exit 1; }
	cp "dist/openwrt/deps/$img" "$W/firmware.img.gz"
	[ "$ext" = apk ] || { echo "VM=1 needs OpenWrt 25.12 or newer"; exit 1; }
	mkdir "$W/feed" "$W/keys" && for f in "$W"/deps/*.apk; do cp "$f" "$W/feed/"; done
	openssl ecparam -name prime256v1 -genkey -noout -out "$W/keys/feed" && openssl ec -in "$W/keys/feed" -pubout -out "$W/feed/test.pem" 2>/dev/null
	docker run --rm --network none -v "$W:/w" alpine:3.25 sh -c 'cd /w/feed && for f in *.apk; do
		n=$(apk adbdump "$f" | sed -n "s/^  name: //p" | head -n 1) v=$(apk adbdump "$f" | sed -n "s/^  version: //p" | head -n 1)
		mv "$f" "$n-$v.apk"; done; apk mkndx --allow-untrusted --sign-key /w/keys/feed -o packages.adb *.apk' >/dev/null || exit 1
	gunzip -c "$W/firmware.img.gz" >"$W/disk.img" 2>/dev/null # exit 2: OpenWrt appends metadata
fi

# --- three machines: client -- router -- internet -----------------------------
for n in "$C" "$I" ${VM:+"$V"}; do docker run -d --name "$n" --network none --privileged -v "$ROOT/tests/openwrt:/t:ro" -v "$W:/w" mpvpn-openwrt-peer sleep infinity >/dev/null; done
# The router waits for its network cards, also after "docker restart".
[ -n "$VM" ] || docker run -d --name "$R" --network none --privileged -v "$W:/w" openwrt/rootfs:x86-64-"$REL" \
	/bin/sh -c 'until [ -e /sys/class/net/eth1 ]; do sleep 1; done; exec /sbin/init' >/dev/null || exit 1
pid() { docker inspect -f '{{.State.Pid}}' "$1"; }
plug() {
	if [ -n "$VM" ]; then # its two network cards end in the client and in the "internet"
		# -no-reboot: a reboot ends QEMU and plug starts it again (the emulated
		# firmware hangs after a warm start).
		docker start "$R" >/dev/null 2>&1 || docker run -d --name "$R" --network none --privileged -v "$W:/w" mpvpn-openwrt-vm qemu-system-aarch64 \
			-M virt -cpu cortex-a53 -smp 4 -m "$RAM" -display none -no-reboot -serial file:/w/console.log -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
			-drive file=/w/disk.img,format=raw,if=virtio \
			-netdev tap,id=lan,ifname=lan,script=no,downscript=no -device virtio-net-pci,netdev=lan,romfile=,mac=52:54:00:00:00:01 \
			-netdev tap,id=wan,ifname=wan,script=no,downscript=no -device virtio-net-pci,netdev=wan,romfile=,mac=52:54:00:00:00:02 \
			-netdev tap,id=vlan,ifname=vlan,script=no,downscript=no -device virtio-net-pci,netdev=vlan,romfile=,mac=52:54:00:00:00:03 >/dev/null || exit 1
		wait_for 10 docker exec "$R" ip link show vlan || { docker logs "$R"; exit 1; }
		nsenter -t "$(pid "$R")" -n ip link set lan netns "$(pid "$C")" name eth0
		nsenter -t "$(pid "$R")" -n ip link set wan netns "$(pid "$I")" name eth0
		nsenter -t "$(pid "$R")" -n ip link set vlan netns "$(pid "$V")" name eth0
	else
	c ip link del eth0 2>/dev/null
	docker exec "$I" ip link del eth0 2>/dev/null
	ip link add eth0 netns "$(pid "$C")" type veth peer name eth0 netns "$(pid "$R")"
	ip link add eth0 netns "$(pid "$I")" type veth peer name eth1 netns "$(pid "$R")"
	fi
	c sh -c 'ip addr add 192.168.1.100/24 dev eth0; ip link set eth0 up; ip route replace default via 192.168.1.1; echo nameserver 192.168.1.1 >/etc/resolv.conf'
	docker exec "$I" sh -c 'ip addr add 203.0.113.1/24 dev eth0; ip link set eth0 up'
}
plug
wait_for 40 r ubus call network.interface.lan status || { echo "router does not boot"; exit 1; }
sleep 3
to_router deps "mpvpn_$V1-r1_$ARCH.$ext"
if [ -n "$VM" ]; then # the LAN bridge as a switch: port eth0 in VLAN 1, eth2 in VLAN 10
	to_router feed
	r sh -c 'uci batch <<-EOF
		add_list network.@device[0].ports=eth2
		set network.v1=bridge-vlan
		set network.v1.device=br-lan
		set network.v1.vlan=1
		add_list network.v1.ports=eth0:u*
		set network.v10=bridge-vlan
		set network.v10.device=br-lan
		set network.v10.vlan=10
		add_list network.v10.ports=eth2:u*
		set network.lan.device=br-lan.1
	EOF'
else
	r uci set network.lan.device=eth0
fi
r sh -c 'uci batch <<-EOF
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
	r sh -c "$INSTALL /w/deps/*" # ip-full, kmod-tun and their libraries
	r $INSTALL "/w/mpvpn_$V1-r1_$ARCH.$ext"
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
c curl -sk -m 60 -H "X-Setup-Pin: $pin" -H 'Content-Type: application/json' -d @/w/setup.json https://192.168.1.1:9090/api/save | grep -q '"ok"'; ok $? "wizard saved"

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
several() { seen=$(for _ in $(seq 12); do web; done | sort -u | wc -l); [ "$seen" -ge 2 ] || [ "$UPLINKS" -lt 2 ]; }
wait_for 20 several; ok $? "several tunnels in use ($seen)"
c dig +short +time=3 leak-one.example @192.168.1.1 | grep -q 11.11.11.11; ok $? "DNS through dnsmasq and MPVPN"
c dig +short +time=3 leak-two.example @1.1.1.1 | grep -q 11.11.11.11; ok $? "DNS to a foreign resolver works"
! grep "DNS $DIRECT " "$W/inet.log" | grep -q leak; ok $? "no DNS query outside the tunnel"
c curl -sk -m 5 -o /dev/null https://192.168.1.1:8443/login; ok $? "admin UI reachable from the LAN"
# Ports that answer: from the internet none, whatever listens on the router.
open_ports() { # CONTAINER ADDRESS
	docker exec "$1" python3 -c 'import socket, sys
for p in (22, 53, 80, 443, 3128, 5453, 8080, 8443, 9090):
    s = socket.socket(); s.settimeout(1)
    if s.connect_ex((sys.argv[1], p)) == 0: print(p, end=" ")
    s.close()' "$2"
}
p=$(open_ports "$C" 192.168.1.1); echo "$p" | grep -qw 8443; ok $? "port scan from the LAN sees the admin UI ($p)"
p=$(open_ports "$I" $DIRECT); [ -z "$p" ]; ok $? "port scan from the internet finds nothing ($p)"
r test -s /etc/mpvpn/config.vault && [ -z "$(r sh -c 'find /etc/mpvpn -type f -exec ls -l {} + | grep -v "^-rw-------"')" ]; ok $? "secrets readable by root only"
[ "$(r uci -q get dhcp.lan.ra)" = disabled ]; ok $? "router hands out no IPv6"

vlan_dhcp() { docker exec "$V" sh -c 'ip link set eth0 up; udhcpc -i eth0 -n -q -t 3 -T 2'; }
vlan_online() { docker exec "$V" curl -s -m $((2 * SLOW)) http://11.11.11.11/ | grep -q "from 10.77.0.2"; }
if [ -n "$VM" ]; then
	r sh -c 'set -a; . /etc/mpvpn/vault.env; mpvpn-pro -config /etc/mpvpn/config.vault -set "vlans=[{\"id\":10,\"name\":\"IoT\",\"parent\":\"br-lan\",
		\"address\":\"10.10.0.1/24\",\"uplinks\":[\"t2\"],\"isolate\":true,\"dhcp\":{\"enabled\":true,\"range_start\":\"10.10.0.100\",\"range_end\":\"10.10.0.150\"}}]"' >"$W/vlan.log" 2>&1
	wait_for 10 vlan_dhcp; ok $? "VLAN: address from MPVPN's DHCP server"
	wait_for 10 vlan_online; ok $? "VLAN: online"
	! for _ in 1 2 3 4 5 6; do docker exec "$V" curl -s -m 6 http://11.11.11.11/; done | grep -qv 'from 10.77.0.2'; ok $? "VLAN: only through its own uplink"
	docker exec "$V" dig +short +time=6 +tries=1 vlan-dns.example @10.10.0.1 | grep -q 11.11.11.11 && grep vlan-dns "$W/inet.log" | grep -q 'DNS 10.77.0.2 '; ok $? "VLAN: DNS through its own uplink"
	! docker exec "$V" sh -c 'ping -c 1 -W 3 192.168.1.100 || curl -s -m 4 http://192.168.1.1/ || curl -s -m 4 http://10.10.0.1/' >/dev/null; ok $? "VLAN: isolated from LAN and router"
fi

# remote access (road warrior): a phone in the "internet" reaches the router
r sh -c 'set -a; . /etc/mpvpn/vault.env; m="mpvpn-pro -config /etc/mpvpn/config.vault"
	$m -set rw_wg=yes -set rw_wg_endpoint=203.0.113.2 && $m -rw-add phone' >"$W/rw.log" 2>&1
wait_for 10 r sh -c 'uci -q get firewall.mpvpn_in_udp.dest_port | grep -qw 51831'; ok $? "remote access: port opened in the OpenWrt firewall"
docker exec "$I" sh -c 'sed -n "/^\[Interface\]/,\$p" /w/rw.log | grep -E "^\[|^(PrivateKey|PublicKey|PresharedKey|Endpoint|PersistentKeepalive) *=" >/w/rw.conf
	echo "AllowedIPs = 10.255.78.0/24" >>/w/rw.conf
	/w/wireguard-go rw0 >/dev/null 2>&1; wg setconf rw0 /w/rw.conf; ip addr add "$(sed -n "s/^Address *= *//p" /w/rw.log | cut -d, -f1)" dev rw0; ip link set rw0 up; ip route replace 10.255.78.0/24 dev rw0'
wait_for 10 docker exec "$I" ping -c 1 -W 3 10.255.78.1; ok $? "remote access: device from the internet is connected"
docker exec "$I" dig +short +time=6 +tries=2 rw-dns.example @10.255.78.1 | grep -q 11.11.11.11; ok $? "remote access: DNS"
p=$(open_ports "$I" 10.255.78.1); [ -z "${p/#53 /}" ]; ok $? "remote access: nothing but DNS answers on the router ($p)"
r sh -c 'set -a; . /etc/mpvpn/vault.env; mpvpn-pro -config /etc/mpvpn/config.vault -set rw_wg=no' >/dev/null 2>&1
wait_for 10 sh -c "! docker exec $I ping -c 1 -W 2 10.255.78.1"; ! r uci -q get firewall.mpvpn_in_udp >/dev/null; ok $? "remote access: port closed again"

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
watch_leaks() { # every answer of the web server to the client goes to $W/seen
	docker exec -d "$C" sh -c 'touch /w/watch; while [ -e /w/watch ]; do curl -s -m 1 http://11.11.11.11/; sleep 0.2; done >/w/seen'
}
restart() { # [COMMAND that reboots the virtual machine]
	if [ -n "$VM" ]; then
		r sh -c "(sleep 1; ${1:-reboot}) >/dev/null 2>&1 &"
		timeout 180 docker wait "$R" >/dev/null || return 1
		c ssh "${SSH[@]}" -O exit root@192.168.1.1 2>/dev/null
		plug
	else
		docker restart -t 3 "$R" >/dev/null; plug
	fi
}
watch_leaks
restart
wait_for 40 r nft list table inet mpvpn; ok $? "reboot: kill switch is active"
wait_for 60 online $TUNNEL; ok $? "reboot: online by itself"
rm -f "$W/watch"; ! grep -q "from $DIRECT" "$W/seen"; ok $? "reboot: nothing left outside the tunnel meanwhile"
[ "$db" = "$(r ls -i /etc/mpvpn/data/mpvpn.db)" ] && [ "$(r readlink /var/lib/mpvpn)" = /etc/mpvpn/data ]; ok $? "reboot: database kept"

# --- upgrade + removal --------------------------------------------------------------
to_router "mpvpn_$V2-r1_$ARCH.$ext"
# shellcheck disable=SC2086
r $INSTALL "/w/mpvpn_$V2-r1_$ARCH.$ext" >"$W/upgrade.log" 2>&1
r mpvpn-pro -version 2>/dev/null | grep -q "$V2"; ok $? "upgrade to the next version"
[ "$(r uci get mpvpn.main.enabled)" = 1 ] && wait_for 60 online $TUNNEL; ok $? "upgrade keeps the settings, online again"
# New firmware, settings kept: MPVPN installs what is missing and comes back by
# itself. -p writes the whole image; copying single partitions hangs in the
# emulated ARM machine.
if [ -n "$VM" ]; then
	to_router feed/test.pem # /tmp was emptied by the reboot
	r sh -c 'cp /tmp/w/test.pem /etc/apk/keys/ && echo /etc/apk/keys/test.pem >>/etc/sysupgrade.conf
		echo http://feed.example/feed/packages.adb >>/etc/apk/repositories.d/customfeeds.list'
	c sh -c "cd /w && scp -O ${SSH[*]} firmware.img.gz root@192.168.1.1:/tmp/"
	watch_leaks
	restart "sysupgrade -p /tmp/firmware.img.gz"
	wait_for 40 r nft list table inet mpvpn; ok $? "firmware update: kill switch is active at once"
	wait_for 90 online $TUNNEL; ok $? "firmware update: online with the old settings, by itself"
	r logread | grep -q 'firmware update: packages installed' && r mpvpn-pro -version | grep -q "$V2"; ok $? "firmware update: missing packages were installed again"
	! r nft list table inet mpvpn_restore >/dev/null 2>&1; ok $? "firmware update: exception for the download is gone"
	rm -f "$W/watch"; ! grep -q "from $DIRECT" "$W/seen"; ok $? "firmware update: nothing left outside the tunnel"
	wait_for 10 vlan_dhcp && wait_for 20 vlan_online; ok $? "firmware update: VLAN works again"
fi
[ -z "${KEEP:-}" ] || cp "$W/before" "/tmp/$ID.before"
if [ -z "${STAY:-}" ]; then
	# The firmware update took the package out of the package manager's list.
	# shellcheck disable=SC2086
	[ -z "$VM" ] || { to_router "mpvpn_$V2-r1_$ARCH.$ext"; r $INSTALL "/w/mpvpn_$V2-r1_$ARCH.$ext" >"$W/again.log" 2>&1; ok $? "firmware update: package registered again"; }
	# shellcheck disable=SC2086
	r $REMOVE >"$W/remove.log" 2>&1; ok $? "package removed"
	wait_for 20 online $DIRECT; ok $? "removal: client online through the plain router again"
	settings >"$W/after"
	diff "$W/before" "$W/after"; ok $? "removal: firewall, DNS and network settings as before"
fi

if [ $fail != 0 ]; then
	r logread | grep -i 'mpvpn\|firewall' | tail -n 40
	[ -z "$VM" ] || tail -n 20 "$W/console.log"
	tail -n 5 "$W"/{install,upgrade,remove}.log
fi
echo "RESULT OpenWrt $REL${VM:+ (ARM, $RAM MiB)}: $pass passed, $fail failed"
[ $fail = 0 ]
