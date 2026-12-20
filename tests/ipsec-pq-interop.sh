#!/bin/sh
# ipsec-pq-interop.sh – MPVPN's IPsec/IKEv2 uplink with the hybrid
# post-quantum key exchange (X25519 + ML-KEM, RFC 9370 over IKE_INTERMEDIATE,
# RFC 9242) against a real strongSwan 6 responder in a Docker container:
#
#   host                                   container (strongSwan 6, Ubuntu 26.04)
#   go test (IPsecUplink, go-ipsec) ─UDP─▶ charon: ML-KEM via OpenSSL 3.5,
#                                          kernel-libipsec (userspace ESP, TUN)
#                                          target 172.31.255.1:8080 (lo) – only via the tunnel
#
# Connections on the responder (all PSK, pool 10.120.0.0/24):
#   client@test    x25519 + ke1_mlkem768 (required)
#   k1024@test     x25519 + ke1_mlkem1024 (required)
#   srvrekey@test  like client@test, the server rekeys the IKE SA every ~10 s
#                  (CREATE_CHILD_SA + IKE_FOLLOWUP_KE initiated by strongSwan)
# A second container is a classic server (x25519 only, classic@test): PQ = auto
# falls back, PQ = require refuses. It has to be its own server – strongSwan
# picks the IKE proposals before it knows the peer's identity.
#
# Needs Docker and Go; the image is built from tests/ipsec-pq/Dockerfile
# (override with STRONGSWAN_IMAGE). Usage: tests/ipsec-pq-interop.sh.
# docs/ipsec-ikev2.md.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${STRONGSWAN_IMAGE:-}
if [ -z "$IMAGE" ]; then
	IMAGE=mpvpn/strongswan-pq
	docker build -q -t $IMAGE "$ROOT/tests/ipsec-pq" >/dev/null
fi
NAME=mpvpn-ikepq-$$
W=$(mktemp -d /tmp/mpvpn-ikepq.XXXXXX)
chmod 755 "$W"
trap 'docker rm -f $NAME $NAME-classic >/dev/null 2>&1 || true; [ -n "${KEEP:-}" ] || rm -rf "$W"' EXIT

CGO_ENABLED=0 go build -o "$W/httpd" "$ROOT/tests/ipsec-pq/httpd.go"
head -c 2097152 /dev/urandom >"$W/big.bin"

cat >"$W/strongswan.conf" <<'SWAN'
charon {
	port = 500
	port_nat_t = 4500
	install_routes = no
	load = random nonce openssl pem pkcs1 pkcs8 x509 pubkey hmac sha2 kernel-libipsec kernel-netlink socket-default vici attr
	plugins {
		vici { socket = unix:///w/charon.vici }
		kernel-libipsec { allow_peer_ts = yes }
	}
	filelog { stderr { default = 1 ike = 2 enc = 1 } }
}
SWAN

conn() { # name id proposals [extra]
	cat <<CONN
	$1 {
		version = 2
		pools = pool4
		proposals = $3
		${4:-}
		local { auth = psk
			id = gw.test }
		remote { auth = psk
			id = $2 }
		children { net { local_ts = 0.0.0.0/0
			esp_proposals = aes256gcm16 } }
	}
CONN
}
{
	echo "connections {"
	conn pq client@test "aes256gcm16-prfsha256-x25519-ke1_mlkem768"
	conn pq1024 k1024@test "aes256gcm16-prfsha256-x25519-ke1_mlkem1024"
	conn srvrekey srvrekey@test "aes256gcm16-prfsha256-x25519-ke1_mlkem768" "rekey_time = 10s
		rand_time = 0s
		over_time = 60s"
	cat <<'SWAN'
}
pools { pool4 { addrs = 10.120.0.0/24
	dns = 10.120.0.1 } }
secrets {
	ike-psk {
		id-1 = gw.test
		id-2 = client@test
		id-3 = k1024@test
		id-4 = srvrekey@test
		id-5 = classic@test
		secret = "psk-test-secret"
	}
}
SWAN
} >"$W/swanctl.conf"
{
	echo "connections {"
	conn classic classic@test "aes256gcm16-prfsha256-x25519"
	echo "}"
	sed -n '/^pools/,$p' "$W/swanctl.conf"
} >"$W/swanctl-classic.conf"
mkdir -p "$W/classic"
sed 's#/w/charon.vici#/w/classic/charon.vici#' "$W/strongswan.conf" >"$W/strongswan-classic.conf"

# a host kernel without IPv6 (MPVPN test VMs): see tests/ipsec-pq/no6.c
PRELOAD=
[ -e /proc/net/if_inet6 ] || PRELOAD=/usr/local/lib/no6.so
start() { # container strongswan.conf swanctl.conf vici-socket
	docker run -d --name "$1" --cap-add NET_ADMIN --device /dev/net/tun -v "$W:/w" -e STRONGSWAN_CONF=/w/$2 -e LD_PRELOAD=$PRELOAD \
		--entrypoint sh "$IMAGE" -c 'ip addr add 172.31.255.1/32 dev lo && (/w/httpd -dir /w &) && exec /usr/lib/ipsec/charon' >/dev/null
	for _ in $(seq 1 50); do [ -S "$W/$4" ] && break; sleep 0.2; done
	docker exec "$1" swanctl --load-all --file /w/$3 --uri unix:///w/$4 >/dev/null
	# kernel-libipsec: route only the pool into ipsec0 (install_routes would also
	# route the answers to the client's outer address into the tunnel)
	for _ in $(seq 1 30); do docker exec "$1" ip link show ipsec0 >/dev/null 2>&1 && break; sleep 0.2; done
	docker exec "$1" sh -c 'ip link set ipsec0 up && ip route replace 10.120.0.0/24 dev ipsec0'
}
start $NAME strongswan.conf swanctl.conf charon.vici
start $NAME-classic strongswan-classic.conf swanctl-classic.conf classic/charon.vici
SRV2=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $NAME-classic)
SRV=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $NAME)
echo "strongSwan $(docker exec $NAME swanctl --version --uri unix:///w/charon.vici 2>/dev/null | head -1 || true), $(docker exec $NAME openssl version) at $SRV"

cd "$ROOT"
set +e
MPVPN_IKEPQ_SERVER=$SRV MPVPN_IKEPQ_CLASSIC=$SRV2 MPVPN_IKE_NOMARK=1 go test -count=1 -run "TestIPsecPQInterop${ONLY:+/$ONLY}" -v ./internal/uplink/ >"$W/test.log" 2>&1
rc=$?
set -e
grep -E '^\s*(--- |ipsec_pq_interop|ok|FAIL|PASS)' "$W/test.log" || true
docker logs $NAME >"$W/charon.log" 2>&1 || true
echo "charon: $(grep -c 'IKE_INTERMEDIATE' "$W/charon.log") IKE_INTERMEDIATE, $(grep -c 'IKE_FOLLOWUP_KE' "$W/charon.log") IKE_FOLLOWUP_KE log lines"
if [ $rc -ne 0 ]; then echo "--- test log"; tail -60 "$W/test.log"; echo "--- charon log"; tail -80 "$W/charon.log"; fi
exit $rc
