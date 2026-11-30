#!/bin/sh
# ipsec-interop.sh – MPVPN's IPsec/IKEv2 uplink (go-ipsec, userspace) against
# a real strongSwan responder, on one Linux host:
#
#   root namespace                         namespace "ikesrv"
#   go test (IPsecUplink) ── veth 10.99.0.1 ═ 10.99.0.2 ── charon (strongSwan)
#                                                          kernel-libipsec (userspace ESP, TUN)
#                                                          target 172.31.255.1 (lo) – only via the tunnel
#
# strongSwan runs with kernel-libipsec, so the host kernel needs no ESP
# support (only TUN + netlink). Needs root, ip netns, openssl and the
# packages strongswan-charon, libcharon-extra-plugins (Debian/Ubuntu) or
# strongswan (Alpine). Usage: sudo tests/ipsec-interop.sh
# Exit code is the test's. docs/ipsec-ikev2.md.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NS=ikesrv
CHARON=$(command -v charon || ls /usr/lib/ipsec/charon /usr/libexec/ipsec/charon /usr/lib/strongswan/charon 2>/dev/null | head -1)
SWANCTL=$(command -v swanctl)
[ -x "$CHARON" ] && [ -x "$SWANCTL" ] || { echo "strongSwan (charon, swanctl) not installed"; exit 2; }

netclean() {
	ip netns pids $NS 2>/dev/null | xargs -r kill 2>/dev/null || true
	ip netns del $NS 2>/dev/null || true
	ip link del ike-veth0 2>/dev/null || true
}
netclean
W=$(mktemp -d /tmp/mpvpn-ike.XXXXXX)
trap 'netclean; [ -n "${KEEP:-}" ] || rm -rf "$W"' EXIT

# --- network
ip netns add $NS
ip link add ike-veth0 type veth peer name ike-veth1
ip link set ike-veth1 netns $NS
ip addr add 10.99.0.1/24 dev ike-veth0 && ip link set ike-veth0 up
ip netns exec $NS sh -c 'ip addr add 10.99.0.2/24 dev ike-veth1 && ip link set ike-veth1 up && ip link set lo up && ip addr add 172.31.255.1/32 dev lo'

# --- PKI: CA + server certificate (SAN vpn.test)
cd "$W"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=MPVPN Test CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=vpn.test" >/dev/null 2>&1
printf 'subjectAltName=DNS:vpn.test\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.7.3.17\n' >srv.ext
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile srv.ext >/dev/null 2>&1
openssl x509 -in ca.crt -outform DER -out ca.der
mkdir -p swanctl/x509 swanctl/x509ca swanctl/private swanctl/x509ocsp swanctl/x509aa swanctl/x509ac swanctl/x509crl swanctl/pubkey swanctl/rsa swanctl/ecdsa swanctl/bliss swanctl/pkcs8 swanctl/pkcs12
cp srv.crt swanctl/x509/ && cp ca.crt swanctl/x509ca/ && cp srv.key swanctl/private/

# --- strongSwan: EAP-MSCHAPv2 and PSK, virtual IPs from a pool, DNS pushed
cat >strongswan.conf <<EOF
charon {
	port = 500
	port_nat_t = 4500
	install_routes = no
	load = random nonce openssl pem pkcs1 pkcs8 x509 pubkey curve25519 gcm hmac sha1 sha2 md5 kernel-libipsec kernel-netlink socket-default vici attr eap-identity eap-mschapv2
	plugins {
		vici { socket = unix://$W/charon.vici }
		kernel-libipsec { allow_peer_ts = yes }
	}
	filelog { stderr { default = 1 ike = 2 } }
}
EOF
cat >swanctl/swanctl.conf <<'SWAN'
connections {
	eap {
		version = 2
		pools = pool4
		proposals = aes256gcm16-prfsha256-curve25519, aes256-sha256-modp2048
		send_certreq = no
		send_cert = always
		local {
			auth = pubkey
			certs = srv.crt
			id = vpn.test
		}
		remote {
			auth = eap-mschapv2
			eap_id = %any
		}
		children {
			net {
				local_ts = 0.0.0.0/0
				esp_proposals = aes256gcm16, aes256-sha256
			}
		}
	}
	psk {
		version = 2
		pools = pool4
		proposals = aes256gcm16-prfsha256-curve25519
		local {
			auth = psk
			id = gw.test
		}
		remote {
			auth = psk
			id = client@test
		}
		children {
			net {
				local_ts = 0.0.0.0/0
				esp_proposals = aes256gcm16
			}
		}
	}
}
pools {
	pool4 {
		addrs = 10.120.0.0/24
		dns = 10.120.0.1
	}
}
secrets {
	eap-alice {
		id = alice
		secret = "s3cret-pass"
	}
	ike-psk {
		id-1 = gw.test
		id-2 = client@test
		secret = "psk-test-secret"
	}
}
SWAN

STRONGSWAN_CONF=$W/strongswan.conf ip netns exec $NS "$CHARON" >"$W/charon.log" 2>&1 &
echo $! >"$W/charon.pid"
for _ in $(seq 1 50); do [ -S "$W/charon.vici" ] && break; sleep 0.1; done
"$SWANCTL" --load-all --file "$W/swanctl/swanctl.conf" --uri "unix://$W/charon.vici" >/dev/null
# kernel-libipsec: own route for the pool only (with install_routes it would
# route the client's outer network – and its own IKE answers – into ipsec0)
for _ in $(seq 1 30); do ip netns exec $NS ip link show ipsec0 >/dev/null 2>&1 && break; sleep 0.1; done
ip netns exec $NS sh -c 'ip link set ipsec0 up; ip route replace 10.120.0.0/24 dev ipsec0' 
# a TCP service and a ping target behind the tunnel only (big.bin: 2 MiB)
head -c 2097152 /dev/urandom >"$W/big.bin"
ip netns exec $NS sh -c "cd $W && exec python3 -m http.server --bind 172.31.255.1 8080" >/dev/null 2>&1 &
HTTPPID=$!
sleep 0.5

cd "$ROOT"
set +e
MPVPN_IKE_SERVER=10.99.0.2 MPVPN_IKE_DIR=$W go test -count=1 -run "TestIPsecInterop${ONLY:+/$ONLY}" -v ./internal/uplink/ >"$W/test.log" 2>&1
rc=$?
set -e
grep -E '^(=== RUN|--- |    ipsec_interop|ok|FAIL|PASS)' "$W/test.log" | grep -v '^=== RUN' || true
kill $HTTPPID 2>/dev/null || true
if [ $rc -ne 0 ]; then echo "--- test log"; tail -40 "$W/test.log"; echo "--- charon log"; tail -60 "$W/charon.log"; fi
exit $rc
