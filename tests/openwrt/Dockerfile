# The two machines around the router in tests/openwrt-e2e.sh: the "internet"
# (WireGuard server, DNS, web server) and a LAN client.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
	wireguard-tools iproute2 nftables curl bind9-dnsutils python3 iputils-ping \
	&& rm -rf /var/lib/apt/lists/*
# Newer Ubuntu hosts have an AppArmor profile for /usr/bin/wg that also catches
# privileged containers and forbids reading a config outside /etc/wireguard.
RUN mv /usr/bin/wg /usr/local/bin/wg
