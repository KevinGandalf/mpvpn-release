# strongSwan 6 from Ubuntu 26.04 (ML-KEM through the openssl plugin with
# OpenSSL ≥ 3.5) with kernel-libipsec: userspace ESP, so the host kernel needs
# no ESP/XFRM modules – only TUN. Used by tests/ipsec-pq-interop.sh.
FROM ubuntu:26.04 AS shim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libc6-dev
COPY no6.c /src/no6.c
RUN gcc -shared -fPIC -O2 -o /no6.so /src/no6.c -ldl

FROM ubuntu:26.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
	strongswan-charon strongswan-swanctl libcharon-extra-plugins libstrongswan-extra-plugins iproute2 iputils-ping openssl \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=shim /no6.so /usr/local/lib/no6.so
