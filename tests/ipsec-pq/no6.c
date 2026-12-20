// no6.so – test shim for tests/ipsec-pq-interop.sh: on a kernel without IPv6
// strongSwan's libipsec refuses to create its TUN device because it cannot open
// an AF_INET6 helper socket. Hand it an AF_INET one (only DGRAM, protocol 0).
#include <dlfcn.h>
#include <sys/socket.h>
int socket(int domain, int type, int protocol) {
	static int (*real)(int, int, int);
	if (!real) real = dlsym(RTLD_NEXT, "socket");
	if (domain == AF_INET6 && (type & 0xf) == SOCK_DGRAM && protocol == 0) domain = AF_INET;
	return real(domain, type, protocol);
}
