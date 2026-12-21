package fremd

// glibcShimSource is contrib/fremd/glibcshim.c (a test keeps them equal);
// the installer compiles it on musl systems for the NordVPN client.
const glibcShimSource = `// glibcshim.c – two glibc functions that Alpine's gcompat (1.1) lacks and the
// NordVPN Linux client needs (nordvpnd: fcntl64; libquench/libtelio:
// __res_init). MPVPN preloads it for the nordvpn preset (docs/fremd-client.md):
//   gcc -shared -fPIC -O2 -o /etc/mpvpn/fremd/bin/libmpvpn-glibcshim.so glibcshim.c
// SPDX-License-Identifier: GPL-3.0-or-later
#include <fcntl.h>
#include <resolv.h>
#include <stdarg.h>

int fcntl64(int fd, int cmd, ...) {
	va_list ap;
	va_start(ap, cmd);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	return fcntl(fd, cmd, arg);
}

int __res_init(void) { return res_init(); }
`
