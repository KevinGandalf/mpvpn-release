//go:build linux

package uplink

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// endpointResolver resolves WireGuard endpoint hostnames outside the tunnel.
//
// In capture mode all DNS (udp/tcp 53) is routed into the tunnel table, and
// after a restart or crash those rules (and the kill switch) are still in
// place while the tunnel is not up yet. An unmarked lookup would then hit the
// blackhole and the uplink could never come up. Marking the resolver's
// sockets with the WireGuard fwmark sends them through the "fwmark -> main"
// rule, which the kill switch allows – the same path the WireGuard UDP itself
// takes. Endpoint lookups have to leave outside the tunnel anyway (the tunnel
// needs the address first), exactly as with wg-quick.
var endpointResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Control: markSocket}
		return d.DialContext(ctx, network, address)
	},
}

func markSocket(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, SocketMark)
	}); err != nil {
		return err
	}
	// Without CAP_NET_ADMIN (tests, non-root dev runs) the mark cannot be set;
	// resolve unmarked then, which works whenever capture is off.
	if serr == unix.EPERM {
		return nil
	}
	return serr
}
