package main

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

// relayDialer marks the relay connection with wg-quick's fwmark so its
// policy routing sends it past the tunnel (needs CAP_NET_ADMIN).
func relayDialer(_ string, mark int) (obfuscation.DialFunc, string, error) {
	if mark == 0 {
		d := &net.Dialer{}
		return d.DialContext, "no fwmark", nil
	}
	d := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		})
		if err != nil {
			return err
		}
		if serr != nil {
			return fmt.Errorf("fwmark %d (run as root or -mark 0): %w", mark, serr)
		}
		return nil
	}}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", addr)
	}, fmt.Sprintf("fwmark %d", mark), nil
}
