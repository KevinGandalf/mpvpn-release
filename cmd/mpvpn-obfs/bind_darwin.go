package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

// relayDialer binds the relay connection to the physical interface
// (IP_BOUND_IF) so it bypasses the WireGuard tunnel's default route.
func relayDialer(iface string, _ int) (obfuscation.DialFunc, string, error) {
	if iface == "auto" {
		var err error
		if iface, err = defaultIface(); err != nil {
			return nil, "", err
		}
	}
	if iface == "" || iface == "none" {
		d := &net.Dialer{}
		return d.DialContext, "unbound", nil
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, "", fmt.Errorf("interface %s: %w", iface, err)
	}
	if strings.HasPrefix(iface, "utun") {
		return nil, "", fmt.Errorf("the default route already goes through %s (a VPN is active) – start mpvpn-obfs before the WireGuard tunnel or pass -iface en0", iface)
	}
	idx := ifi.Index
	d := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, idx)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", addr)
	}, "bound to " + iface, nil
}

// defaultIface: the interface of the route to the internet right now.
func defaultIface() (string, error) {
	c, err := net.Dial("udp4", "192.0.2.1:9") // no packet is sent
	if err != nil {
		return "", fmt.Errorf("no IPv4 default route: %w", err)
	}
	local := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	ifs, _ := net.Interfaces()
	for _, ifi := range ifs {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				return ifi.Name, nil
			}
		}
	}
	return "", fmt.Errorf("interface for %s not found", local)
}
