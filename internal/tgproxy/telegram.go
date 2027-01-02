// Package tgproxy is MPVPN's own Telegram proxy (docs/telegram-proxy.md):
// a SOCKS5 server for devices inside the road-warrior tunnel (socks.go) and
// the server side of Telegram's WEB proxy type behind the HTTPS camouflage
// (web.go, session.go, mtproto.go). Both reach nothing but Telegram's own
// addresses, and only through the VPN tunnels chosen for them.
package tgproxy

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Networks are Telegram's IPv4 networks, as published in
// https://core.telegram.org/resources/cidr.txt (2027-01-02).
var Networks = []netip.Prefix{
	netip.MustParsePrefix("91.105.192.0/23"),
	netip.MustParsePrefix("91.108.4.0/22"),
	netip.MustParsePrefix("91.108.8.0/22"),
	netip.MustParsePrefix("91.108.12.0/22"),
	netip.MustParsePrefix("91.108.16.0/22"),
	netip.MustParsePrefix("91.108.20.0/22"),
	netip.MustParsePrefix("91.108.56.0/22"),
	netip.MustParsePrefix("149.154.160.0/20"),
	netip.MustParsePrefix("185.76.151.0/24"),
}

// Allowed: an address of Telegram on one of the ports its apps use.
func Allowed(a netip.AddrPort) bool {
	switch a.Port() {
	case 80, 443, 5222:
	default:
		return false
	}
	ip := a.Addr().Unmap()
	for _, p := range Networks {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// dcAddrs are Telegram's data centres (the same list as in its open-source
// apps), used by the WEB side, where the app names only the number.
var dcAddrs = map[int]netip.AddrPort{
	1:   netip.MustParseAddrPort("149.154.175.50:443"),
	2:   netip.MustParseAddrPort("149.154.167.51:443"),
	3:   netip.MustParseAddrPort("149.154.175.100:443"),
	4:   netip.MustParseAddrPort("149.154.167.91:443"),
	5:   netip.MustParseAddrPort("149.154.171.5:443"),
	203: netip.MustParseAddrPort("91.105.192.100:443"),
}

// Dial connects to dst through the tunnels of a mode; release is called when
// the connection has ended. src is the client (invalid: unknown).
type Dial func(src netip.Addr, dst netip.AddrPort) (c net.Conn, release func(), err error)

var errNotTelegram = errors.New("not an address of Telegram")

const defaultIdle = 10 * time.Minute

// pipe copies both ways until one side ends or nothing moved for idle.
func pipe(a, b io.ReadWriteCloser, idle time.Duration, up, down *atomic.Int64) {
	if idle <= 0 {
		idle = defaultIdle
	}
	closeBoth := func() { a.Close(); b.Close() }
	t := time.AfterFunc(idle, closeBoth)
	defer t.Stop()
	done := make(chan struct{}, 2)
	cp := func(dst io.Writer, src io.Reader, n *atomic.Int64) {
		buf := make([]byte, 32<<10)
		for {
			k, err := src.Read(buf)
			if k > 0 {
				t.Reset(idle)
				if _, werr := dst.Write(buf[:k]); werr != nil {
					break
				}
				n.Add(int64(k))
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go cp(b, a, up)
	go cp(a, b, down)
	<-done
	closeBoth()
	<-done
}
