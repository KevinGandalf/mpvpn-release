package hy2

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// Every UDP session costs a socket. One device must not use up the file
// descriptors that the tunnels and the web interface need.
const (
	maxUDPSessions = 512  // per connection
	maxUDPTotal    = 2048 // all devices together
)

var own struct {
	sync.Mutex
	addrs map[netip.Addr]bool
	at    time.Time
}

// ownAddr reports whether a belongs to this box. The list is kept for a few
// seconds, because every datagram asks. When it cannot be read, nothing is let through.
var ownAddr = func(a netip.Addr) bool {
	own.Lock()
	defer own.Unlock()
	if own.addrs == nil || time.Since(own.at) > 5*time.Second {
		list, err := net.InterfaceAddrs()
		if err != nil {
			return true
		}
		own.addrs, own.at = map[netip.Addr]bool{}, time.Now()
		for _, x := range list {
			if n, ok := x.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					own.addrs[ip.Unmap()] = true
				}
			}
		}
	}
	return own.addrs[a]
}
