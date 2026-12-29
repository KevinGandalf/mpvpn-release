package uplink

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// physDNS are the resolvers of the physical network. Names of tunnel servers
// are looked up there: the system's own resolver points into the tunnels.
var physDNS atomic.Pointer[[]netip.Addr]

// SetPhysicalDNS sets them; empty means use the system's resolver.
func SetPhysicalDNS(s []netip.Addr) {
	s = append([]netip.Addr(nil), s...)
	physDNS.Store(&s)
}

var nextDNS atomic.Uint32

var endpointResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Control: markSocket, Timeout: 3 * time.Second}
		if p := physDNS.Load(); p != nil && len(*p) > 0 {
			s := (*p)[int(nextDNS.Add(1))%len(*p)]
			addr = net.JoinHostPort(s.String(), "53")
		} else if isPhysicalSet() {
			return nil, errors.New("the network has no IPv4 DNS server")
		}
		return d.DialContext(ctx, network, addr)
	},
}

// Physical returns what SetPhysical set.
func Physical() (index uint32, set bool) {
	phys.Lock()
	defer phys.Unlock()
	return phys.index, phys.set
}

func isPhysicalSet() bool { _, set := Physical(); return set }
