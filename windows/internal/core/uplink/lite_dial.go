package uplink

import (
	"context"
	"net"
	"time"
)

// DialPhysical connects past the tunnels, through the physical network card
// (leak test: the address of the own line; local names at the router).
func DialPhysical(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		network = "tcp4"
	case "udp":
		network = "udp4"
	}
	d := net.Dialer{Control: markSocket, Resolver: endpointResolver, Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// PhysicalDNSServer is one of the resolvers set with SetPhysicalDNS ("" = none).
func PhysicalDNSServer() string {
	p := physDNS.Load()
	if p == nil || len(*p) == 0 {
		return ""
	}
	return net.JoinHostPort((*p)[int(nextDNS.Add(1))%len(*p)].String(), "53")
}
