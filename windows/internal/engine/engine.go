// Package engine takes the packets of the virtual network card and sends each
// connection through one of the tunnels.
//
// It ends every TCP and UDP connection of the PC in a userspace network stack
// (gVisor) and opens it again inside a tunnel. That makes it possible to use
// several tunnels at once and to try the next one when a connect fails.
// It is the small sibling of internal/stack in mpvpn-full, without VLANs,
// rules and Linux host setup.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/balancer"
	"github.com/KevinGandalf/mpvpn-win/internal/core/metrics"
	"github.com/KevinGandalf/mpvpn-win/internal/core/proxy"
	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/split"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID = 1

	dialTotal      = 10 * time.Second // whole connect, over all tunnels tried
	dialAttempt    = 3 * time.Second  // one attempt while others are left
	dialAttemptMin = 1500 * time.Millisecond

	tcpIdle = 2 * time.Hour // like Windows' own keepalive time
	udpIdle = 2 * time.Minute

	maxUDPFlows = 4096
)

// Strategies.
const (
	Sites     = "sites"      // each website keeps one tunnel
	LeastConn = "leastconn"  // the tunnel with the fewest connections
	LowestRTT = "lowest-rtt" // the fastest tunnel
	Failover  = "failover"   // the first tunnel that works
)

// ValidStrategy reports whether s is a known strategy.
func ValidStrategy(s string) bool { _, ok := strategies[s]; return ok }

var strategies = map[string]func() balancer.Strategy{
	Sites:     func() balancer.Strategy { return balancer.NewSticky() },
	LeastConn: func() balancer.Strategy { return balancer.NewLeastConn() },
	LowestRTT: func() balancer.Strategy { return balancer.NewLowestRTT() },
	Failover:  func() balancer.Strategy { return balancer.NewFailover() },
}

type picker struct {
	name string
	bal  balancer.Strategy
}

// Engine is the running packet engine.
type Engine struct {
	stack  *stack.Stack
	ups    *uplink.Set
	picker atomic.Pointer[picker]
	total  metrics.Counter
	udp    chan struct{}
	DNS    *DNS
	direct metrics.Counter

	// Split are the exceptions from the usual spread (nil: none).
	Split atomic.Pointer[split.Table]
	// Owner names the program behind one of the PC's connections (nil:
	// unknown).
	Owner atomic.Pointer[func(udp bool, local netip.AddrPort) string]
}

// Direct counts what went past the tunnels because a rule says so.
func (e *Engine) Direct() *metrics.Counter { return &e.direct }

// connect makes the connection the way the rules want it, and says which
// counter it belongs to.
func (e *Engine) connect(network string, dst netip.Addr, dstPort uint16, local netip.AddrPort) (net.Conn, *metrics.Counter, error) {
	target := netip.AddrPortFrom(dst, dstPort).String()
	d := e.Split.Load().Match(e.DNS.hostOf(dst), dst, func() string {
		if f := e.Owner.Load(); f != nil {
			return (*f)(network == "udp", local)
		}
		return ""
	})
	if d.Direct {
		// Never through a tunnel instead: the user chose the own line.
		ctx, cancel := context.WithTimeout(context.Background(), dialTotal)
		defer cancel()
		c, err := uplink.DialPhysical(ctx, network, target)
		return c, &e.direct, err
	}
	c, err := e.dial(network, dst, target, d.Tunnel)
	return c, &e.total, err
}

// New starts an engine on ep. It serves DNS itself for every query that
// arrives on port 53, whatever server it was meant for.
func New(ep stack.LinkEndpoint, ups *uplink.Set, strategy string) (*Engine, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	e := &Engine{stack: s, ups: ups, udp: make(chan struct{}, maxUDPFlows)}
	e.DNS = newDNS(e)
	if err := e.SetStrategy(strategy); err != nil {
		return nil, err
	}
	// The hop over the virtual card has no stale duplicates; a long TIME_WAIT
	// would only make reused source ports hang.
	tw := tcpip.TCPTimeWaitTimeoutOption(100 * time.Millisecond)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &tw)
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	if e := s.CreateNIC(nicID, ep); e != nil {
		return nil, fmt.Errorf("network stack: %v", e)
	}
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 2048, e.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, e.udpFlow).HandlePacket)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, e.ping)
	return e, nil
}

// SetStrategy changes how new connections are spread.
func (e *Engine) SetStrategy(name string) error {
	f, ok := strategies[name]
	if !ok {
		return fmt.Errorf("unknown strategy %q", name)
	}
	e.picker.Store(&picker{name, f()})
	return nil
}

// Totals counts what went through all tunnels.
func (e *Engine) Totals() *metrics.Counter { return &e.total }

// Close ends all connections. The link endpoint belongs to the caller.
func (e *Engine) Close() {
	e.stack.Close()
}

func addr(a tcpip.Address) netip.Addr {
	x, _ := netip.AddrFromSlice(a.AsSlice())
	return x
}

// forwardable: a destination that can be behind a tunnel. The tunnels carry
// IPv4 only; IPv6 is taken in and refused so that it cannot leave beside them.
func forwardable(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// pick chooses a tunnel that was not tried yet.
func (e *Engine) pick(dst netip.Addr, tried map[string]bool) uplink.Uplink {
	var ups, trusted []uplink.Uplink
	for _, u := range e.ups.Snapshot() {
		if tried[u.Name()] || !u.Healthy() {
			continue
		}
		ups = append(ups, u)
		if s, ok := u.(interface{ Suspect() bool }); !ok || !s.Suspect() {
			trusted = append(trusted, u)
		}
	}
	if len(trusted) > 0 {
		ups = trusted // a tunnel that just failed a connect waits for its probe
	}
	p := e.picker.Load()
	// The sticky strategy hashes the source address. On a single PC that is
	// always the same, so the website takes its place.
	return p.bal.Pick(ups, uplink.FlowKey{Src: e.DNS.siteKey(dst), Dst: dst})
}

func (e *Engine) hasOther(tried map[string]bool) bool {
	for _, u := range e.ups.Snapshot() {
		if !tried[u.Name()] && u.Healthy() {
			return true
		}
	}
	return false
}

var errNoTunnel = errors.New("no working tunnel")

// dial connects through the chosen tunnel and, when that fails, the others.
// first is the tunnel a rule asks for ("" = none does).
func (e *Engine) dial(network string, dst netip.Addr, target, first string) (net.Conn, error) {
	deadline := time.Now().Add(dialTotal)
	tried := map[string]bool{}
	err := errNoTunnel
	for {
		up := e.ups.Get(first)
		if up == nil || !up.Healthy() || tried[first] {
			up = e.pick(dst, tried)
		}
		left := time.Until(deadline)
		if up == nil || left <= 0 {
			return nil, err
		}
		tried[up.Name()] = true
		if e.hasOther(tried) {
			left = min(left, attemptBudget(up.RTT()))
		}
		ctx, cancel := context.WithTimeout(context.Background(), left)
		c, derr := up.DialContext(ctx, network, target)
		cancel()
		if derr == nil {
			return c, nil
		}
		err = derr
		if strings.Contains(strings.ToLower(derr.Error()), "refused") {
			return nil, derr // the destination said no; so it would elsewhere
		}
		if k, ok := up.(interface{ Kick() }); ok {
			k.Kick()
		}
		slog.Debug("connect failed", "tunnel", up.Name(), "dst", target, "error", derr)
	}
}

func attemptBudget(rtt time.Duration) time.Duration {
	if rtt <= 0 {
		return dialAttempt
	}
	return max(dialAttemptMin, min(dialAttempt, 3*rtt+time.Second))
}

func (e *Engine) tcp(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := addr(id.LocalAddress)
	dns := id.LocalPort == 53
	if !dns && !forwardable(dst) {
		r.Complete(true)
		return
	}
	var out net.Conn
	var err error
	count := &e.total
	if dns {
		out, err = e.DNS.dialTCP()
	} else {
		out, count, err = e.connect("tcp", dst, id.LocalPort, netip.AddrPortFrom(addr(id.RemoteAddress), id.RemotePort))
	}
	if err != nil {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		out.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	count.AddRequest()
	count.IncActive()
	go func() {
		defer count.DecActive()
		client := gonet.NewTCPConn(&wq, ep)
		if dns && e.DNS.filter().on() {
			e.DNS.filterTCP(client, out)
			return
		}
		proxy.SpliceTCP(client, out, count, tcpIdle)
	}()
}

// udpFlow handles a new UDP flow; false answers "port unreachable".
func (e *Engine) udpFlow(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst := addr(id.LocalAddress)
	if id.LocalPort != 53 && !forwardable(dst) {
		return dst.IsMulticast() || !dst.Is6() // broadcasts: drop silently
	}
	select {
	case e.udp <- struct{}{}:
	default:
		return true
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		<-e.udp
		return true
	}
	client := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer func() { <-e.udp }()
		if id.LocalPort == 53 {
			e.DNS.serveUDP(client)
			return
		}
		out, count, err := e.connect("udp", dst, id.LocalPort, netip.AddrPortFrom(addr(id.RemoteAddress), id.RemotePort))
		if err != nil {
			client.Close()
			return
		}
		count.AddRequest()
		count.IncActive()
		defer count.DecActive()
		proxy.SpliceUDP(client, out, count, udpIdle)
	}()
	return true
}
