package stack

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/limiter"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/proxy"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	gtun "gvisor.dev/gvisor/pkg/tcpip/link/tun"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type Ingress struct {
	stopWatch      chan struct{}
	fd             int // TUN file descriptor (plain IFF_TUN|IFF_NO_PI, no vnet header)
	stack          *stack.Stack
	host           *HostState
	balancer       balancer.Strategy
	rules          *rules.Engine
	uplinks        *uplink.Set
	dns            *dns.Handler
	global         *metrics.Counter
	limiter        *limiter.Limiter
	tcpIdleTimeout time.Duration
	udpIdleTimeout time.Duration
	local          netip.Prefix
	direct         uplink.Uplink // target "direct" (WAN), nil = not available
}

type IngressConfig struct {
	Name           string
	MTU            int
	Local          netip.Prefix
	Bal            balancer.Strategy
	Rules          *rules.Engine
	Ups            *uplink.Set
	DNSHandler     *dns.Handler
	Global         *metrics.Counter
	Limiter        *limiter.Limiter
	TCPIdleTimeout time.Duration
	UDPIdleTimeout time.Duration
	SkipHost       bool
	CaptureDefault bool
	KillSwitch     bool
	StateDir       string
	// Direct is the WAN target for rules/lists with uplink "direct".
	Direct uplink.Uplink
}

func NewIngress(cfg IngressConfig) (*Ingress, error) {
	// Open the TUN without IFF_VNET_HDR: gVisor's fdbased endpoint reads raw IP
	// packets. wireguard-go's tun.CreateTUN enables the virtio header and TCP
	// offloads, which prefixes every packet with 10 bytes gVisor cannot parse.
	fd, err := gtun.Open(cfg.Name)
	if err != nil {
		return nil, fmt.Errorf("create TUN %s: %w", cfg.Name, err)
	}
	// close-on-exec: helpers started later (update watchdog, tailscaled,
	// provider clients) must not inherit the TUN and keep it busy.
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUN %s nonblock: %w", cfg.Name, err)
	}
	if cfg.MTU > 0 {
		if err := setLinkMTU(cfg.Name, cfg.MTU); err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("TUN %s mtu: %w", cfg.Name, err)
		}
	}
	host, err := ApplyHost(HostConfig{
		Name: cfg.Name, Addr: cfg.Local, MTU: cfg.MTU,
		CaptureDefault: cfg.CaptureDefault, SkipHostConfig: cfg.SkipHost,
		KillSwitch: cfg.KillSwitch, StateDir: cfg.StateDir,
	})
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("configure host TUN: %w", err)
	}
	fail := func(err error) (*Ingress, error) {
		host.Restore()
		unix.Close(fd)
		return nil, err
	}

	ep, err := fdbased.New(&fdbased.Options{
		FDs:            []int{fd},
		MTU:            uint32(cfg.MTU),
		EthernetHeader: false,
	})
	if err != nil {
		return fail(err)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		// Must be false: with a promiscuous NIC, HandleLocal makes gVisor treat
		// every source address as "one of our own" and drop all inbound packets.
		HandleLocal: false,
	})

	// The client side of every flow is a local hop over the TUN, and MPVPN is
	// usually the first to close it (it forwards the upstream FIN). With the
	// default 60s TIME_WAIT, a new SYN from the host that reuses a recent
	// source port is only accepted if its random ISN happens to be higher;
	// otherwise the connect hangs until TIME_WAIT ends (~5% of connects at a
	// few hundred per minute). There are no stale duplicates on a TUN link,
	// so a short TIME_WAIT is safe. SACK speeds up recovery from loss.
	if err := configureTCP(s); err != nil {
		return fail(err)
	}

	nicID := tcpip.NICID(1)
	if tcpErr := s.CreateNIC(nicID, ep); tcpErr != nil {
		return fail(fmt.Errorf("create NIC: %v", tcpErr))
	}
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)

	if cfg.Local.Addr().Is4() {
		addr := tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom4(cfg.Local.Addr().As4()),
				PrefixLen: cfg.Local.Bits(),
			},
		}
		if e := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); e != nil {
			return fail(fmt.Errorf("%v", e))
		}
	}
	if cfg.Local.Addr().Is6() {
		addr := tcpip.ProtocolAddress{
			Protocol: ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom16(cfg.Local.Addr().As16()),
				PrefixLen: cfg.Local.Bits(),
			},
		}
		if e := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); e != nil {
			return fail(fmt.Errorf("%v", e))
		}
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	tcpIdle := cfg.TCPIdleTimeout
	if tcpIdle == 0 {
		tcpIdle = 5 * time.Minute
	}
	udpIdle := cfg.UDPIdleTimeout
	if udpIdle == 0 {
		udpIdle = 60 * time.Second
	}

	ing := &Ingress{
		stopWatch:      make(chan struct{}),
		fd:             fd,
		stack:          s,
		host:           host,
		balancer:       cfg.Bal,
		rules:          cfg.Rules,
		uplinks:        cfg.Ups,
		dns:            cfg.DNSHandler,
		global:         cfg.Global,
		limiter:        cfg.Limiter,
		tcpIdleTimeout: tcpIdle,
		udpIdleTimeout: udpIdle,
		local:          cfg.Local,
		direct:         cfg.Direct,
	}

	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		src := addrFromTCPIP(id.RemoteAddress)
		dst := addrFromTCPIP(id.LocalAddress)
		flow := uplink.FlowKey{Src: src, Dst: dst, DstPort: id.LocalPort, Proto: 6}

		dstStr := net.JoinHostPort(dst.String(), fmt.Sprint(id.LocalPort))
		if id.LocalPort == 53 && ing.dns != nil {
			// DNS over TCP (e.g. retries of truncated answers) to whatever
			// resolver the host uses goes to the tunnel DNS, like UDP/53 does.
			if t := ing.dns.TunnelDNS(); t != "" {
				dstStr = t
			}
		}
		out, up, err := ing.dialTCP(flow, dstStr)
		if err != nil {
			r.Complete(true)
			return
		}

		var wq waiter.Queue
		ep, e := r.CreateEndpoint(&wq)
		if e != nil {
			out.Close()
			if ing.limiter != nil {
				ing.limiter.Release(up.Name())
			}
			r.Complete(true)
			return
		}
		r.Complete(false)

		var client net.Conn = gonet.NewTCPConn(&wq, ep)
		if id.LocalPort == 53 && ing.dns != nil {
			client = ing.dns.FilterTCP(client, src)
		}
		ing.global.AddRequest()
		ing.global.IncActive()
		go func() {
			proxy.SpliceTCP(client, out, ing.global, ing.tcpIdleTimeout)
			ing.global.DecActive()
			if ing.limiter != nil {
				ing.limiter.Release(up.Name())
			}
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		src := addrFromTCPIP(id.RemoteAddress)
		dst := addrFromTCPIP(id.LocalAddress)
		flow := uplink.FlowKey{Src: src, Dst: dst, DstPort: id.LocalPort, Proto: 17}

		var wq waiter.Queue
		ep, e := r.CreateEndpoint(&wq)
		if e != nil {
			return true
		}
		client := gonet.NewUDPConn(&wq, ep)

		if id.LocalPort == 53 {
			go ing.handleDNS(client, flow)
			return true
		}

		up := ing.pick(flow)
		if up == nil {
			client.Close()
			return true
		}

		if ing.limiter != nil && !ing.limiter.Acquire(up.Name()) {
			client.Close()
			return true
		}

		dstStr := net.JoinHostPort(dst.String(), fmt.Sprint(id.LocalPort))
		dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := up.DialContext(dctx, "udp", dstStr)
		cancel()
		if err != nil {
			client.Close()
			if ing.limiter != nil {
				ing.limiter.Release(up.Name())
			}
			return true
		}
		ing.global.AddRequest()
		ing.global.IncActive()
		go func() {
			proxy.SpliceUDP(client, out, ing.global, ing.udpIdleTimeout)
			ing.global.DecActive()
			if ing.limiter != nil {
				ing.limiter.Release(up.Name())
			}
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, ing.handleICMP4)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber6, ing.handleICMP6)

	go WatchIPv6(ing.stopWatch, 5*time.Second)
	return ing, nil
}

// ingressTimeWait is the TIME_WAIT duration on the TUN-facing stack.
const ingressTimeWait = 100 * time.Millisecond

func configureTCP(s *stack.Stack) error {
	tw := tcpip.TCPTimeWaitTimeoutOption(ingressTimeWait)
	if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, &tw); e != nil {
		return fmt.Errorf("tcp time-wait option: %v", e)
	}
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	return nil
}

func addrFromTCPIP(a tcpip.Address) netip.Addr {
	b := a.AsSlice()
	switch len(b) {
	case 4:
		var v [4]byte
		copy(v[:], b)
		return netip.AddrFrom4(v)
	case 16:
		var v [16]byte
		copy(v[:], b)
		return netip.AddrFrom16(v)
	default:
		return netip.Addr{}
	}
}

func (i *Ingress) pick(flow uplink.FlowKey) uplink.Uplink {
	up := i.pickFor(flow)
	if up != nil {
		observe(flow.Src, up.Name())
	}
	return up
}

func (i *Ingress) pickFor(flow uplink.FlowKey) uplink.Uplink {
	if flow.Domain == "" && i.dns != nil {
		flow.Domain = i.dns.LookupHost(flow.Dst)
	}
	// A client in a VLAN with its own uplinks uses only those (vlan.Candidates).
	all, vl := vlan.Candidates(vlan.Current(), flow.Src, i.uplinks.Snapshot())
	ups := preferTrusted(all)
	if name := i.rules.Match(flow); name != "" && vl.Allows(name) {
		if name == uplink.DirectName {
			// Never through a tunnel instead: the user chose the WAN for
			// this destination (nil only drops it).
			return i.direct
		}
		if up := balancer.FindByName(ups, name); up != nil {
			return up
		}
		// named uplink down or missing → fall through to balancer
	}
	if vl.Restricted() && len(ups) == 0 {
		if vl.Allows(uplink.DirectName) {
			return i.direct // a VLAN that goes out through the WAN only
		}
		return nil // its uplinks are gone and it has no fallback: drop
	}
	return i.balancer.Pick(ups, flow)
}

// dnsFlowIdle is how long a DNS flow from the TUN waits for another query on
// the same socket. Resolvers usually send A and AAAA together and then close
// the socket, but a new source port per query would otherwise keep a
// goroutine and a netstack endpoint per query alive for the full UDP idle
// timeout (hundreds under normal load).
const dnsFlowIdle = 5 * time.Second

func (i *Ingress) handleDNS(client net.PacketConn, flow uplink.FlowKey) {
	var wg sync.WaitGroup
	defer client.Close()
	defer wg.Wait() // let in-flight answers reach the client before closing
	idle := dnsFlowIdle
	if i.udpIdleTimeout > 0 && i.udpIdleTimeout < idle {
		idle = i.udpIdleTimeout
	}
	buf := make([]byte, 4096)
	for {
		_ = client.SetReadDeadline(time.Now().Add(idle))
		n, addr, err := client.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		domain := dns.ExtractDomain(pkt)
		f := flow
		f.Domain = domain
		i.dns.Dispatch(&wg, client, addr, pkt, domain, f)
	}
}

func (i *Ingress) Close() error {
	slog.Info("ingress: closing network stack")
	if i.stopWatch != nil {
		close(i.stopWatch)
		i.stopWatch = nil
	}
	if i.host != nil {
		i.host.Restore()
	}
	i.stack.Close()
	i.stack.Wait()
	return unix.Close(i.fd)
}

// setLinkMTU sets the interface MTU via ioctl, so the TUN has the right MTU
// even when skip_host_config leaves the rest of the link to the operator.
func setLinkMTU(name string, mtu int) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	ifr.SetUint32(uint32(mtu))
	return unix.IoctlIfreq(s, unix.SIOCSIFMTU, ifr)
}
