package uplink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
)

// Client uplinks ("Fremd-Client-Uplink", docs/fremd-client.md)
//
// The official Linux client of a provider (AdGuard VPN, NordVPN with
// NordWhisper, …) runs in a network namespace of its own; the uplink's
// connections go through it:
//
//	[Client]
//	Preset   = adguard
//	Location = de
//
// socks mode: a SOCKS5 uplink to the client's SOCKS5 server inside the
// namespace. tun mode: sockets opened inside the namespace, which the
// client's routes send into its tunnel. MPVPN's sockets there carry
// fremd.FlowMark and may not leave over the veth (kill switch in the
// namespace); the client's own traffic leaves over the veth, gets MPVPN's
// fwmark on the host and goes straight to the WAN (stack.ClientFirewall).

// IsClient reports whether conf is a client uplink.
func IsClient(conf string) bool { return fremd.IsClient(conf) }

// OnClientFirewall is told the host-side veth interfaces of all running
// client uplinks (stack.SetClients), before a client starts and after one
// stopped. Set by main.
var OnClientFirewall func(ifaces []string)

// clientResolvers: the name servers a client uses before its tunnel is up.
var clientResolvers = func() []netip.Addr { return tailnet.Resolvers(resolvConf) }

var clientReg = struct {
	sync.Mutex
	ifaces map[string]string // uplink → host veth
}{ifaces: map[string]string{}}

func clientSet(name, iface string) {
	clientReg.Lock()
	if iface == "" {
		delete(clientReg.ifaces, name)
	} else {
		clientReg.ifaces[name] = iface
	}
	list := make([]string, 0, len(clientReg.ifaces))
	for _, v := range clientReg.ifaces {
		list = append(list, v)
	}
	clientReg.Unlock()
	sort.Strings(list)
	if OnClientFirewall != nil {
		OnClientFirewall(list)
	}
}

// ClientUplink runs a provider's client and sends its connections through it.
type ClientUplink struct {
	tunnel
	cfg   *fremd.Config
	inst  *fremd.Instance
	proxy *ProxyUplink // socks mode
	once  sync.Once
}

// NewClientUplink starts the client of the uplink in its namespace.
func NewClientUplink(name, conf string, weight int) (*ClientUplink, error) {
	c, err := fremd.Parse(conf)
	if err != nil {
		return nil, err
	}
	u := &ClientUplink{cfg: c}
	u.init(name, weight)
	u.healthy.Store(false)
	inst, err := fremd.Start(name, c, clientResolvers(), func(ns *fremd.Namespace) {
		// host firewall (NAT, mark, kill switch exception) before the client runs
		clientSet(name, ns.Host)
	})
	if err != nil {
		clientSet(name, "")
		return nil, fmt.Errorf("uplink %s: %w", name, err)
	}
	u.inst = inst
	plan := inst.Plan()
	if plan.DNS != "" {
		u.setDNS(net.JoinHostPort(plan.DNS, "53"))
	}
	if plan.Mode == "socks" {
		p, err := NewProxyUplink(name, fmt.Sprintf("[SOCKS5]\nServer = %s\nUDP = %s\n", plan.Socks, c.UDP), weight)
		if err != nil {
			_ = inst.Close()
			clientSet(name, "")
			return nil, err
		}
		ns := inst.Namespace()
		p.base = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ns.Dial(ctx, network, addr, "")
		}
		p.baseUDP = ns.ListenUDP
		u.proxy = p
	}
	slog.Info("uplink: provider client", "uplink", name, "preset", c.Preset, "mode", plan.Mode, "location", c.Location, "namespace", inst.Namespace().Name)
	return u, nil
}

func (u *ClientUplink) ready() error {
	if err := u.inst.Ready(); err != nil {
		return fmt.Errorf("uplink %s: %w", u.name, err)
	}
	return nil
}

func (u *ClientUplink) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if u.proxy == nil {
		return u.inst.Dial(ctx, network, addr)
	}
	if strings.HasPrefix(network, "udp") {
		return u.proxy.dialUDP(ctx, addr)
	}
	return u.proxy.dialTCP(ctx, addr)
}

func (u *ClientUplink) probeDial(ctx context.Context, addr string) (net.Conn, error) {
	if err := u.ready(); err != nil {
		return nil, err
	}
	return u.dial(ctx, "tcp", addr)
}

func (u *ClientUplink) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := u.ready(); err != nil {
		return nil, err
	}
	u.metrics.IncActive()
	u.metrics.AddRequest()
	c, err := u.dial(ctx, network, addr)
	if err != nil {
		u.metrics.DecActive()
		return nil, err
	}
	return &countedConn{Conn: c, metrics: u.metrics}, nil
}

func (u *ClientUplink) maybeHeal(int) {}

// Status for the admin UI.
func (u *ClientUplink) Status() map[string]any {
	cs := u.inst.Status()
	st := map[string]any{"type": "client", "preset": u.cfg.Preset, "mode": u.inst.Plan().Mode, "client": cs}
	if cs.KeyExchange != "" {
		// the dashboard's PQ badge (as for WireGuard, OpenVPN, IPsec)
		st["group"], st["pq"] = cs.KeyExchange, cs.PQ
	}
	if u.cfg.Location != "" {
		st["location"] = u.cfg.Location
	}
	if u.cfg.Protocol != "" {
		st["protocol"] = u.cfg.Protocol
	}
	if u.proxy != nil {
		switch u.proxy.udpOK.Load() {
		case 1:
			st["udp"] = "proxy"
		case 2:
			st["udp"] = "off"
		}
	}
	return st
}

// Client gives the shell and the admin UI the running client.
func (u *ClientUplink) Client() *fremd.Instance { return u.inst }

func (u *ClientUplink) Close() error {
	var err error
	u.once.Do(func() {
		u.stopHealth()
		if u.proxy != nil {
			_ = u.proxy.Close()
		}
		err = u.inst.Close()
		clientSet(u.name, "")
	})
	return err
}

func (u *ClientUplink) String() string { return fmt.Sprintf("client uplink %s", u.name) }
