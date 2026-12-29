package main

import (
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/KevinGandalf/mpvpn-Full/internal/webproxy"
)

// Web proxy for the devices of the LAN and the VLANs (docs/proxy.md).

// proxyDeny holds the DNS bypass blocks in force: a public DoH/DoT resolver
// must not become reachable through the proxy when the firewall blocks it.
var proxyDeny struct{ doh, dot atomic.Bool }

// webProxy is the running proxy, for the panic action (nil before the start).
var webProxy atomic.Pointer[webproxy.Server]

func newWebProxy(ing *stack.Ingress, h *dns.Handler, rt *netRuntime, global *metrics.Counter) *webproxy.Server {
	s := webproxy.New(webproxy.Backend{
		Resolve: h.Resolve,
		Dial:    ing.DialProxy,
		Network: proxyNetwork,
		Scope: func(src netip.Addr) string {
			if e := vlan.Current().Lookup(src); e.Restricted() {
				return strconv.Itoa(e.ID)
			}
			return ""
		},
		Deny: func(dst netip.AddrPort) bool {
			// the box itself: over a "direct" rule its public address
			// would lead to its own services
			return ownAddr(dst.Addr()) || proxyDeny.dot.Load() && dst.Port() == 853 ||
				proxyDeny.doh.Load() && dst.Port() == 443 && stack.IsDoHAddr(dst.Addr())
		},
		Domains: rt.Domains,
		Global:  global,
	})
	webProxy.Store(s)
	return s
}

func ownAddr(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == a {
				return true
			}
		}
	}
	return err != nil
}

func proxyNetwork(src netip.Addr) string {
	if e := vlan.Current().Lookup(src); e != nil {
		return strconv.Itoa(e.ID)
	}
	return "lan"
}

// applyProxy brings the proxy in line with c. When the proxy does not run, c.Proxy.Enabled is
// cleared so that neither DHCP announces it nor the firewall opens its port.
func applyProxy(s *webproxy.Server, c *config.Config) {
	proxyDeny.doh.Store(!c.DNS.AllowDoH)
	proxyDeny.dot.Store(!c.DNS.AllowDoT)
	if stack.Panicked() {
		c.Proxy.Enabled = false
	}
	o := webproxy.Options{Proxy: c.Proxy, NoLog: c.Logging.NoLog, IdleTimeout: c.Limits.TCPIdleTimeout, PortUsedBy: c.ProxyPortUsedBy()}
	if err := s.Apply(o); err != nil {
		slog.Error("proxy: not running", "error", err)
		c.Proxy.Enabled = false
	}
}

// guardProxy adds the proxy's port to the input guard: never reachable from
// the internet, and open for the isolated VLANs that may use it.
func guardProxy(g *stack.InputGuard, c *config.Config) {
	if !c.Proxy.Enabled {
		return
	}
	g.ProxyPort = c.Proxy.WithDefaults().Port
	g.TCP = append(g.TCP, g.ProxyPort)
	for _, e := range vlan.NewPolicy(c.VLANs, vlanParent).Entries() {
		if e.Isolate && c.Proxy.Serves(strconv.Itoa(e.ID)) {
			g.ProxyIsolated = append(g.ProxyIsolated, e.Iface)
		}
	}
}
