package web

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/KevinGandalf/mpvpn-Full/internal/webproxy"
)

// Web proxy (docs/proxy.md):
//
//	GET    /api/proxy        settings, state, networks with their PAC address
//	DELETE /api/proxy/cache  empty the cache
//
// The settings (proxy…) are changed through /api/settings.

// WebProxy is implemented by webproxy.Server.
type WebProxy interface {
	Status() webproxy.Status
	Purge()
}

var proxyKeys = []string{"proxy", "proxy_port", "proxy_dhcp", "proxy_networks", "proxy_cache_mb", "proxy_ports"}

type proxyNetwork struct {
	ID    string `json:"id"` // "lan" or the VLAN ID
	Name  string `json:"name"`
	Serve bool   `json:"serve"`
	Proxy string `json:"proxy"` // host:port
	PAC   string `json:"pac"`
	// DHCP: "announced", "off" (MPVPN's DHCP server does not run there) or ""
	// (not announced by choice).
	DHCP string `json:"dhcp"`
}

func (s *AdminServer) handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.webProxy == nil {
		jsonError(w, "the proxy is not available", http.StatusServiceUnavailable)
		return
	}
	c := s.effective()
	set := map[string]string{}
	for _, k := range proxyKeys {
		set[k] = config.SettingValue(c, k)
	}
	st := s.webProxy.Status()
	hosts := map[string]string{}
	if s.network != nil && s.network.Tracker() != nil {
		for _, d := range s.network.Tracker().Status().Clients {
			hosts[d.IP] = d.Hostname
		}
	}
	jsonOK(w, map[string]any{"settings": set, "status": st, "networks": s.proxyNetworks(c), "hosts": hosts})
}

func (s *AdminServer) proxyNetworks(c *config.Config) []proxyNetwork {
	port := c.Proxy.WithDefaults().Port
	on := c.Proxy
	on.Enabled = true // show what would be served while the proxy is off
	mk := func(id, name, addr string, dhcpRuns bool) proxyNetwork {
		n := proxyNetwork{ID: id, Name: name, Serve: on.Serves(id), Proxy: fmt.Sprintf("%s:%d", addr, port)}
		n.PAC = "http://" + n.Proxy + "/proxy.pac"
		switch {
		case c.Proxy.WPADPort(id) == 0:
		case dhcpRuns:
			n.DHCP = "announced"
		default:
			n.DHCP = "off"
		}
		return n
	}
	pol := vlan.NewPolicy(c.VLANs, dhcp.DefaultInterface)
	vlanIf := map[string]bool{}
	for _, e := range pol.Entries() {
		vlanIf[e.Iface] = true
	}
	lanDHCP := ""
	if s.dhcp != nil {
		if st := s.dhcp.Status(); st.Running {
			lanDHCP = st.Interface
		}
	}
	out := []proxyNetwork{}
	for _, i := range lanInterfaces() {
		if !vlanIf[i.Name] {
			out = append(out, mk("lan", "LAN ("+i.Name+")", i.Addr, lanDHCP == i.Name))
		}
	}
	run := map[int]bool{}
	for _, v := range c.VLANs {
		run[v.ID] = v.DHCP.Enabled
	}
	for _, e := range pol.Entries() {
		out = append(out, mk(strconv.Itoa(e.ID), fmt.Sprintf("%s (VLAN %d)", e.Name, e.ID), e.Gateway.String(), run[e.ID]))
	}
	return out
}

func (s *AdminServer) handleProxyCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete || s.webProxy == nil {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.webProxy.Purge()
	_ = s.store.LogAudit("clear", "proxy_cache", "", "")
	jsonOK(w, map[string]string{"status": "cleared"})
}
