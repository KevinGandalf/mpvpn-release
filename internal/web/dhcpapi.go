package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
)

// DHCP server: configuration, on/off, leases, static assignments, scan for
// other DHCP servers. Every change is applied right away.

type ifaceInfo struct {
	Name   string `json:"name"`
	Addr   string `json:"addr"`
	Prefix string `json:"prefix"`
}

func lanInterfaces() []ifaceInfo {
	out := []ifaceInfo{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || strings.HasPrefix(i.Name, "mpvpn") {
			continue
		}
		if n, err := dhcp.InterfaceNetwork(i.Name); err == nil {
			out = append(out, ifaceInfo{Name: i.Name, Addr: n.Self.String(), Prefix: n.Prefix.String()})
		}
	}
	return out
}

func (s *AdminServer) dhcpApply(c dhcp.Config) error {
	statics, err := s.store.ListStatics()
	if err != nil {
		return err
	}
	return s.dhcp.Apply(c, statics)
}

func (s *AdminServer) handleDHCP(w http.ResponseWriter, r *http.Request) {
	if s.dhcp == nil {
		jsonError(w, "DHCP is not available", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		c, _ := s.store.DHCPConfig()
		statics, _ := s.store.ListStatics()
		def := dhcp.DefaultInterface()
		jsonOK(w, map[string]any{"config": c, "status": s.dhcp.Status(), "statics": statics, "interfaces": lanInterfaces(), "default_interface": def})
	case http.MethodPut:
		var c dhcp.Config
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if err := s.dhcpApply(c); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.store.SetDHCPConfig(c); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]any{"status": s.dhcp.Status()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /api/dhcp/enabled {"enabled":true} – the on/off switch.
func (s *AdminServer) handleDHCPEnabled(w http.ResponseWriter, r *http.Request) {
	if s.dhcp == nil || r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	c, _ := s.store.DHCPConfig()
	c.Enabled = req.Enabled
	if req.Enabled && (c.RangeStart == "" || c.RangeEnd == "") {
		jsonError(w, "set the address range first", http.StatusBadRequest)
		return
	}
	if err := s.dhcpApply(c); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.SetDHCPConfig(c); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]any{"status": s.dhcp.Status()})
}

func (s *AdminServer) handleDHCPLeases(w http.ResponseWriter, r *http.Request) {
	if s.dhcp == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		ls := s.dhcp.Leases()
		if ls == nil {
			ls = []dhcp.Lease{}
		}
		jsonOK(w, ls)
	case http.MethodDelete: // /api/dhcp/leases/<mac>
		mac, err := dhcp.NormMAC(strings.TrimPrefix(r.URL.Path, "/api/dhcp/leases/"))
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.dhcp.Release(mac)
		_ = s.store.LogAudit("release", "dhcp_lease", mac, "")
		jsonOK(w, map[string]string{"status": "released"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleDHCPStatic(w http.ResponseWriter, r *http.Request) {
	if s.dhcp == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	c, _ := s.store.DHCPConfig()
	switch r.Method {
	case http.MethodPost:
		var st dhcp.Static
		if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		mac, err := dhcp.NormMAC(st.MAC)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(st.IP))
		if err != nil || !ip.Is4() {
			jsonError(w, "ip: an IPv4 address", http.StatusBadRequest)
			return
		}
		st = dhcp.Static{MAC: mac, IP: ip.String(), Hostname: dhcp.CleanHostname(st.Hostname)}
		statics, _ := s.store.ListStatics()
		var next []dhcp.Static
		for _, x := range statics {
			if x.MAC != mac {
				next = append(next, x)
			}
		}
		next = append(next, st)
		if c.RangeStart != "" {
			if err := s.dhcp.Apply(c, next); err != nil {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if err := s.store.SaveStatic(st); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		jsonOK(w, st)
	case http.MethodDelete:
		mac, err := dhcp.NormMAC(strings.TrimPrefix(r.URL.Path, "/api/dhcp/static/"))
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.store.DeleteStatic(mac); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if c.RangeStart != "" {
			_ = s.dhcpApply(c)
		}
		jsonOK(w, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /api/dhcp/scan – look for other DHCP servers now.
func (s *AdminServer) handleDHCPScan(w http.ResponseWriter, r *http.Request) {
	if s.dhcp == nil || r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c, _ := s.store.DHCPConfig()
	iface := c.Interface
	if iface == "" {
		iface = dhcp.DefaultInterface()
	}
	self := netip.Addr{}
	if n, err := dhcp.InterfaceNetwork(iface); err == nil {
		self = n.Self
	}
	if st := s.dhcp.Status(); st.Running && st.Interface != "" {
		iface = st.Interface
		if n, err := dhcp.InterfaceNetwork(iface); err == nil {
			self = n.Self
		}
	}
	found := s.dhcp.Scan(iface, self)
	if found == nil {
		found = []dhcp.Rogue{}
	}
	jsonOK(w, map[string]any{"rogues": found, "status": s.dhcp.Status()})
}
