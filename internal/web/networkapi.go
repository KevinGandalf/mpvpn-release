package web

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/clients"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// Netzwerk page: the devices in the LAN and the VLANs (client discovery) and
// the VLAN configuration. docs/vlan.md.

// NetworkRuntime is what main.go runs for VLANs and client discovery.
type NetworkRuntime interface {
	Tracker() *clients.Tracker
	VLANStatus() map[int]map[string]any
	VLANLeases(id int) []dhcp.Lease
}

var clientKeys = []string{"clients_discovery", "clients_scan", "clients_log", "clients_notify", "clients_notify_url"}

// effective returns the configuration as it is now: running config with the
// stored settings on top.
func (s *AdminServer) effective() *config.Config {
	var c config.Config
	if s.running != nil {
		c = *s.running
	}
	for _, k := range config.SettingKeys {
		if v, _ := s.store.GetSetting(k); v != "" {
			_ = config.ApplySetting(&c, k, v)
		}
	}
	return &c
}

func (s *AdminServer) clientSettings(c *config.Config) map[string]string {
	out := map[string]string{}
	for _, k := range clientKeys {
		out[k] = config.SettingValue(c, k)
	}
	if c.Logging.NoLog {
		out["no_log"] = "yes"
	}
	return out
}

// GET /api/network – networks and devices.
func (s *AdminServer) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if s.network == nil {
		jsonError(w, "network page not available", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := s.network.Tracker().Status()
	dev, err := s.store.DeviceRules()
	if err != nil {
		dev = map[string]string{}
	}
	var ups []string
	for n := range s.knownUplinks() {
		ups = append(ups, n)
	}
	sort.Strings(ups)
	jsonOK(w, map[string]any{"status": st, "settings": s.clientSettings(s.effective()), "you": clientIP(r),
		"device_uplinks": dev, "uplinks": ups})
}

// PUT /api/network/device-uplink {ip, uplink} – send everything of one device
// through one uplink (a rule with only src_ip); uplink "" removes the rule.
func (s *AdminServer) handleDeviceUplink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IP     string `json:"ip"`
		Uplink string `json:"uplink"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	req.Uplink = strings.TrimSpace(req.Uplink)
	a, ok := store.DeviceHost(req.IP)
	if !ok {
		jsonError(w, "device address must be one IPv4 address", http.StatusBadRequest)
		return
	}
	if req.Uplink != "" {
		if err := s.checkDeviceUplink(a, req.Uplink); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	action, err := s.store.SetDeviceRule(a.String(), req.Uplink)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if action != "unchanged" {
		_ = s.store.LogAudit("update", "device_uplink", a.String(), "device "+a.String()+" -> "+dash(req.Uplink))
		s.notifyChange()
	}
	jsonOK(w, map[string]string{"status": action})
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// checkDeviceUplink: the uplink exists and, in a VLAN with its own uplinks,
// is one of them (a rule outside the pool would never apply).
func (s *AdminServer) checkDeviceUplink(a netip.Addr, up string) error {
	if !s.knownUplinks()[up] {
		return fmt.Errorf("unknown uplink %q", up)
	}
	if e := vlan.Current().Lookup(a); e != nil && !e.Allows(up) {
		return fmt.Errorf("device %s is in VLAN %d, whose uplinks do not include %q – add it to the VLAN first", a, e.ID, up)
	}
	return nil
}

// POST /api/network/known {mac, known} or {all: true} – mark a device as
// known (no more notification) or as not known; all: every reported device.
func (s *AdminServer) handleNetworkKnown(w http.ResponseWriter, r *http.Request) {
	if s.network == nil || r.Method != http.MethodPost {
		jsonError(w, "not available", http.StatusBadRequest)
		return
	}
	var req struct {
		MAC   string `json:"mac"`
		Known bool   `json:"known"`
		All   bool   `json:"all"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	tr := s.network.Tracker()
	var list []string
	if req.All {
		list = tr.AcknowledgeAll()
	} else {
		k, err := config.NormKnown([]string{req.MAC})
		if err != nil || len(k) != 1 {
			jsonError(w, "mac: not a MAC address", http.StatusBadRequest)
			return
		}
		list = tr.SetDeviceKnown(k[0], req.Known)
	}
	if err := s.saveKnown(list); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.LogAudit("update", "clients", "known", fmt.Sprintf("known devices: %d", len(list)))
	s.notifyChange()
	jsonOK(w, map[string]any{"status": "saved", "known": len(list)})
}

// saveKnown stores the known list ("-" = none: an empty value would fall
// back to the config file's list).
func (s *AdminServer) saveKnown(list []string) error {
	v := strings.Join(list, ",")
	if v == "" {
		v = "-"
	}
	return s.store.SetSetting("clients_known", v)
}

// POST /api/network/scan – look for devices now.
func (s *AdminServer) handleNetworkScan(w http.ResponseWriter, r *http.Request) {
	if s.network == nil || r.Method != http.MethodPost {
		jsonError(w, "not available", http.StatusBadRequest)
		return
	}
	if !s.network.Tracker().Options().Discovery {
		jsonError(w, "client discovery is switched off", http.StatusBadRequest)
		return
	}
	s.network.Tracker().Kick()
	jsonOK(w, map[string]string{"status": "scanning"})
}

// DELETE /api/network/history – forget offline devices and all counters.
func (s *AdminServer) handleNetworkHistory(w http.ResponseWriter, r *http.Request) {
	if s.network == nil || r.Method != http.MethodDelete {
		jsonError(w, "not available", http.StatusBadRequest)
		return
	}
	s.network.Tracker().Clear()
	_ = s.store.LogAudit("delete", "clients", "history", "client history cleared")
	jsonOK(w, map[string]string{"status": "cleared"})
}

// PUT /api/network/settings {clients_discovery, clients_scan, clients_log}
func (s *AdminServer) handleNetworkSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req map[string]string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	probe := s.effective()
	for k, v := range req {
		if !contains(clientKeys, k) {
			jsonError(w, "unknown setting "+k, http.StatusBadRequest)
			return
		}
		if err := config.ApplySetting(probe, k, v); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	for k, v := range req {
		if err := s.store.SetSetting(k, strings.TrimSpace(v)); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	_ = s.store.LogAudit("update", "clients", "settings", "client discovery settings changed")
	s.notifyChange()
	jsonOK(w, map[string]any{"status": "saved", "settings": s.clientSettings(probe)})
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// viaMgmt: the request came through the management WireGuard.
func (s *AdminServer) viaMgmt(ip netip.Addr) bool {
	if s.mgmt == nil {
		return false
	}
	st := s.mgmt.Status()
	p, err := netip.ParsePrefix(st.Address)
	return err == nil && st.Running && p.Masked().Contains(ip)
}

// hostNetworks are the IPv4 networks on the host's interfaces except the
// VLANs MPVPN manages (they may be replaced) and its own tunnels.
func hostNetworks(skip map[string]bool) map[string]netip.Prefix {
	out := map[string]netip.Prefix{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || strings.HasPrefix(i.Name, "mpvpn") || skip[i.Name] {
			continue
		}
		if n, err := dhcp.InterfaceNetwork(i.Name); err == nil {
			out[i.Name] = n.Prefix.Masked()
		}
	}
	return out
}

// GET/PUT /api/vlans
func (s *AdminServer) handleVLANs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		c := s.effective()
		status := map[int]map[string]any{}
		if s.network != nil {
			status = s.network.VLANStatus()
		}
		var ups []string
		for n := range s.knownUplinks() {
			ups = append(ups, n)
		}
		sort.Strings(ups)
		you := clientIP(r)
		yourVLAN := 0
		if a, err := netip.ParseAddr(you); err == nil {
			if e := vlan.NewPolicy(c.VLANs, dhcp.DefaultInterface).Lookup(a); e != nil {
				yourVLAN = e.ID
			}
		}
		vs := c.VLANs
		if vs == nil {
			vs = []config.VLANConfig{}
		}
		jsonOK(w, map[string]any{"vlans": vs, "status": status, "interfaces": lanInterfaces(), "default_parent": dhcp.DefaultInterface(),
			"uplinks": ups, "you": you, "your_vlan": yourVLAN})
	case http.MethodPut:
		var req struct {
			VLANs []config.VLANConfig `json:"vlans"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			jsonError(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.VLANs == nil {
			req.VLANs = []config.VLANConfig{}
		}
		for i := range req.VLANs {
			v := &req.VLANs[i]
			v.Name, v.Parent, v.Address = strings.TrimSpace(v.Name), strings.TrimSpace(v.Parent), strings.TrimSpace(v.Address)
		}
		if err := s.validateVLANs(req.VLANs, r); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		var rollbackToken string
		if timeout, ok := confirmTimeout(r); ok {
			rollbackToken = s.armRollback([]string{"vlans"}, timeout)
		}
		if err := s.store.SetSetting("vlans", config.VLANsJSON(req.VLANs)); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.store.LogAudit("update", "vlans", strconv.Itoa(len(req.VLANs)), "VLAN configuration changed")
		s.notifyChange()
		resp := map[string]any{"status": "saved"}
		if rollbackToken != "" {
			resp["rollback_token"] = rollbackToken
		}
		jsonOK(w, resp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// validateVLANs: the list itself, uplinks that exist, parent interfaces that
// exist, no overlap with the host's other networks – and no lock-out: when
// the admin UI becomes restricted to admin VLANs, the browser making the
// change must be in one of them (or come through the management WireGuard).
func (s *AdminServer) validateVLANs(vs []config.VLANConfig, r *http.Request) error {
	tun := netip.Prefix{}
	if s.running != nil {
		tun = s.running.TUN.Address
	}
	if err := config.ValidateVLANs(vs, tun); err != nil {
		return err
	}
	known := s.knownUplinks()
	pol := vlan.NewPolicy(vs, dhcp.DefaultInterface)
	managed := map[string]bool{}
	for _, e := range vlan.Current().Entries() {
		managed[e.Iface] = true
	}
	for _, e := range pol.Entries() {
		managed[e.Iface] = true
	}
	nets := hostNetworks(managed)
	for i, v := range vs {
		for _, u := range v.Uplinks {
			if !known[u] {
				return fmt.Errorf("vlan %d: unknown uplink %q", v.ID, u)
			}
		}
		e := pol.Entries()[i]
		if e.Parent == "" {
			return fmt.Errorf("vlan %d: no parent interface (no default route) – choose one", v.ID)
		}
		if _, err := net.InterfaceByName(e.Parent); err != nil {
			return fmt.Errorf("vlan %d: parent interface %s does not exist", v.ID, e.Parent)
		}
		for name, p := range nets {
			if p.Overlaps(e.Prefix) {
				return fmt.Errorf("vlan %d: network %s overlaps %s on %s", v.ID, e.Prefix, p, name)
			}
		}
	}
	if len(pol.AdminIfaces()) > 0 {
		ip, err := netip.ParseAddr(clientIP(r))
		if err != nil || (!pol.AdminAllowed(ip.Unmap()) && !s.viaMgmt(ip.Unmap())) {
			return fmt.Errorf("you are connected from %s, which is not in a VLAN that may reach the admin UI – this change would lock you out; mark your own VLAN as admin VLAN or connect from an admin VLAN first", clientIP(r))
		}
	}
	return nil
}

// GET /api/vlans/leases?id=10
func (s *AdminServer) handleVLANLeases(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil || s.network == nil {
		jsonError(w, "id required", http.StatusBadRequest)
		return
	}
	jsonOK(w, s.network.VLANLeases(id))
}
