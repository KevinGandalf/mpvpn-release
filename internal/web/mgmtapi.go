package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
)

// Management WireGuard (admin access from outside through an own tunnel):
//
//	GET    /api/mgmtwg                 settings, tunnel and device status
//	PUT    /api/mgmtwg                 settings (mgmt_wg, _port, _address, _endpoint, _lan) – live
//	POST   /api/mgmtwg/devices         {"name"} → new device: WireGuard file + QR code (shown once)
//	DELETE /api/mgmtwg/devices?name=…  remove a device

var mgmtKeys = []string{"mgmt_wg", "mgmt_wg_port", "mgmt_wg_address", "mgmt_wg_endpoint", "mgmt_wg_lan"}

func (s *AdminServer) mgmtReady(w http.ResponseWriter) bool {
	if s.mgmt == nil {
		jsonError(w, "the management tunnel needs the admin database", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (s *AdminServer) mgmtSettings() (map[string]string, *config.Config) {
	cur := config.Config{}
	if s.running != nil {
		cur = *s.running
	}
	for _, k := range mgmtKeys {
		if v, _ := s.store.GetSetting(k); v != "" {
			_ = config.ApplySetting(&cur, k, v)
		}
	}
	out := map[string]string{}
	for _, k := range mgmtKeys {
		out[k] = config.SettingValue(&cur, k)
	}
	return out, &cur
}

func (s *AdminServer) handleMgmt(w http.ResponseWriter, r *http.Request) {
	if !s.mgmtReady(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		set, _ := s.mgmtSettings()
		st := s.mgmt.Status()
		// devices from the database, with live data where the tunnel knows them
		live := map[string]mgmtwg.PeerStatus{}
		for _, p := range st.Peers {
			live[p.PublicKey] = p
		}
		st.Peers = []mgmtwg.PeerStatus{}
		for _, p := range mgmtwg.Peers(s.store) {
			ps, ok := live[p.PublicKey]
			if !ok {
				ps = mgmtwg.PeerStatus{Peer: p}
			}
			st.Peers = append(st.Peers, ps)
		}
		jsonOK(w, map[string]any{"settings": set, "status": st, "lan_locked": set["mgmt_wg_lan"] == "no"})
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		_, probe := s.mgmtSettings()
		for _, k := range mgmtKeys {
			if v, ok := req[k]; ok {
				if err := config.ApplySetting(probe, k, v); err != nil {
					jsonError(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
		}
		m := probe.Admin.ManagementWG
		// Never lock the LAN out without a working way in.
		if !m.LANOn() {
			if !m.Enabled || len(mgmtwg.Peers(s.store)) == 0 {
				jsonError(w, "the admin UI can only be locked to the management tunnel when it is on and has at least one device", http.StatusBadRequest)
				return
			}
			if !s.mgmtHandshake() {
				jsonError(w, "connect at least one device through the management tunnel first (no handshake yet) – otherwise you could lock yourself out", http.StatusBadRequest)
				return
			}
		}
		for _, k := range mgmtKeys {
			if v, ok := req[k]; ok {
				if err := s.store.SetSetting(k, strings.TrimSpace(v)); err != nil {
					jsonError(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
		_ = s.store.LogAudit("update", "mgmt_wg", "settings", "management tunnel settings changed")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]any{"status": "saved", "tunnel": s.mgmt.Status()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// mgmtHandshake: some device has completed a handshake (the tunnel works).
func (s *AdminServer) mgmtHandshake() bool {
	for _, p := range s.mgmt.Status().Peers {
		if !p.LastHandshake.IsZero() {
			return true
		}
	}
	return false
}

func (s *AdminServer) handleMgmtDevices(w http.ResponseWriter, r *http.Request) {
	if !s.mgmtReady(w) {
		return
	}
	switch r.Method {
	case http.MethodPost:
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		_, cur := s.mgmtSettings()
		m := cur.Admin.ManagementWG.WithDefaults()
		port := 8443
		if i := strings.LastIndex(cur.Admin.Listen, ":"); i >= 0 {
			if n, err := strconv.Atoi(cur.Admin.Listen[i+1:]); err == nil {
				port = n
			}
		}
		mc, err := mgmtwg.FromSettings(s.store, true, m.Port, m.Address, m.Endpoint, port, 0)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		p, file, err := mgmtwg.AddPeer(s.store, mc, strings.TrimSpace(req.Name))
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		qr := ""
		if png, err := qrcode.Encode(file, qrcode.Medium, 320); err == nil {
			qr = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
		}
		_ = s.store.LogAudit("create", "mgmt_wg", p.Name, "management device added")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]any{"device": p, "config": file, "qr": qr, "endpoint_missing": m.Endpoint == ""})
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		_, cur := s.mgmtSettings()
		if !cur.Admin.ManagementWG.LANOn() && len(mgmtwg.Peers(s.store)) <= 1 {
			jsonError(w, "this is the last device while the admin UI is locked to the tunnel – allow LAN access first", http.StatusBadRequest)
			return
		}
		if err := mgmtwg.RemovePeer(s.store, name); err != nil {
			jsonError(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = s.store.LogAudit("delete", "mgmt_wg", name, "management device removed")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]any{"status": "removed"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
