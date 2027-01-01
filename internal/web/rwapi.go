package web

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
)

// Road-warrior access (own devices on the move, all traffic through the box):
//
//	GET    /api/roadwarrior                 settings, server and device status
//	PUT    /api/roadwarrior                 settings (rw_wg*, rw_h3*; rw_h3_dns_token is write-only, "none" deletes) – live
//	POST   /api/roadwarrior/devices         {"name"} → new device: WireGuard file + QR code (shown once)
//	DELETE /api/roadwarrior/devices?name=…  remove a device
//	POST   /api/roadwarrior/h3link          {"name"} → new HTTP/3 password: hysteria2:// link + QR (shown once)

var rwKeys = []string{"rw_wg", "rw_wg_port", "rw_wg_address", "rw_wg_endpoint", "rw_wg_mtu", "rw_wg_dns", "rw_wg_keepalive", "rw_wg_lan", "rw_wg_psk",
	"rw_h3", "rw_h3_port", "rw_h3_domain", "rw_h3_masquerade", "rw_h3_https",
	"rw_h3_acme", "rw_h3_email", "rw_h3_staging", "rw_h3_dns", "rw_h3_dns_hook", "rw_h3_cert", "rw_h3_key", "rw_h3_error_page", "rw_h3_server"}

// rwH3TokenName: the API token of the DNS provider (ACME dns-01), an
// encrypted secret. Write-only: the UI only learns whether one is set.
const rwH3TokenName = "rw_h3_dns_token"

// HTTP3Access is the running HTTP/3 access (cmd/mpvpn).
type HTTP3Access interface {
	Status() map[string]any
	Fingerprint() string
}

func (s *AdminServer) rwReady(w http.ResponseWriter) bool {
	if s.rw == nil {
		jsonError(w, "the road-warrior access needs the admin database", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (s *AdminServer) rwSettings() (map[string]any, *config.Config) {
	cur := config.Config{}
	if s.running != nil {
		cur = *s.running
	}
	for _, k := range append(rwKeys, mgmtKeys...) {
		if v, _ := s.store.GetSetting(k); v != "" {
			_ = config.ApplySetting(&cur, k, v)
		}
	}
	out := map[string]any{}
	for _, k := range rwKeys {
		out[k] = config.SettingValue(&cur, k)
	}
	return out, &cur
}

func (s *AdminServer) handleRW(w http.ResponseWriter, r *http.Request) {
	if !s.rwReady(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		set, cur := s.rwSettings()
		st := s.rw.Status()
		live := map[string]mgmtwg.PeerStatus{}
		for _, p := range st.Peers {
			live[p.PublicKey] = p
		}
		st.Peers = []mgmtwg.PeerStatus{}
		for _, p := range mgmtwg.RWPeers(s.store) {
			ps, ok := live[p.PublicKey]
			if !ok {
				ps = mgmtwg.PeerStatus{Peer: p}
			}
			ps.PSK = "" // never sent to the browser
			st.Peers = append(st.Peers, ps)
		}
		set["rw_h3_dns_token"] = ""
		if tok, _ := s.store.GetSecret(rwH3TokenName); tok != "" {
			set["rw_h3_dns_token"] = "set"
		}
		out := map[string]any{"settings": set, "status": st, "capture": cur.TUN.CaptureDefault}
		if s.h3 != nil {
			h3 := s.h3.Status()
			hs := mgmtwg.RWH3Hashes(s.store)
			names := []string{}
			for n := range hs {
				names = append(names, n)
			}
			h3["with_password"] = names
			out["h3"] = h3
		}
		jsonOK(w, out)
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		_, probe := s.rwSettings()
		for _, k := range rwKeys {
			if v, ok := req[k]; ok {
				if err := config.ApplySetting(probe, k, v); err != nil {
					jsonError(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
		}
		if v := strings.TrimSpace(req[rwH3TokenName]); len(v) > 512 || strings.ContainsAny(v, " \t\r\n") {
			jsonError(w, "rw_h3_dns_token: one line without spaces", http.StatusBadRequest)
			return
		}
		// the two tunnel networks must not overlap
		if rw, mg := probe.RoadWarrior.WithDefaults(), probe.Admin.ManagementWG.WithDefaults(); rw.Enabled && mg.Enabled {
			if overlap(rw.Address, mg.Address) {
				jsonError(w, "the road-warrior network overlaps the management network", http.StatusBadRequest)
				return
			}
			if rw.Port == mg.Port {
				jsonError(w, "the road-warrior access needs another UDP port than the management tunnel", http.StatusBadRequest)
				return
			}
		}
		if !s.confirmSettings(w, r, req) {
			return
		}
		for _, k := range rwKeys {
			if v, ok := req[k]; ok {
				if err := s.store.SetSetting(k, strings.TrimSpace(v)); err != nil {
					jsonError(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
		if v, ok := req[rwH3TokenName]; ok && strings.TrimSpace(v) != "" {
			v = strings.TrimSpace(v)
			if v == "none" {
				v = ""
			}
			if err := s.store.SetSecret(rwH3TokenName, v); err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		_ = s.store.LogAudit("update", "rw_wg", "settings", "road-warrior settings changed")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]any{"status": "saved", "server": s.rw.Status()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleRWDevices(w http.ResponseWriter, r *http.Request) {
	if !s.rwReady(w) {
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
		_, cur := s.rwSettings()
		o := cur.RoadWarrior.WithDefaults()
		rc, err := mgmtwg.RWFromSettings(s.store, mgmtwg.RWOptions{Enabled: true, Port: o.Port, Address: o.Address, Endpoint: o.Endpoint, MTU: o.MTU, DNS: o.DNS, Keepalive: o.Keepalive,
			PSKService: o.PSKServiceOn()})
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		p, file, err := mgmtwg.RWAddPeer(s.store, rc, strings.TrimSpace(req.Name))
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.PSK = ""
		qr := ""
		if png, err := qrcode.Encode(file, qrcode.Medium, 360); err == nil {
			qr = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
		}
		_ = s.store.LogAudit("create", "rw_wg", p.Name, "road-warrior device added")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		out := map[string]any{"device": p, "config": file, "qr": qr, "endpoint_missing": o.Endpoint == ""}
		if cur.RoadWarrior.HTTP3.Enabled {
			if l, err := s.newH3Link(cur, p.Name); err == nil {
				for k, v := range l {
					out[k] = v
				}
			}
		}
		jsonOK(w, out)
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		if err := mgmtwg.RWRemovePeer(s.store, name); err != nil {
			jsonError(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = s.store.LogAudit("delete", "rw_wg", name, "road-warrior device removed")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]any{"status": "removed"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// overlap reports whether two address/network strings share addresses.
func overlap(a, b string) bool {
	pa, err1 := netip.ParsePrefix(a)
	pb, err2 := netip.ParsePrefix(b)
	return err1 == nil && err2 == nil && pa.Masked().Overlaps(pb.Masked())
}

// newH3Link gives a device a new HTTP/3 password and returns its link + QR.
func (s *AdminServer) newH3Link(cur *config.Config, name string) (map[string]any, error) {
	pw, err := mgmtwg.RWNewH3Password(s.store, name)
	if err != nil {
		return nil, err
	}
	h := cur.RoadWarrior.HTTP3.WithDefaults()
	host := h.Domain
	if host == "" {
		host = cur.RoadWarrior.Endpoint
		if hh, _, err := net.SplitHostPort(host); err == nil {
			host = hh
		}
	}
	pin := ""
	if h.Domain == "" && s.h3 != nil {
		pin = s.h3.Fingerprint()
	}
	link := mgmtwg.H3Link(name, pw, host, h.Port, h.Domain, pin)
	qr := ""
	if png, err := qrcode.Encode(link, qrcode.Medium, 300); err == nil {
		qr = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	}
	_ = s.store.LogAudit("create", "rw_h3", name, "HTTP/3 password issued")
	if s.OnConfigChange != nil {
		s.OnConfigChange()
	}
	return map[string]any{"h3_link": link, "h3_qr": qr, "h3_pin_missing": h.Domain == "" && pin == "", "h3_host_missing": host == ""}, nil
}

func (s *AdminServer) handleRWH3Link(w http.ResponseWriter, r *http.Request) {
	if !s.rwReady(w) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	_, cur := s.rwSettings()
	out, err := s.newH3Link(cur, strings.TrimSpace(req.Name))
	if err != nil {
		jsonError(w, err.Error(), http.StatusNotFound)
		return
	}
	jsonOK(w, out)
}
