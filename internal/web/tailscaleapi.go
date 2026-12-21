package web

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
)

// Tailscale/Headscale exit node (docs/tailscale.md):
//
//	GET  /api/tailscale          settings, status, whether a pre-auth key is stored
//	PUT  /api/tailscale          settings (tailscale, tailscale_*) – live
//	POST /api/tailscale/key      {"key"} store the pre-auth key encrypted ("" removes it)
//	POST /api/tailscale/logout   log the exit node out of the tailnet
//
// Tailscale uplinks are ordinary uplinks ([Tailscale] conf, /api/uplinks);
// their tailnet state is in the uplink status.

// Tailnet is the exit node runtime (cmd/mpvpn).
type Tailnet interface {
	Status() (tailnet.Status, bool)
	Err() string
	Logout() error
}

// TailscaleKeySecret names the stored pre-auth key (shared with the shell).
const TailscaleKeySecret = "tailscale_authkey"

func (s *AdminServer) tsSettings() (map[string]string, *config.Config) {
	cur := config.Config{}
	if s.running != nil {
		cur = *s.running
	}
	for _, k := range config.TailscaleKeys {
		if v, _ := s.store.GetSetting(k); v != "" {
			_ = config.ApplySetting(&cur, k, v)
		}
	}
	out := map[string]string{}
	for _, k := range config.TailscaleKeys {
		out[k] = config.SettingValue(&cur, k)
	}
	return out, &cur
}

func (s *AdminServer) handleTailscale(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		set, cur := s.tsSettings()
		res := map[string]any{"settings": set, "running": false}
		key, _ := s.store.GetSecret(TailscaleKeySecret)
		res["key_set"] = key != "" || cur.Tailscale.AuthKey != ""
		res["key_in_file"] = cur.Tailscale.AuthKey != ""
		res["capture"] = cur.TUN.CaptureDefault
		if s.tailnet != nil {
			if st, ok := s.tailnet.Status(); ok {
				res["running"] = true
				res["status"] = st
			}
			res["error"] = s.tailnet.Err()
		}
		jsonOK(w, res)
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		_, probe := s.tsSettings()
		for _, k := range config.TailscaleKeys {
			if v, ok := req[k]; ok && strings.TrimSpace(v) != "" {
				if err := config.ApplySetting(probe, k, v); err != nil {
					jsonError(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
		}
		if probe.Tailscale.Enabled && !probe.TUN.CaptureDefault {
			jsonError(w, "the exit node needs capture mode (tun.capture_default_route: true) – otherwise the tailnet's traffic would leave the box outside the tunnel", http.StatusBadRequest)
			return
		}
		for _, k := range config.TailscaleKeys {
			if v, ok := req[k]; ok && strings.TrimSpace(v) != "" {
				if err := s.store.SetSetting(k, strings.TrimSpace(v)); err != nil {
					jsonError(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
		_ = s.store.LogAudit("update", "tailscale", "settings", "exit node settings changed")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]any{"status": "saved"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleTailscaleKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(req.Key)
	if err := tailnet.ValidAuthKey(key); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.SetSecret(TailscaleKeySecret, key); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.LogAudit("update", "tailscale", "auth_key", "exit node pre-auth key changed")
	if s.OnConfigChange != nil {
		s.OnConfigChange()
	}
	jsonOK(w, map[string]any{"status": "saved", "key_set": key != ""})
}

func (s *AdminServer) handleTailscaleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.tailnet == nil {
		jsonError(w, "the exit node is not available", http.StatusServiceUnavailable)
		return
	}
	if err := s.tailnet.Logout(); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("update", "tailscale", "logout", "exit node logged out of the tailnet")
	jsonOK(w, map[string]any{"status": "logged out"})
}
