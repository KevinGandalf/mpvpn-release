package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/tgproxy"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Telegram proxy (docs/telegram-proxy.md):
//
//	GET    /api/telegram                 settings, state, accesses, uplinks
//	PUT    /api/telegram                 settings (tg_*) – live
//	POST   /api/telegram/access          {"name","days"} → tg:// link + QR code (shown once)
//	DELETE /api/telegram/access?name=…   remove an access, its connections end
//	POST   /api/telegram/device          {"name"} → road-warrior device for Telegram only (file + QR, shown once)

// TelegramProxy is the running proxy (cmd/mpvpn).
type TelegramProxy interface{ Status() map[string]any }

type telegramAccess struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires,omitzero"`
	Expired bool      `json:"expired"`
}

func (s *AdminServer) handleTelegram(w http.ResponseWriter, r *http.Request) {
	if s.telegram == nil {
		jsonError(w, "the Telegram proxy is not available", http.StatusServiceUnavailable)
		return
	}
	c := s.effective()
	keys := config.TelegramSettings()
	switch r.Method {
	case http.MethodGet:
		set := map[string]string{}
		for _, k := range keys {
			set[k] = config.SettingValue(c, k)
		}
		st := s.telegram.Status()
		if c.Logging.NoLog { // who used it when and how much is not shown
			st["no_log"] = true
			if l, ok := st["web_access"].([]tgproxy.AccessStatus); ok {
				for i := range l {
					l[i].Seen, l[i].Up, l[i].Down = 0, 0, 0
				}
			}
		}
		if s.h3 != nil && st["web_problem"] == "" && c.Telegram.WebOn() {
			h := s.h3.Status()
			if h["running"] != true {
				st["web_problem"] = "h3_error"
			} else if s.h3.Fingerprint() != "" {
				st["web_problem"] = "cert"
			} else if c.RoadWarrior.HTTP3.Staging {
				st["web_problem"] = "staging"
			}
		}
		l, err := tgproxy.Entries(s.store)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		acc := []telegramAccess{}
		for _, e := range l {
			acc = append(acc, telegramAccess{e.Name, e.Created, e.Expires, !e.Expires.IsZero() && time.Now().After(e.Expires)})
		}
		rw := c.RoadWarrior.WithDefaults()
		addr := tunnelAddr(c)
		jsonOK(w, map[string]any{"settings": set, "status": st, "access": acc, "uplinks": s.vpnUplinkNames(),
			"rw": rw.Enabled, "rw_endpoint": rw.Endpoint, "address": addr, "domain": c.RoadWarrior.HTTP3.Domain,
			"socks_link": tgproxy.SocksLink(addr, c.Telegram.WithDefaults().Port), "socks_qr": qrData(tgproxy.SocksLink(addr, c.Telegram.WithDefaults().Port), 240)})
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		for k, v := range req {
			if !slices.Contains(keys, k) {
				jsonError(w, "unknown setting", http.StatusBadRequest)
				return
			}
			req[k] = strings.TrimSpace(v)
			if err := config.ApplySetting(c, k, req[k]); err != nil {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if c.Telegram.SOCKS() {
			if by := c.TelegramPortUsedBy(); by != "" {
				jsonError(w, "tg_port: used by "+by, http.StatusBadRequest)
				return
			}
		}
		for k, v := range req {
			if err := s.store.SetSetting(k, v); err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		_ = s.store.LogAudit("update", "telegram", "settings", "Telegram proxy settings changed")
		s.changed()
		jsonOK(w, map[string]any{"status": "saved"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) changed() {
	if s.OnConfigChange != nil {
		s.OnConfigChange()
	}
}

// tunnelAddr is the box's address inside the road-warrior tunnel.
func tunnelAddr(c *config.Config) string {
	a, _, _ := strings.Cut(c.RoadWarrior.WithDefaults().Address, "/")
	return a
}

func (s *AdminServer) vpnUplinkNames() []string {
	out := []string{}
	if l, err := s.store.ListUplinks(); err == nil {
		for _, u := range l {
			if u.Name != uplink.DirectName {
				out = append(out, u.Name)
			}
		}
	}
	return out
}

func qrData(text string, size int) string {
	png, err := qrcode.Encode(text, qrcode.Medium, size)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

func (s *AdminServer) handleTelegramAccess(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req struct {
			Name string `json:"name"`
			Days int    `json:"days"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		c := s.effective()
		if p := c.TelegramWebProblem(); p != "" {
			jsonError(w, "access from outside is not ready: "+p, http.StatusConflict)
			return
		}
		path, err := tgproxy.Path(s.store)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		e, err := tgproxy.AddEntry(s.store, req.Name, req.Days)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = s.store.LogAudit("create", "telegram", e.Name, "Telegram proxy access added")
		s.changed()
		link := tgproxy.WebLink(strings.ToLower(c.RoadWarrior.HTTP3.Domain), path, e.Key)
		jsonOK(w, map[string]any{"name": e.Name, "expires": e.Expires, "link": link, "qr": qrData(link, 300)})
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		if err := tgproxy.RemoveEntry(s.store, name); err != nil {
			jsonError(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = s.store.LogAudit("delete", "telegram", name, "Telegram proxy access removed")
		s.changed()
		jsonOK(w, map[string]string{"status": "removed"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleTelegramDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.rwReady(w) {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	c := s.effective()
	o := c.RoadWarrior.WithDefaults()
	rc, err := mgmtwg.RWFromSettings(s.store, mgmtwg.RWOptions{Enabled: true, Port: o.Port, Address: o.Address, Endpoint: o.Endpoint, MTU: o.MTU, DNS: o.DNS, Keepalive: o.Keepalive})
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	p, file, err := mgmtwg.RWAddTelegramPeer(s.store, rc, strings.TrimSpace(req.Name))
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.PSK = ""
	_ = s.store.LogAudit("create", "rw_wg", p.Name, "road-warrior device for Telegram only added")
	s.changed()
	jsonOK(w, map[string]any{"device": p, "config": file, "qr": qrData(file, 360), "endpoint_missing": o.Endpoint == ""})
}
