package web

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// Let's Encrypt certificates (docs/zertifikate.md):
//
//	GET    /api/certificates         certificates with status, services that can use them
//	POST   /api/certificates         add (no id) or change one; token is write-only, "" keeps it
//	DELETE /api/certificates?id=…    remove one with its key
//	POST   /api/certificates/renew   {"id"} → renew or retry now

// SaveCert stores a certificate and points the services it is meant for at
// its name. notes tell what else changed.
func SaveCert(m *certs.Manager, db *store.Store, cur *config.Config, c certs.Cert, token string) (certs.Cert, []string, error) {
	if err := certs.Normalize(&c); err != nil {
		return c, nil, err
	}
	// The HTTP/3 access and the relay go by their own domain setting.
	set := map[string]string{}
	var notes []string
	if !c.Staging {
		for use, key := range map[string]string{certs.UseH3: "rw_h3_domain", certs.UseObfs: "obfs_domain"} {
			old := config.SettingValue(cur, key)
			if !slices.Contains(c.Use, use) || c.Covers(old) {
				continue
			}
			name := c.FirstName()
			if name == "" {
				return c, nil, fmt.Errorf("certificate: %s needs a name without *. – add one", use)
			}
			set[key] = name
			notes = append(notes, key+"="+name)
			if config.SettingNeedsRestart(key) {
				notes = append(notes, "restart: "+key)
			}
		}
	}
	c, err := m.Save(c, token)
	if err != nil {
		return c, nil, err
	}
	for k, v := range set {
		if err := db.SetSetting(k, v); err != nil {
			return c, nil, err
		}
		_ = db.LogAudit("update", "setting", k, "set to "+v+" with its certificate")
	}
	slices.Sort(notes)
	return c, notes, nil
}

func (s *AdminServer) certsReady(w http.ResponseWriter) bool {
	if s.certs == nil {
		jsonError(w, "the certificate management needs the admin database", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (s *AdminServer) certsChanged() {
	if s.OnConfigChange != nil {
		s.OnConfigChange()
	}
}

func (s *AdminServer) handleCerts(w http.ResponseWriter, r *http.Request) {
	if !s.certsReady(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cur := s.effective()
		_, port, _ := net.SplitHostPort(config.SettingValue(cur, "admin_listen"))
		jsonOK(w, map[string]any{
			"certificates": s.certs.List(),
			"admin_port":   port,
			"admin_tls":    s.useTLS,
			"h3":           map[string]any{"on": cur.RoadWarrior.Enabled && cur.RoadWarrior.HTTP3.Enabled, "domain": config.SettingValue(cur, "rw_h3_domain")},
			"obfs":         map[string]any{"on": s.obfsBuiltIn && config.SettingValue(cur, "obfs_enabled") == "yes", "domain": config.SettingValue(cur, "obfs_domain"), "built_in": s.obfsBuiltIn},
		})
	case http.MethodPost:
		var req struct {
			certs.Cert
			Token string `json:"token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Hook != "" && !slices.ContainsFunc(s.certs.List(), func(i certs.Status) bool { return i.ID == req.ID && i.Hook == req.Hook }) && !s.confirmPassword(w, r) {
			return // a script that runs as root
		}
		action := "update"
		if req.ID == "" {
			action = "create"
		}
		c, notes, err := SaveCert(s.certs, s.store, s.effective(), req.Cert, req.Token)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = s.store.LogAudit(action, "certificate", c.ID, strings.Join(c.Domains, ","))
		s.certsChanged()
		jsonOK(w, map[string]any{"certificate": c, "notes": notes})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if err := s.certs.Delete(id); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = s.store.LogAudit("delete", "certificate", id, "certificate and key removed")
		s.certsChanged()
		jsonOK(w, map[string]any{"status": "removed"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleCertRenew(w http.ResponseWriter, r *http.Request) {
	if !s.certsReady(w) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if err := s.certs.Renew(req.ID); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("update", "certificate", req.ID, "renewal requested")
	jsonOK(w, map[string]any{"status": "ordered"})
}
