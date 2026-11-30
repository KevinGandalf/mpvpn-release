package web

import (
	"net/http"

	"github.com/KevinGandalf/mpvpn-Full/internal/paranoid"
)

// Paranoid mode API. The settings (paranoid, paranoid_interval, …) go through
// /api/settings and apply live; this is status and the knock key.
//
//	GET  /api/paranoid       status: listening ports, last knock, deadline
//	GET  /api/paranoid/key   the knock key (audit-logged)
//	POST /api/paranoid/key   generate a new key (old knocks stop working)

const paranoidKeyName = "paranoid_key"

func (s *AdminServer) paranoidReady(w http.ResponseWriter) bool {
	if s.paranoid == nil {
		jsonError(w, "paranoid mode not available", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (s *AdminServer) handleParanoid(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.paranoidReady(w) {
		return
	}
	jsonOK(w, map[string]any{"status": s.paranoid.Status(), "protocols": paranoid.ProtocolOrder, "ports": paranoid.Protocols})
}

func (s *AdminServer) handleParanoidKey(w http.ResponseWriter, r *http.Request) {
	if !s.paranoidReady(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		k, err := s.store.GetSecret(paranoidKeyName)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if k != "" {
			_ = s.store.LogAudit("paranoid", "system", "0", "knock key shown")
		}
		jsonOK(w, map[string]string{"key": k})
	case http.MethodPost:
		k := paranoid.NewKey()
		if err := s.store.SetSecret(paranoidKeyName, k); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.store.LogAudit("paranoid", "system", "0", "new knock key generated")
		if s.OnConfigChange != nil {
			s.OnConfigChange()
		}
		jsonOK(w, map[string]string{"key": k})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
