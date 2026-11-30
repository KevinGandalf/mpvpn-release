package web

import (
	"context"
	"net/http"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/updater"
)

// Update API (admin UI):
//
//	GET  /api/update         state: installed/latest version, changelog, mode
//	POST /api/update/check   ask the update server now
//	POST /api/update/apply   install the new version (runs in the background;
//	                         poll GET /api/update for progress)
//
// Switching checks / auto-install on and off goes through /api/settings
// (update_check, update_auto, update_url) and applies live.

func (s *AdminServer) updateReady(w http.ResponseWriter, method string, r *http.Request) bool {
	if r.Method != method {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if s.updater == nil {
		jsonError(w, "updates not available", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (s *AdminServer) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.updateReady(w, http.MethodGet, r) {
		return
	}
	jsonOK(w, s.updater.State())
}

func (s *AdminServer) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if !s.updateReady(w, http.MethodPost, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	st, _ := s.updater.CheckNow(ctx) // the error is part of the state
	jsonOK(w, st)
}

func (s *AdminServer) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if !s.updateReady(w, http.MethodPost, r) {
		return
	}
	st := s.updater.State()
	if st.Mode == updater.ModeManual {
		jsonError(w, "this box cannot install updates itself: "+st.Note, http.StatusConflict)
		return
	}
	if st.Busy != "" {
		jsonError(w, "an update is already running", http.StatusConflict)
		return
	}
	_ = s.store.LogAudit("update", "system", "0", "update install started: "+st.Current+" → "+st.Latest+" ("+st.Mode+")")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.updater.Apply(ctx); err != nil {
			_ = s.store.LogAudit("update", "system", "0", "update failed: "+err.Error())
			return
		}
		ns := s.updater.State()
		_ = s.store.LogAudit("update", "system", "0", "update installed: "+ns.Installed+" ("+ns.Mode+")")
	}()
	time.Sleep(200 * time.Millisecond) // let the state show "checking"
	jsonOK(w, s.updater.State())
}
