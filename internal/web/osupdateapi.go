package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/osupdate"
)

// Operating system updates (docs/os-updates.md):
//
//	GET  /api/osupdate          state: system, waiting packages, plan, last run
//	POST /api/osupdate/check    load the package lists now
//	POST /api/osupdate/apply    install now (never reboots by itself)
//	POST /api/osupdate/reboot   reboot the box
//	POST /api/osupdate/plan     {"at":"2026-12-30T03:00"} one-off run ("" removes it)
//
// Mode, window, scope and reboot rule are settings (os_update…, /api/settings).

// OSUpdate is implemented by osupdate.Manager.
type OSUpdate interface {
	State() osupdate.State
	Start(osupdate.Job) error
	Plan(at string) error
}

func (s *AdminServer) handleOSUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.osUpdate == nil {
		jsonError(w, "operating system updates not available", http.StatusServiceUnavailable)
		return
	}
	jsonOK(w, s.osUpdate.State())
}

func (s *AdminServer) handleOSUpdateAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.osUpdate == nil {
		jsonError(w, "operating system updates not available", http.StatusServiceUnavailable)
		return
	}
	var err error
	msg := ""
	switch strings.TrimPrefix(r.URL.Path, "/api/osupdate/") {
	case "check":
		err = s.osUpdate.Start(osupdate.Job{Kind: osupdate.JobCheck})
	case "apply":
		msg = "operating system update started"
		err = s.osUpdate.Start(osupdate.Job{Kind: osupdate.JobInstall})
	case "reboot":
		msg = "reboot requested"
		err = s.osUpdate.Start(osupdate.Job{Kind: osupdate.JobReboot})
	case "plan":
		var req struct {
			At string `json:"at"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if msg = "operating system update planned for " + req.At; req.At == "" {
			msg = "planned operating system update removed"
		}
		err = s.osUpdate.Plan(req.At)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusConflict)
		return
	}
	if msg != "" {
		_ = s.store.LogAudit("update", "system", "0", msg)
	}
	jsonOK(w, s.osUpdate.State())
}

// osUpdateBrief is the part of the state the dashboard shows.
type osUpdateBrief struct {
	Name       string `json:"name"`
	Waiting    int    `json:"waiting"`
	Security   int    `json:"security"`
	Reboot     bool   `json:"reboot"`
	Busy       string `json:"busy,omitempty"`
	Error      string `json:"error,omitempty"`
	SupportEnd string `json:"support_end,omitempty"` // only when it has passed
	StaleSince string `json:"stale_since,omitempty"` // build day of an MPVPN image that is too old
}

func (s *AdminServer) osUpdateBrief() *osUpdateBrief {
	if s.osUpdate == nil {
		return nil
	}
	st := s.osUpdate.State()
	b := &osUpdateBrief{Name: st.OS.Name, Reboot: len(st.Result.Reboot) > 0, Busy: st.Result.Busy}
	b.Waiting, b.Security = osupdate.Count(st.Result.Packages)
	if !st.Supported && st.OS.Kind != osupdate.KindImage {
		b.SupportEnd = st.OS.SupportEnd
	}
	if st.Stale {
		b.StaleSince = st.OS.Built
	}
	if st.Last != nil && st.Last.Error != "" && time.Since(st.Last.At) < 14*24*time.Hour {
		b.Error = st.Last.Error
	}
	if b.Waiting == 0 && !b.Reboot && b.Busy == "" && b.Error == "" && b.SupportEnd == "" && b.StaleSince == "" {
		return nil
	}
	return b
}
