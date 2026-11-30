package web

import (
	"net/http"
	"time"
)

// Notfall (emergency) endpoints. Both require a logged-in admin (the auth
// middleware), the CSRF origin check. They never read
// or return secrets.

// handlePanic: POST /api/panic triggers the emergency/lockdown action – close
// the kill switch so nothing leaves, tear down all uplinks and, on the ramdisk
// appliance, wipe the RAM secrets and power off. The destructive action lives
// in main.go (web.AdminConfig.OnPanic); here it is only gated, audit-logged and
// invoked. The admin SPA guards it with an explicit confirm step, so hitting
// the endpoint always means "do it now".
func (s *AdminServer) handlePanic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.onPanic == nil {
		jsonError(w, "panic action not available on this host", http.StatusServiceUnavailable)
		return
	}
	// Record first: the kill switch/poweroff may stop the process before a
	// later write would reach the database.
	_ = s.store.LogAudit("panic", "system", "0", "panic button: kill switch closed, uplinks torn down (recover: restart the mpvpn service or reboot)")
	if err := s.onPanic(); err != nil {
		_ = s.store.LogAudit("panic", "system", "0", "panic action error: "+err.Error())
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]string{"status": "panic"})
}

// Deadman is the live dead-man switch (main.go).
type Deadman interface {
	Days() int              // interval, 0 = off
	LastCheckIn() time.Time // zero while off
	CheckIn() error         // reset the timer (no-op while off)
}

// handleDeadman: GET reports the switch (armed, days, last check-in, when it
// fires); POST checks in ("I am still here"). The interval itself is the
// setting deadman_days (PUT /api/settings, live). A disabled switch never fires.
func (s *AdminServer) handleDeadman(w http.ResponseWriter, r *http.Request) {
	if s.deadman == nil {
		jsonOK(w, map[string]any{"armed": false, "days": 0})
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if s.deadman.Days() > 0 {
			if err := s.deadman.CheckIn(); err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = s.store.LogAudit("deadman", "system", "0", "dead-man-switch check-in")
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	days := s.deadman.Days()
	out := map[string]any{"status": "ok", "armed": days > 0, "days": days}
	if last := s.deadman.LastCheckIn(); days > 0 && !last.IsZero() {
		out["last_check_in"] = last.UTC().Format(time.RFC3339)
		out["fires_at"] = last.Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	jsonOK(w, out)
}
