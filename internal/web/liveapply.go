package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

func generateToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Live-Apply with rollback: a settings change that could cut the admin off
// (admin listen address, SSH, DNS, kill switch) is applied immediately but
// armed with a rollback timer. The browser, once it has reconnected and still
// reaches the UI, confirms the change; if no confirmation arrives in time the
// box restores the previous settings and re-applies them. So a wrong value
// never locks the admin out for longer than the timeout.

type liveApply struct {
	mu      sync.Mutex
	pending map[string]*applyState
}

type applyState struct {
	snapshot map[string]string
	timer    *time.Timer
}

func newLiveApply() *liveApply { return &liveApply{pending: map[string]*applyState{}} }

const (
	applyMinTimeout = 15 * time.Second
	applyMaxTimeout = 10 * time.Minute
)

// arm snapshots the given keys, then schedules rollback after timeout unless
// confirmed. It returns the confirm token.
func (s *AdminServer) armRollback(keys []string, timeout time.Duration) string {
	snap := make(map[string]string, len(keys))
	for _, k := range keys {
		v, _ := s.store.GetSetting(k)
		snap[k] = v
	}
	if timeout < applyMinTimeout {
		timeout = applyMinTimeout
	}
	if timeout > applyMaxTimeout {
		timeout = applyMaxTimeout
	}
	token := generateToken()
	st := &applyState{snapshot: snap}
	st.timer = time.AfterFunc(timeout, func() { s.rollback(token) })
	s.apply.mu.Lock()
	s.apply.pending[token] = st
	s.apply.mu.Unlock()
	return token
}

func (s *AdminServer) rollback(token string) {
	s.apply.mu.Lock()
	st := s.apply.pending[token]
	delete(s.apply.pending, token)
	s.apply.mu.Unlock()
	if st == nil {
		return
	}
	for k, v := range st.snapshot {
		_ = s.store.SetSetting(k, v)
	}
	// Re-apply host-affecting settings and the live config.
	if s.applyHost != nil && s.running != nil {
		next := *s.running
		for _, key := range config.SettingKeys {
			v, _ := s.store.GetSetting(key)
			_ = config.ApplySetting(&next, key, v)
		}
		_ = s.applyHost(&next)
	}
	s.notifyChange()
	_ = s.store.LogAudit("rollback", "settings", "", "live-apply not confirmed – reverted to the previous settings")
}

// POST /api/apply/confirm {token} – keep a change armed with a rollback.
func (s *AdminServer) handleApplyConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token string }
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	s.apply.mu.Lock()
	st := s.apply.pending[req.Token]
	delete(s.apply.pending, req.Token)
	s.apply.mu.Unlock()
	if st == nil {
		jsonError(w, "no pending change (already confirmed or rolled back)", http.StatusNotFound)
		return
	}
	st.timer.Stop()
	_ = s.store.LogAudit("confirm", "settings", "", "live-apply confirmed")
	jsonOK(w, map[string]string{"status": "confirmed"})
}

// confirmTimeout reads the requested rollback window (?confirm=SECONDS).
func confirmTimeout(r *http.Request) (time.Duration, bool) {
	v := r.URL.Query().Get("confirm")
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}
