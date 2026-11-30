package web

import (
	"net/http"

	"github.com/KevinGandalf/mpvpn-Full/internal/logging"
)

// GET /api/logs returns the recent log lines kept in the RAM ring buffer
// (oldest first). The buffer is memory-only: nothing is read from disk. The
// endpoint is Pro-gated (admin web UI); it never returns secrets, only the log
// records already emitted by the process.
func (s *AdminServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	entries := []logging.Entry{}
	if s.logRing != nil {
		entries = s.logRing.Entries()
	}
	jsonOK(w, map[string]any{"entries": entries})
}
