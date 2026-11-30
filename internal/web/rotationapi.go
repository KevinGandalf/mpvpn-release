package web

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/rotation"
)

// Rotation API:
//
//	GET  /api/rotation         state, settings, every uplink with its alternative servers
//	POST /api/rotation/now     rotate now
//	PUT  /api/rotation/peers   alternative servers of one WireGuard uplink ([Rotation])
//
// The settings (rotation, rotation_mode, …) go through /api/settings (live).

type rotUplink struct {
	ID      int64           `json:"id"`
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	Enabled bool            `json:"enabled"`
	Peers   []rotation.Peer `json:"peers,omitempty"`
	Current int             `json:"current"`
}

func (s *AdminServer) rotationReady(w http.ResponseWriter, write bool) bool {
	if s.rotator == nil {
		jsonError(w, "rotation needs the admin database", http.StatusServiceUnavailable)
		return false
	}
	if write {
	}
	return true
}

func (s *AdminServer) handleRotation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.rotationReady(w, false) {
		return
	}
	rows, err := s.store.ListUplinks()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var ups []rotUplink
	for _, u := range rows {
		full, err := s.store.GetUplink(u.ID)
		if err != nil {
			continue
		}
		ru := rotUplink{ID: u.ID, Name: u.Name, Type: uplinkType(full.Conf), Enabled: u.Enabled, Current: -1}
		if isWGFamily(ru.Type) {
			ru.Peers, ru.Current = rotation.Peers(full.Conf)
		}
		ups = append(ups, ru)
	}
	jsonOK(w, map[string]any{"state": s.rotator.State(), "uplinks": ups})
}

func (s *AdminServer) handleRotationNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.rotationReady(w, true) {
		return
	}
	ev, err := s.rotator.RotateNow("manual")
	if err != nil {
		jsonError(w, err.Error(), http.StatusConflict)
		return
	}
	_ = s.store.LogAudit("rotation", "uplinks", "0", "rotated by hand: "+strings.Join(ev.Active, ", "))
	jsonOK(w, ev)
}

func (s *AdminServer) handleRotationPeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.rotationReady(w, true) {
		return
	}
	var req struct {
		ID    int64  `json:"id"`
		Peers string `json:"peers"` // one per line: PUBKEY, host:port
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	u, err := s.store.GetUplink(req.ID)
	if err != nil {
		jsonError(w, "uplink not found", http.StatusNotFound)
		return
	}
	if !isWGFamily(uplinkType(u.Conf)) {
		jsonError(w, "alternative servers are for WireGuard uplinks (OpenVPN: several remote lines with remote-random)", http.StatusBadRequest)
		return
	}
	peers, err := rotation.ParsePeerLines(req.Peers)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_, cur := rotation.Peers(u.Conf)
	if cur >= len(peers) {
		cur = -1
	}
	u.Conf = rotation.SetPeers(u.Conf, peers, cur)
	if err := s.store.UpdateUplink(u); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.LogAudit("update", "uplink", u.Name, "rotation servers set")
	jsonOK(w, map[string]any{"status": "saved", "peers": len(peers)})
}
