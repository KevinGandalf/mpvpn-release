package web

import (
	"encoding/json"
	"net/http"

	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
)

// Provider clients from the admin UI (docs/fremd-client.md): install a
// client (pinned version, checked download) and log in to it.

// clientInstaller is the fremd installer (variables for tests).
var (
	clientStates  = fremd.States
	clientState   = fremd.State
	clientInstall = fremd.StartInstall
)

// handleClientPackages: GET /api/clients/packages – the installable clients;
// POST {"preset":"adguard"} installs one in the background.
func (s *AdminServer) handleClientPackages(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonOK(w, clientStates())
	case http.MethodPost:
		var req struct {
			Preset string `json:"preset"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid request", http.StatusBadRequest)
			return
		}
		if err := clientInstall(req.Preset); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		st := clientState(req.Preset)
		_ = s.store.LogAudit("update", "client", req.Preset, "provider client "+st.Name+" "+st.Version+" install started")
		jsonOK(w, st)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// clientLogin is the part of a client uplink the login needs.
type clientLogin interface {
	StartLogin() (fremd.LoginState, error)
	Login() fremd.LoginState
}

// handleClientLogin: POST {"uplink":"adguard-de"} starts the client's login
// and returns the link for the browser; GET ?uplink=… reports its state.
func (s *AdminServer) handleClientLogin(w http.ResponseWriter, r *http.Request) {
	var name string
	switch r.Method {
	case http.MethodGet:
		name = r.URL.Query().Get("uplink")
	case http.MethodPost:
		var req struct {
			Uplink string `json:"uplink"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid request", http.StatusBadRequest)
			return
		}
		name = req.Uplink
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cl clientLogin
	for _, u := range s.liveUplinks() {
		if u.Name() != name {
			continue
		}
		if c, ok := u.(interface{ Client() *fremd.Instance }); ok && c.Client() != nil {
			cl = c.Client()
		}
	}
	if cl == nil {
		jsonError(w, "no running provider-client uplink "+name, http.StatusNotFound)
		return
	}
	if r.Method == http.MethodGet {
		jsonOK(w, cl.Login())
		return
	}
	st, err := cl.StartLogin()
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("update", "uplink", name, "provider client login started")
	jsonOK(w, st)
}
