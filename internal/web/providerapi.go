package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/providers"
)

// Provider assistant (menu Anbieter): log in at a VPN provider, pick country,
// city and servers, create WireGuard uplinks; PIA uplinks are renewed in the
// background. docs/anbieter-assistent.md.

type providerInfo struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Fields       []providers.Field `json:"fields"`
	Account      bool              `json:"account"`
	User         string            `json:"user,omitempty"`   // non-secret field shown back (PIA user name)
	Stored       []string          `json:"stored,omitempty"` // fields that hold a value (never the values of secrets)
	Protocols    []string          `json:"protocols"`        // what the provider offers and the license allows
	RefreshHours int               `json:"refresh_hours"`
	Unavailable  string            `json:"unavailable,omitempty"` // the provider is switched off (Mullvad: setting mullvad_api=no)
}

type managedInfo struct {
	providers.Managed
	Healthy *bool `json:"healthy,omitempty"`
}

func (s *AdminServer) providersReady(w http.ResponseWriter) bool {
	if s.providers == nil {
		jsonError(w, "the provider assistant needs the admin database", http.StatusNotFound)
		return false
	}
	return true
}

func (s *AdminServer) uplinkHealth() map[string]bool {
	out := map[string]bool{}
	if s.uplinks != nil {
		for _, u := range s.uplinks.Snapshot() {
			out[u.Name()] = u.Healthy()
		}
	}
	return out
}

// GET /api/providers
func (s *AdminServer) handleProviders(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var ps []providerInfo
	for _, p := range providers.List() {
		a, ok := s.providers.Account(p.ID())
		pi := providerInfo{ID: p.ID(), Name: p.Name(), Fields: p.Fields(), Account: ok, Protocols: providerProtocols(p), RefreshHours: int(p.RefreshEvery().Hours()), Unavailable: providers.UnavailableReason(p.ID())}
		if ok {
			pi.User = a["username"]
			for _, f := range p.Fields() {
				if a[f.Key] != "" {
					pi.Stored = append(pi.Stored, f.Key)
				}
			}
		}
		ps = append(ps, pi)
	}
	h := s.uplinkHealth()
	ms := []managedInfo{}
	for _, m := range s.providers.List() {
		mi := managedInfo{Managed: m}
		if v, ok := h[m.Uplink]; ok {
			mi.Healthy = &v
		}
		ms = append(ms, mi)
	}
	jsonOK(w, map[string]any{"providers": ps, "managed": ms})
}

func provCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 90*time.Second)
}

// PUT/DELETE /api/providers/account {provider, token | username+password}
func (s *AdminServer) handleProviderAccount(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		id := req["provider"]
		p := providers.All[id]
		if p == nil {
			jsonError(w, "unknown provider", http.StatusBadRequest)
			return
		}
		// only the provider's fields; an empty secret keeps the stored one
		// (the form never shows secrets), so a second part – e.g. the
		// Surfshark service credentials after the WireGuard key – can be added
		stored, _ := s.providers.Account(id)
		in := providers.Account{}
		// a field missing from the request keeps its value too (the UI sends
		// only the fields of one section, e.g. Surfshark WireGuard)
		for _, f := range p.Fields() {
			v, given := req[f.Key]
			in[f.Key] = v
			if req["clear_"+f.Key] == "1" {
				in[f.Key] = ""
			} else if !given || (v == "" && (f.Secret || f.Multiline)) {
				in[f.Key] = stored[f.Key]
			}
		}
		for _, k := range []string{providers.AnswerOTP, providers.AnswerCaptcha, providers.AnswerCaptchaID} {
			if v := req[k]; v != "" {
				in[k] = v
			}
		}
		ctx, cancel := provCtx(r)
		defer cancel()
		if err := s.providers.SetAccount(ctx, id, in); err != nil {
			var c *providers.Challenge
			if errors.As(err, &c) { // the UI asks for the code and sends the login again
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": c.Error(), "challenge": c})
				return
			}
			code := http.StatusBadRequest
			if err == providers.ErrAuth {
				code = http.StatusForbidden
			}
			jsonError(w, err.Error(), code)
			return
		}
		jsonOK(w, map[string]string{"status": "saved"})
	case http.MethodDelete:
		s.providers.ClearAccount(r.URL.Query().Get("provider"))
		jsonOK(w, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// GET /api/providers/locations?provider=
func (s *AdminServer) handleProviderLocations(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	p := providers.All[r.URL.Query().Get("provider")]
	if p == nil {
		jsonError(w, "unknown provider", http.StatusBadRequest)
		return
	}
	ctx, cancel := provCtx(r)
	defer cancel()
	locs, err := p.Locations(ctx)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	jsonOK(w, locs)
}

// GET /api/providers/servers?provider=&country=&city=
func (s *AdminServer) handleProviderServers(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	q := r.URL.Query()
	p := providers.All[q.Get("provider")]
	if p == nil || strings.TrimSpace(q.Get("country")) == "" {
		jsonError(w, "provider and country required", http.StatusBadRequest)
		return
	}
	ctx, cancel := provCtx(r)
	defer cancel()
	proto := q.Get("proto")
	if proto == "" {
		proto = p.Protocols()[0]
	}
	ss, err := p.Servers(ctx, q.Get("country"), q.Get("city"), proto, 15)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	jsonOK(w, ss)
}

// POST /api/providers/uplinks {provider, country, city, servers|count, refresh_hours}
func (s *AdminServer) handleProviderUplinks(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Provider string `json:"provider"`
		providers.CreateRequest
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if p := providers.All[req.Provider]; p != nil && req.Proto != "" && !slices.Contains(providerProtocols(p), req.Proto) {
		jsonError(w, req.Proto+" uplinks need a license with OpenVPN/IPsec", http.StatusForbidden)
		return
	}
	n := len(req.Servers)
	if n == 0 {
		n = max(req.Count, 1)
	}
	ctx, cancel := provCtx(r)
	defer cancel()
	res, err := s.providers.Create(ctx, req.Provider, req.CreateRequest)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	jsonOK(w, map[string]any{"results": res})
}

// POST /api/providers/refresh {uplink} · PUT /api/providers/managed {uplink, refresh_hours} · DELETE /api/providers/managed?uplink=
func (s *AdminServer) handleProviderManaged(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	var req struct {
		Uplink       string `json:"uplink"`
		RefreshHours int    `json:"refresh_hours"`
	}
	if r.Method != http.MethodDelete {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
	}
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/refresh"):
		ctx, cancel := provCtx(r)
		defer cancel()
		changed, err := s.providers.Refresh(ctx, req.Uplink)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadGateway)
			return
		}
		jsonOK(w, map[string]any{"status": "renewed", "changed": changed})
	case r.Method == http.MethodPut:
		if err := s.providers.SetRefresh(req.Uplink, req.RefreshHours); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		jsonOK(w, map[string]string{"status": "saved"})
	case r.Method == http.MethodDelete:
		s.providers.Forget(r.URL.Query().Get("uplink"))
		jsonOK(w, map[string]string{"status": "forgotten"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// GET  /api/providers/mullvad/socks?country=&city=   SOCKS5 proxies of the relays
// POST /api/providers/mullvad/socks {via, country, city, servers|count}
//
// SOCKS5 uplinks through a Mullvad tunnel (via): connections exit at the
// proxy's relay – multihop without a second WireGuard key.
func (s *AdminServer) handleMullvadSOCKS(w http.ResponseWriter, r *http.Request) {
	if !s.providersReady(w) {
		return
	}
	ctx, cancel := provCtx(r)
	defer cancel()
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		if strings.TrimSpace(q.Get("country")) == "" {
			jsonError(w, "country required", http.StatusBadRequest)
			return
		}
		ss, err := providers.SOCKSRelays(ctx, q.Get("country"), q.Get("city"))
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadGateway)
			return
		}
		jsonOK(w, ss)
	case http.MethodPost:
		var req struct {
			Via     string   `json:"via"`
			Country string   `json:"country"`
			City    string   `json:"city"`
			Servers []string `json:"servers"`
			Count   int      `json:"count"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		res, err := s.providers.CreateSOCKS(ctx, req.Via, req.Country, req.City, req.Servers, req.Count)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		jsonOK(w, map[string]any{"results": res})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// providerProtocols lists the protocols a provider offers.
func providerProtocols(p providers.Provider) []string { return p.Protocols() }
