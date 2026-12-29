package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/clients"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/hostcfg"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// DNS blocker page. docs/dns-sinkhole.md.

func (s *AdminServer) sinkhole() *sinkhole.Engine {
	if s.dnsHandler == nil {
		return nil
	}
	return s.dnsHandler.Sinkhole()
}

func (s *AdminServer) netClients() []clients.Client {
	if s.network == nil || s.network.Tracker() == nil {
		return nil
	}
	return s.network.Tracker().Status().Clients
}

// sinkChoice is a device or network offered for an entry of its own.
type sinkChoice struct {
	Target string `json:"target"`
	Kind   string `json:"kind"` // device | net | vlan
	Name   string `json:"name,omitempty"`
	Addr   string `json:"addr,omitempty"`
}

func (s *AdminServer) sinkChoices(c *config.Config) []sinkChoice {
	out := []sinkChoice{}
	for _, v := range c.VLANs {
		out = append(out, sinkChoice{Target: fmt.Sprintf("vlan:%d", v.ID), Kind: "vlan", Name: v.DisplayName(), Addr: v.Address})
	}
	seen := map[string]bool{}
	for _, i := range lanInterfaces() {
		if p, err := netip.ParsePrefix(i.Prefix); err == nil && p.Addr().Is4() {
			n := p.Masked().String()
			if vlan.NewPolicy(c.VLANs, dhcp.DefaultInterface).Lookup(p.Addr()) == nil && !seen[n] {
				seen[n] = true
				out = append(out, sinkChoice{Target: n, Kind: "net", Name: i.Name, Addr: n})
			}
		}
	}
	var dev []sinkChoice
	for _, d := range s.netClients() {
		t := d.MAC
		if t == "" {
			t = d.IP
		}
		if t == "" || seen[t] || d.IsRouter {
			continue
		}
		seen[t] = true
		dev = append(dev, sinkChoice{Target: t, Kind: "device", Name: d.Hostname, Addr: d.IP})
	}
	sort.Slice(dev, func(i, j int) bool {
		return strings.ToLower(dev[i].Name+"~"+dev[i].Addr) < strings.ToLower(dev[j].Name+"~"+dev[j].Addr)
	})
	return append(out, dev...)
}

// handleSinkhole: GET – configuration, offered lists and state;
// PUT – replace the configuration (checked as a whole).
func (s *AdminServer) handleSinkhole(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		c := s.effective()
		cfg := c.DNS.Sinkhole
		cfg.Lists = cfg.ListIDs()
		jsonOK(w, map[string]any{"config": cfg, "presets": sinkhole.Presets, "status": s.sinkhole().Status(), "choices": s.sinkChoices(c), "openwrt": hostcfg.IsOpenWrt()})
	case http.MethodPut:
		var cfg sinkhole.Config
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			jsonError(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		if cfg.Lists == nil {
			cfg.Lists = []string{}
		}
		if err := cfg.Normalize(); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		next := config.Config{}
		next.DNS.Sinkhole = cfg
		for _, k := range config.SinkholeSettings {
			if err := s.store.SetSetting(k, config.SettingValue(&next, k)); err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		_ = s.store.LogAudit("update", "sinkhole", "", "DNS blocker configuration changed")
		s.notifyChange()
		jsonOK(w, map[string]string{"status": "saved"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSinkholeStats: GET ?n=50&client=IP – statistics with device names;
// DELETE – reset.
func (s *AdminServer) handleSinkholeStats(w http.ResponseWriter, r *http.Request) {
	e := s.sinkhole()
	switch r.Method {
	case http.MethodGet:
		n := 50
		if r.URL.Query().Get("n") == "all" {
			n = 2000
		}
		var client netip.Addr
		if v := r.URL.Query().Get("client"); v != "" {
			a, err := netip.ParseAddr(v)
			if err != nil {
				jsonError(w, "client: an IP address", http.StatusBadRequest)
				return
			}
			client = a
		}
		rep := e.Report(n, client)
		names := map[string]string{}
		for _, d := range s.netClients() {
			if d.Hostname != "" {
				names[d.IP] = d.Hostname
			}
		}
		jsonOK(w, map[string]any{"report": rep, "status": e.Status(), "hosts": names})
	case http.MethodDelete:
		if e != nil {
			e.ResetStats()
		}
		_ = s.store.LogAudit("reset", "sinkhole", "", "DNS blocker statistics")
		jsonOK(w, map[string]string{"status": "reset"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSinkholeCheck: GET ?name=ads.example.com[&client=IP] – would it be
// blocked, and why?
func (s *AdminServer) handleSinkholeCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	names, err := sinkhole.ParseNames(r.URL.Query().Get("name"))
	if err != nil || len(names) != 1 {
		jsonError(w, "one domain name, e.g. ads.example.com", http.StatusBadRequest)
		return
	}
	var client netip.Addr
	if v := strings.TrimSpace(r.URL.Query().Get("client")); v != "" {
		if client, err = netip.ParseAddr(v); err != nil {
			jsonError(w, "client: an IP address", http.StatusBadRequest)
			return
		}
	}
	id := 0
	if v := vlan.Current().Lookup(client); v != nil {
		id = v.ID
	}
	p := s.sinkhole().Policy(client, id, false)
	jsonOK(w, map[string]any{"name": names[0], "on": p != nil, "verdict": p.Check(names[0])})
}

// handleSinkholeRefresh: POST – download the lists now.
func (s *AdminServer) handleSinkholeRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if e := s.sinkhole(); e != nil {
		e.Refresh()
	}
	jsonOK(w, map[string]string{"status": "started"})
}

// handleSinkholePause: POST {minutes} – suspend blocking, 0 resumes.
func (s *AdminServer) handleSinkholePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Minutes < 0 || req.Minutes > 24*60 {
		jsonError(w, "minutes: 0 to 1440", http.StatusBadRequest)
		return
	}
	if e := s.sinkhole(); e != nil {
		e.Pause(time.Duration(req.Minutes) * time.Minute)
	}
	jsonOK(w, map[string]string{"status": "ok"})
}
