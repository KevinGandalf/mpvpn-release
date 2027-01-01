package web

import (
	"encoding/json"
	"fmt"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

func uplinkType(conf string) string {
	if ikev2conf.IsProfile(conf) {
		return "ipsec"
	}
	if openvpn.IsProfile(conf) {
		return "openvpn"
	}
	if uplink.IsTailscale(conf) {
		return "tailscale"
	}
	if uplink.IsClient(conf) {
		return "client"
	}
	if uplink.IsProxy(conf) {
		return "socks5"
	}
	if wgquick.IsAmneziaWG(conf) {
		return "amneziawg"
	}
	return "wireguard"
}

// isWGFamily: WireGuard or AmneziaWG (same peers, same [Obfuscation],
// [Rotation] and [Transport] sections).
func isWGFamily(typ string) bool { return typ == "wireguard" || typ == "amneziawg" }

// Obfuscation API:
//
//	GET /api/obfuscation          server relay settings + every uplink's [Obfuscation]
//	PUT /api/obfuscation          server relay (applies after a service restart)
//	PUT /api/obfuscation/uplink   one WireGuard uplink's [Obfuscation] (live)
//
// The same settings live in the config file (obfuscation:, and the
// [Obfuscation] section of a wg-quick uplink).

const obfsTokenName = "obfs_token"

type obfsUplink struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Enabled   bool   `json:"enabled"`
	URL       string `json:"url,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Pin       string `json:"pin,omitempty"`
	SNI       string `json:"sni,omitempty"`
	HasToken  bool   `json:"has_token,omitempty"`
	ParseErr  string `json:"error,omitempty"`
	Transport string `json:"transport,omitempty"`
}

func (s *AdminServer) obfsReady(w http.ResponseWriter) bool {
	return true
}

func (s *AdminServer) handleObfuscation(w http.ResponseWriter, r *http.Request) {
	if !s.obfsReady(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.obfsGet(w)
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		probe := config.Config{}
		if s.running != nil {
			probe = *s.running
		}
		keys := []string{"obfs_enabled", "obfs_mode", "obfs_listen", "obfs_target", "obfs_path", "obfs_domain", "obfs_decoy"}
		for _, k := range keys {
			if v, ok := req[k]; ok {
				if err := config.ApplySetting(&probe, k, v); err != nil {
					jsonError(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
		}
		token := strings.TrimSpace(req["token"])
		if token == "" {
			token, _ = s.store.GetSecret(obfsTokenName)
		}
		if token == "" && s.running != nil {
			token = s.running.Obfuscation.Token
		}
		if probe.Obfuscation.Enabled && len(token) < 16 {
			jsonError(w, "the relay needs a token of at least 16 characters", http.StatusBadRequest)
			return
		}
		if !s.confirmSettings(w, r, req) {
			return
		}
		for _, k := range keys {
			if v, ok := req[k]; ok {
				if err := s.store.SetSetting(k, strings.TrimSpace(v)); err != nil {
					jsonError(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
		if t := strings.TrimSpace(req["token"]); t != "" {
			if err := s.store.SetSecret(obfsTokenName, t); err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		_ = s.store.LogAudit("update", "obfuscation", "server", "obfuscation relay settings changed (restart to apply)")
		jsonOK(w, map[string]any{"status": "saved", "restart_required": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) obfsGet(w http.ResponseWriter) {
	out := map[string]any{"built_in": s.obfsBuiltIn}
	cur := config.Config{}
	if s.running != nil {
		cur = *s.running
	}
	for _, k := range []string{"obfs_enabled", "obfs_mode", "obfs_listen", "obfs_target", "obfs_path", "obfs_domain", "obfs_decoy"} {
		v, _ := s.store.GetSetting(k)
		if v == "" {
			v = config.SettingValue(&cur, k)
		}
		out[k] = v
	}
	tok, _ := s.store.GetSecret(obfsTokenName)
	out["has_token"] = tok != "" || cur.Obfuscation.Token != ""
	rows, err := s.store.ListUplinks()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	transport := map[string]string{}
	for _, u := range s.liveUplinks() {
		if d, ok := u.(interface{ Status() map[string]any }); ok {
			if t, ok := d.Status()["transport"].(string); ok {
				transport[u.Name()] = t
			}
		}
	}
	var ups []obfsUplink
	for _, u := range rows {
		full, err := s.store.GetUplink(u.ID)
		if err != nil {
			continue
		}
		o := obfsUplink{ID: u.ID, Name: u.Name, Type: uplinkType(full.Conf), Enabled: u.Enabled, Transport: transport[u.Name]}
		if isWGFamily(o.Type) {
			oc, err := obfuscation.Parse(full.Conf)
			if err != nil {
				o.ParseErr = err.Error()
			} else if oc != nil {
				o.URL, o.Mode, o.Pin, o.SNI, o.HasToken = oc.URL, oc.Mode, oc.Pin, oc.SNI, oc.Token != ""
			}
		}
		ups = append(ups, o)
	}
	out["uplinks"] = ups
	jsonOK(w, out)
}

// handleObfuscationUplink sets or removes the [Obfuscation] section of one
// WireGuard uplink; the uplink is rebuilt live.
func (s *AdminServer) handleObfuscationUplink(w http.ResponseWriter, r *http.Request) {
	if !s.obfsReady(w) {
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     int64  `json:"id"`
		Remove bool   `json:"remove"`
		URL    string `json:"url"`
		Token  string `json:"token"`
		Mode   string `json:"mode"`
		Pin    string `json:"pin"`
		SNI    string `json:"sni"`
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
		jsonError(w, "obfuscation is for WireGuard uplinks (OpenVPN has its own TCP/proxy options)", http.StatusBadRequest)
		return
	}
	old, _ := obfuscation.Parse(u.Conf)
	conf := stripSection(u.Conf, "obfuscation")
	if !req.Remove {
		token := strings.TrimSpace(req.Token)
		if token == "" && old != nil {
			token = old.Token // keep the stored token when the field is left empty
		}
		mode := req.Mode
		if mode == "" {
			mode = "auto"
		}
		var b strings.Builder
		b.WriteString(strings.TrimRight(conf, "\n") + "\n\n[Obfuscation]\n")
		b.WriteString("URL = " + strings.TrimSpace(req.URL) + "\n")
		if token != "" {
			b.WriteString("Token = " + token + "\n")
		}
		b.WriteString("Mode = " + mode + "\n")
		if p := strings.TrimSpace(req.Pin); p != "" {
			b.WriteString("Pin = " + p + "\n")
		}
		if n := strings.TrimSpace(req.SNI); n != "" {
			b.WriteString("SNI = " + n + "\n")
		}
		conf = b.String()
		oc, err := obfuscation.Parse(conf)
		if err != nil || oc == nil {
			jsonError(w, "obfuscation: "+errString(err), http.StatusBadRequest)
			return
		}
		if err := oc.Validate(); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	u.Conf = conf
	if err := s.store.UpdateUplink(u); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	act := "set"
	if req.Remove {
		act = "removed"
	}
	_ = s.store.LogAudit("update", "uplink", u.Name, "obfuscation "+act)
	if s.OnConfigChange != nil {
		go s.OnConfigChange()
	}
	jsonOK(w, map[string]string{"status": "saved"})
}

func errString(err error) string {
	if err == nil {
		return "section missing"
	}
	return err.Error()
}

// stripSection removes one [Section] (case-insensitive) from a wg-quick text.
func stripSection(conf, name string) string {
	var out []string
	skip := false
	for _, l := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			skip = strings.EqualFold(strings.Trim(t, "[]"), name)
		}
		if !skip {
			out = append(out, l)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

// handleObfuscationClient: GET /api/obfuscation/client?host=vps.example.com
// – the [Obfuscation] section for a laptop with mpvpn-obfs (or another MPVPN
// box) to reach this relay. Contains the token, so it is audit-logged.
func (s *AdminServer) handleObfuscationClient(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.obfsReady(w) {
		return
	}
	cur := config.Config{}
	if s.running != nil {
		cur = *s.running
	}
	val := func(k string) string {
		if v, _ := s.store.GetSetting(k); v != "" {
			return v
		}
		return config.SettingValue(&cur, k)
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if d := val("obfs_domain"); host == "" && d != "" {
		host = d
	}
	if host == "" || strings.ContainsAny(host, "/ \t") {
		jsonError(w, "enter the public name or address of this server", http.StatusBadRequest)
		return
	}
	tok, _ := s.store.GetSecret(obfsTokenName)
	if tok == "" {
		tok = cur.Obfuscation.Token
	}
	if tok == "" {
		jsonError(w, "the relay has no token yet", http.StatusBadRequest)
		return
	}
	port := "443"
	if _, p, err := net.SplitHostPort(val("obfs_listen")); err == nil && p != "" {
		port = p
	}
	hp := host
	if port != "443" {
		hp = net.JoinHostPort(host, port)
	}
	var b strings.Builder
	b.WriteString("[Obfuscation]\n")
	if val("obfs_mode") == "tls" {
		b.WriteString("URL = tls://" + net.JoinHostPort(host, port) + "\n")
	} else {
		path := val("obfs_path")
		if path == "" {
			path = "/tunnel"
		}
		b.WriteString("URL = wss://" + hp + path + "\n")
	}
	b.WriteString("Token = " + tok + "\n")
	pin := ""
	if val("obfs_domain") == "" && s.obfsPin != nil {
		pin = s.obfsPin()
		if pin != "" {
			b.WriteString("Pin = " + pin + "\n")
		}
	}
	_ = s.store.LogAudit("view", "obfuscation", "client", "client section (with token) shown for "+host)
	jsonOK(w, map[string]any{"section": b.String(), "pinned": pin != "", "running": pin != "" || val("obfs_domain") != ""})
}

// checkAWG validates AmneziaWG settings before they are stored: numbers
// where numbers belong, Jmin ≤ Jmax, ranges "a" or "a-b" with a ≤ b. The
// device itself checks the rest (I1–I5 syntax) when the uplink starts.
func checkAWG(lines []string) error {
	v := map[string]string{}
	for _, l := range lines {
		k, val, _ := strings.Cut(l, "=")
		v[k] = val
	}
	num := func(k string) (int, error) {
		if v[k] == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v[k])
		if err != nil || n < 0 {
			return 0, fmt.Errorf("AmneziaWG: %s must be a whole number ≥ 0, not %q", strings.ToUpper(k), v[k])
		}
		return n, nil
	}
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"} {
		if _, err := num(k); err != nil {
			return err
		}
	}
	jmin, _ := num("jmin")
	jmax, _ := num("jmax")
	if jc, _ := num("jc"); jc > 0 && jmax < jmin {
		return fmt.Errorf("AmneziaWG: Jmin (%d) is larger than Jmax (%d)", jmin, jmax)
	}
	for _, k := range []string{"h1", "h2", "h3", "h4", "content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts"} {
		if v[k] == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(v[k], "-")
		a, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 32)
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.ParseUint(strings.TrimSpace(hi), 10, 32)
		}
		if err1 != nil || err2 != nil || b < a {
			return fmt.Errorf("AmneziaWG: %s must be a number or a range a-b, not %q", strings.ToUpper(k), v[k])
		}
	}
	return nil
}
