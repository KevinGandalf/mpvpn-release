package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// passwordHeader carries the admin password (base64 of UTF-8) for requests
// that hand out secrets or change the sign-in. A session alone is not enough
// there, so a stolen one cannot take the gateway's keys or its 2FA.
const passwordHeader = "X-Admin-Password"

// confirmPassword checks passwordHeader, with the same lockout as the login.
// On failure it answers the request; X-Need-Password tells the UI to ask.
func (s *AdminServer) confirmPassword(w http.ResponseWriter, r *http.Request) bool {
	msg := "admin password required"
	if v := r.Header.Get(passwordHeader); v != "" && s.auth != nil {
		pw, err := base64.StdEncoding.DecodeString(v)
		if err == nil {
			err = s.auth.CheckPassword(clientIP(r), string(pw))
		}
		if err == nil {
			s.auth.Clear(clientIP(r))
			return true
		}
		msg = err.Error()
	}
	w.Header().Set("X-Need-Password", "1")
	jsonError(w, msg, http.StatusForbidden)
	return false
}

// importSnapshot restores a snapshot but keeps this gateway's own sign-in: an
// imported file must neither switch 2FA off nor bring in someone else's.
func (s *AdminServer) importSnapshot(snap *store.Snapshot) error {
	for _, k := range []string{"admin_password_hash", "admin_totp_secret", "admin_totp_enabled", "admin_webauthn_uid"} {
		delete(snap.Settings, k)
	}
	for _, u := range snap.Uplinks {
		if strings.ContainsAny(u.Name, "<>&\"'`\r\n") {
			return fmt.Errorf("uplink name %q is not allowed", u.Name)
		}
	}
	for _, l := range snap.Lists {
		if strings.ContainsAny(l.Name, "<>&\"'`\r\n") {
			return fmt.Errorf("list name %q is not allowed", l.Name)
		}
	}
	return s.store.ImportSnapshot(snap)
}

// confirmSettings asks for the admin password when a change gives root on the
// gateway (SSH access, a script) or publishes files of it (web page for
// strangers, relay decoy). Everything else needs only the session.
func (s *AdminServer) confirmSettings(w http.ResponseWriter, r *http.Request, req map[string]string) bool {
	cur := s.effective()
	for _, k := range []string{"ssh_port", "ssh_password", "ssh_user", "ssh_keys", "rw_h3_dns_hook", "rw_h3_cert", "rw_h3_key", "rw_h3_error_page", "rw_h3_masquerade", "obfs_decoy"} {
		v, ok := req[k]
		v = strings.TrimSpace(v)
		if !ok || v == strings.TrimSpace(config.SettingValue(cur, k)) {
			continue
		}
		if strings.HasPrefix(k, "ssh_") || strings.HasPrefix(v, "/") {
			return s.confirmPassword(w, r)
		}
	}
	return true
}

// runsProgram: a provider client uplink that starts a program of the user's
// choice as root, other than the one prev already had.
func runsProgram(conf, prev string) bool {
	if !fremd.IsClient(conf) {
		return false
	}
	c, err := fremd.Parse(conf)
	if err != nil || (len(c.Start) == 0 && c.Binary == "") {
		return false
	}
	if p, err := fremd.Parse(prev); err == nil && fremd.IsClient(prev) && slices.Equal(p.Start, c.Start) && p.Binary == c.Binary {
		return false
	}
	return true
}
