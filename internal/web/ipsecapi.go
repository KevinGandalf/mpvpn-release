package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// IPsec/IKEv2 uplink form:
//
//	POST /api/uplinks/ipsec        create the uplink from the form fields
//	POST /api/uplinks/ipsec/test   connect once with the fields, report the
//	                               assigned address, disconnect (nothing stored)
//
// The fields are the ones providers hand out for routers (AdGuard: IP-Adresse,
// ID des externen Servers, Benutzername, Passwort, Zertifikat). The CA file is
// sent base64-encoded (PEM or DER); empty means the system roots.
type ipsecForm struct {
	Name     string `json:"name"`
	Weight   int    `json:"weight"`
	Server   string `json:"server"`
	RemoteID string `json:"remote_id"`
	LocalID  string `json:"local_id"`
	Username string `json:"username"`
	Password string `json:"password"`
	PSK      string `json:"psk"`
	CA       string `json:"ca"`  // base64 of the CA file
	PQ       string `json:"pq"`  // auto (default) | require | off
	KEM      string `json:"kem"` // mlkem768 (default) | mlkem1024
}

func (f *ipsecForm) conf() (string, error) {
	var ca []byte
	if s := strings.TrimSpace(f.CA); s != "" {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return "", err
		}
		ca = b
	}
	conf, err := ikev2conf.Build(f.Server, f.RemoteID, f.Username, f.Password, f.PSK, f.LocalID, ca)
	if err != nil || (f.PQ == "" && f.KEM == "") {
		return conf, err
	}
	return ikev2conf.SetPQ(conf, f.PQ, f.KEM)
}

func (s *AdminServer) handleIPsecUplink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var f ipsecForm
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	conf, err := f.conf()
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/test") {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		p, err := uplink.ProbeIPsec(ctx, conf)
		_ = s.store.LogAudit("test", "uplink", strings.TrimSpace(f.Name), "IPsec/IKEv2 connection test")
		if err != nil {
			jsonOK(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		jsonOK(w, map[string]any{"ok": true, "probe": p})
		return
	}
	if f.Weight <= 0 {
		f.Weight = 100
	}
	u := store.UplinkRow{Name: strings.TrimSpace(f.Name), Weight: f.Weight, Conf: conf, Enabled: true}
	if err := checkUplinkRow(&u); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.store.CreateUplink(&u)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("create", "uplink", u.Name, "IPsec/IKEv2 uplink")
	s.notifyChange()
	jsonOK(w, map[string]int64{"id": id})
}
