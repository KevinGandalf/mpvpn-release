package web

import (
	"crypto/tls"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
)

func TestCertificatesAPI(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleCerts, "GET", "/api/certificates", ""); rr.Code != 503 {
		t.Fatalf("without manager: %d", rr.Code)
	}
	s.certs = certs.New(s.store)
	changes := 0
	s.OnConfigChange = func() { changes++ }
	post := func(b string) (int, string) {
		rr := call(t, s.handleCerts, http.MethodPost, "/api/certificates", b)
		return rr.Code, rr.Body.String()
	}
	for _, bad := range []string{`{`, `{"domains":["nas.lan"],"challenge":"http"}`, `{"domains":["box.example.org"],"challenge":"dns","provider":"desec"}`,
		`{"domains":["*.example.org"],"challenge":"dns","provider":"desec","token":"T","use":["h3"]}`} {
		if code, body := post(bad); code != 400 {
			t.Fatalf("%s: %d %s", bad, code, body)
		}
	}
	// a test certificate changes no service
	if code, body := post(`{"domains":["vpn.example.org"],"challenge":"dns","provider":"desec","token":"SECRET-T","use":["admin","h3","obfs"],"staging":true}`); code != 200 || !strings.Contains(body, `"notes":null`) {
		t.Fatalf("test: %d %s", code, body)
	}
	id := s.certs.List()[0].ID
	if v, _ := s.store.GetSetting("rw_h3_domain"); v != "" {
		t.Fatal("test certificate changed the HTTP/3 domain")
	}
	// the real one points HTTP/3 access and relay at its name
	code, body := post(`{"id":"` + id + `","domains":["vpn.example.org"],"challenge":"dns","provider":"desec","use":["admin","h3","obfs"]}`)
	if code != 200 || !strings.Contains(body, "rw_h3_domain=vpn.example.org") || !strings.Contains(body, "restart: obfs_domain") {
		t.Fatalf("real: %d %s", code, body)
	}
	if v, _ := s.store.GetSetting("rw_h3_domain"); v != "vpn.example.org" {
		t.Fatalf("rw_h3_domain %q", v)
	}
	rr := call(t, s.handleCerts, "GET", "/api/certificates", "")
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "SECRET-T") || !strings.Contains(rr.Body.String(), `"token_set":true`) {
		t.Fatalf("list: %d %s", rr.Code, rr.Body)
	}
	if raw, _ := s.store.GetSetting("secret:cert_dns_token:" + id); raw == "" || strings.Contains(raw, "SECRET-T") {
		t.Fatal("token not encrypted in the database")
	}
	if rr := call(t, s.handleCertRenew, http.MethodPost, "/api/certificates/renew", `{"id":"nope"}`); rr.Code != 400 {
		t.Fatalf("renew unknown: %d", rr.Code)
	}
	if rr := call(t, s.handleCerts, http.MethodDelete, "/api/certificates?id="+id, ""); rr.Code != 200 || len(s.certs.List()) != 0 {
		t.Fatalf("delete: %d %s", rr.Code, rr.Body)
	}
	if changes != 3 {
		t.Fatalf("live-apply ran %d times", changes)
	}
}

// Without a matching managed certificate the admin UI keeps serving its own.
func TestAdminTLSFallback(t *testing.T) {
	s := testAdmin(t)
	d := t.TempDir()
	s.certFile, s.keyFile = filepath.Join(d, "c.pem"), filepath.Join(d, "k.pem")
	s.certs = certs.New(s.store)
	cfg, err := s.getTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "box.example.org"}); c != nil || err != nil {
		t.Fatal("expected nil, nil: Go then uses the certificate from the files")
	}
}
