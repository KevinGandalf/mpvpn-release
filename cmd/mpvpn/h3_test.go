package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

func TestH3OptionsCert(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tok, []byte("file-token\n"), 0o600)
	c := &config.Config{}
	c.RoadWarrior.Enabled, c.RoadWarrior.Endpoint = true, "home.example.org:51831"
	h := &c.RoadWarrior.HTTP3
	h.Enabled, h.Port = true, 8443
	o, on := h3Options(c, nil)
	if !on || o.Cert.SelfName != "home.example.org" || o.Cert.Challenge != "http" {
		t.Fatalf("self-signed on 8443: %+v", o.Cert)
	}
	h.Domain, h.ACME, h.DNSProvider, h.DNSTokenFile = "vpn.example.org", "dns", "desec", tok
	o, _ = h3Options(c, nil)
	if o.Cert.DNS.Token != "file-token" || o.Cert.DNS.Provider != "desec" || o.Cert.SelfName != "vpn.example.org" {
		t.Fatalf("dns: %+v", o.Cert)
	}
	k1 := h3Key(o)
	if strings.Contains(k1, "file-token") {
		t.Fatal("token in the restart key")
	}
	_ = os.WriteFile(tok, []byte("other"), 0o600)
	if o2, _ := h3Options(c, nil); h3Key(o2) == k1 {
		t.Fatal("a new token must restart the server")
	}

	// TCP 80 only for the HTTP-01 check
	var g stack.InputGuard
	guardRW(&g, c)
	if slices.Contains(g.InboundTCP, 80) {
		t.Fatal("port 80 opened for dns-01")
	}
	h.ACME = "http"
	g = stack.InputGuard{}
	guardRW(&g, c)
	if !slices.Contains(g.InboundTCP, 80) || !slices.Contains(g.InboundTCP, 8443) {
		t.Fatalf("http-01 ports: %v", g.InboundTCP)
	}
}

// A managed certificate replaces the access's own ACME, and TCP 80 is let in
// for its HTTP check.
func TestManagedCert(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMasterKey(make([]byte, 32))
	certMgr = certs.New(db)
	defer func() { certMgr = nil }()
	t.Setenv("MPVPN_STATE_DIR", t.TempDir())
	c := &config.Config{}
	c.RoadWarrior.Enabled, c.RoadWarrior.HTTP3.Enabled, c.RoadWarrior.HTTP3.Domain = true, true, "vpn.example.org"
	o, _ := h3Options(c, nil)
	k := h3Key(o)
	if o.Cert.Managed != nil {
		t.Fatal("managed without a certificate")
	}
	spec, err := parseCertSpec("domains=vpn.example.org use=h3")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certMgr.Save(spec, ""); err != nil {
		t.Fatal(err)
	}
	if o, _ = h3Options(c, nil); o.Cert.Managed == nil || h3Key(o) == k {
		t.Fatal("assigned certificate not used")
	}
	var g stack.InputGuard
	guardRW(&g, &config.Config{})
	if !slices.Contains(g.InboundTCP, 80) {
		t.Fatal("TCP 80 for the HTTP check")
	}
	if _, err := parseCertSpec("domain=x.example.org"); err == nil {
		t.Fatal("unknown key accepted")
	}
}
