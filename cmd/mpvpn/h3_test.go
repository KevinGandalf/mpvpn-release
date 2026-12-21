package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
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
