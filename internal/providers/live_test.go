package providers

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"testing"
	"time"
)

// TestLivePublic lists the real server catalogues (no login needed):
// MPVPN_PROVIDER_LIVE=1 go test -run TestLivePublic ./internal/providers/
func TestLivePublic(t *testing.T) {
	if os.Getenv("MPVPN_PROVIDER_LIVE") == "" {
		t.Skip("MPVPN_PROVIDER_LIVE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, id := range []string{"nordvpn", "pia", "mullvad", "ivpn", "azirevpn", "surfshark", "airvpn"} {
		p := All[id]
		locs, err := p.Locations(ctx)
		if err != nil || len(locs) < 10 {
			t.Fatalf("%s locations: %v (%d)", id, err, len(locs))
		}
		var de Location
		for _, l := range locs {
			if l.Code == "DE" {
				de = l
			}
		}
		if len(de.Cities) == 0 {
			t.Fatalf("%s: no German cities", id)
		}
		ss, err := p.Servers(ctx, "DE", de.Cities[0].ID, p.Protocols()[0], 5)
		if err != nil || len(ss) == 0 || ss[0].IP == "" {
			t.Fatalf("%s servers: %v %+v", id, err, ss)
		}
		t.Logf("%s: %d countries, DE cities %d, %s: %s %s load %d", id, len(locs), len(de.Cities), de.Cities[0].Name, ss[0].Host, ss[0].IP, ss[0].Load)
	}
}

// TestLivePIATLS: the embedded CA verifies a real PIA WireGuard server
// (addKey without a token – the TLS handshake is what is tested).
func TestLivePIATLS(t *testing.T) {
	if os.Getenv("MPVPN_PROVIDER_LIVE") == "" {
		t.Skip("MPVPN_PROVIDER_LIVE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p := All["pia"].(*pia)
	ss, err := p.Servers(ctx, "DE", "de_berlin", ProtoWireGuard, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Config(ctx, Account{"username": "x", "password": "y"}, ss[0], "")
	if err == nil || !errors.Is(err, ErrAuth) {
		t.Logf("login with a dummy account: %v", err)
	}
	// TLS on its own, without a token
	c := httpClient(func(tr *http.Transport) {
		tr.TLSClientConfig = &tls.Config{RootCAs: piaRoots(), ServerName: ss[0].Host, MinVersion: tls.VersionTLS12}
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(ss[0].IP, piaAddKeyPort)+"/addKey?pt=x&pubkey=x", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("TLS to %s (%s): %v", ss[0].Host, ss[0].IP, err)
	}
	resp.Body.Close()
	t.Logf("TLS to %s %s verified with the embedded PIA CA, HTTP %d", ss[0].Host, ss[0].IP, resp.StatusCode)
}

// TestLiveProfiles: the real OpenVPN profiles (NordVPN download, Surfshark
// ZIP) parse with MPVPN's OpenVPN client, and the key APIs of Mullvad,
// IVPN and AzireVPN reject a made-up account the way the code expects.
func TestLiveProfiles(t *testing.T) {
	if os.Getenv("MPVPN_PROVIDER_LIVE") == "" {
		t.Skip("MPVPN_PROVIDER_LIVE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	n := All["nordvpn"].(*nord)
	for _, proto := range []string{ProtoOpenVPNUDP, ProtoOpenVPNTCP} {
		ss, err := n.Servers(ctx, "DE", "", proto, 1)
		if err != nil {
			t.Fatal(err)
		}
		kind := strings.TrimPrefix(proto, "openvpn_")
		prof, err := fetchText(ctx, NordOVPN+"/ovpn_"+kind+"/servers/"+ss[0].Host+"."+kind+".ovpn")
		if err != nil {
			t.Fatalf("NordVPN %s profile: %v", ss[0].Host, err)
		}
		if _, err := openvpn.Parse(withCredentials(prof, "u", "p")); err != nil {
			t.Fatalf("NordVPN %s: %v", ss[0].Host, err)
		}
		t.Logf("NordVPN %s %s: profile ok", proto, ss[0].Host)
	}
	s := All["surfshark"].(*surfshark)
	ps, err := s.profiles(ctx)
	if err != nil || len(ps) < 100 {
		t.Fatalf("Surfshark ZIP: %v (%d)", err, len(ps))
	}
	bad := 0
	for name, p := range ps {
		if _, err := openvpn.Parse(withCredentials(p, "u", "p")); err != nil {
			bad++
			t.Errorf("Surfshark %s: %v", name, err)
		}
	}
	t.Logf("Surfshark: %d OpenVPN profiles, %d not usable", len(ps), bad)
	for id, a := range map[string]Account{"mullvad": {"account": "1234567890123456"}, "ivpn": {"account": "i-AAAA-BBBB-CCCC"}, "azirevpn": {"username": "mpvpn-test-nobody", "password": "x"}} {
		_, err := All[id].CheckAccount(ctx, a)
		if err == nil {
			t.Fatalf("%s accepted a made-up account", id)
		}
		t.Logf("%s, made-up account: %v", id, err)
	}
}
