package web

import (
	"errors"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
)

type fakeTailnet struct{ loggedOut bool }

func (f *fakeTailnet) Status() (tailnet.Status, bool) {
	return tailnet.Status{Running: true, BackendState: "Running", IPs: []string{"100.64.0.7"}}, true
}
func (f *fakeTailnet) Err() string { return "" }
func (f *fakeTailnet) Logout() error {
	if f.loggedOut {
		return errors.New("already")
	}
	f.loggedOut = true
	return nil
}

func TestTailscaleAPI(t *testing.T) {
	s := testAdmin(t)
	ft := &fakeTailnet{}
	s.tailnet = ft
	// no capture mode: the exit node would send the tailnet out in clear
	if rr := call(t, s.handleTailscale, "PUT", "/api/tailscale", `{"tailscale":"yes"}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "capture") {
		t.Fatalf("without capture: %d %s", rr.Code, rr.Body)
	}
	s.running = &config.Config{TUN: config.TUNConfig{CaptureDefault: true}}
	if rr := call(t, s.handleTailscale, "PUT", "/api/tailscale", `{"tailscale":"yes","tailscale_routes":"0.0.0.0/0"}`); rr.Code != 400 {
		t.Fatalf("default route as subnet route: %d", rr.Code)
	}
	if rr := call(t, s.handleTailscale, "PUT", "/api/tailscale", `{"tailscale":"yes","tailscale_server":"https://hs.example.org","tailscale_routes":"192.168.178.0/24"}`); rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleTailscaleKey, "POST", "/api/tailscale/key", `{"key":"bad key!"}`); rr.Code != 400 {
		t.Fatalf("bad key: %d", rr.Code)
	}
	if rr := call(t, s.handleTailscaleKey, "POST", "/api/tailscale/key", `{"key":"hskey-auth-abc123"}`); rr.Code != 200 {
		t.Fatalf("key: %d %s", rr.Code, rr.Body)
	}
	rr := call(t, s.handleTailscale, "GET", "/api/tailscale", "")
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, `"tailscale_server":"https://hs.example.org"`) || !strings.Contains(body, `"key_set":true`) || !strings.Contains(body, "100.64.0.7") {
		t.Fatalf("get: %d %s", rr.Code, body)
	}
	if strings.Contains(body, "hskey-auth-abc123") {
		t.Fatal("key in the GET answer")
	}
	if k, _ := s.store.GetSecret(TailscaleKeySecret); k != "hskey-auth-abc123" {
		t.Fatal("key not stored")
	}
	if rr := call(t, s.handleTailscaleLogout, "POST", "/api/tailscale/logout", ""); rr.Code != 200 || !ft.loggedOut {
		t.Fatalf("logout: %d", rr.Code)
	}
}

func TestTailscaleUplinkMask(t *testing.T) {
	conf := "[Tailscale]\nLoginServer = https://hs\nAuthKey = hskey-auth-secret\nExitNode = exit-fra\n"
	m := maskConf(conf)
	if strings.Contains(m, "hskey-auth-secret") || !strings.Contains(m, "exit-fra") {
		t.Fatal(m)
	}
	if unmaskConf(m, conf) != conf {
		t.Fatal(unmaskConf(m, conf))
	}
	if uplinkType(conf) != "tailscale" || typeLabel("tailscale") != "Tailscale" {
		t.Fatal(uplinkType(conf))
	}
}
