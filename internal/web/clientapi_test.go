package web

import (
	"errors"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
)

func TestClientPackagesAPI(t *testing.T) {
	s := testAdmin(t)
	oldS, oldOne, oldI := clientStates, clientState, clientInstall
	defer func() { clientStates, clientState, clientInstall = oldS, oldOne, oldI }()
	started := ""
	clientStates = func() []fremd.PackageState {
		return []fremd.PackageState{{Preset: "adguard", Name: "AdGuard VPN CLI", Version: "1.9.3", Supported: true}}
	}
	clientState = func(p string) fremd.PackageState {
		return fremd.PackageState{Preset: p, Name: "AdGuard VPN CLI", Version: "1.9.3", Busy: started == p, Step: "download"}
	}
	clientInstall = func(p string) error {
		if p != "adguard" {
			return errors.New("no installer for " + p)
		}
		started = p
		return nil
	}
	if rr := call(t, s.handleClientPackages, "GET", "/api/clients/packages", ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"version":"1.9.3"`) {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleClientPackages, "POST", "/api/clients/packages", `{"preset":"expressvpn"}`); rr.Code != 400 {
		t.Fatalf("unknown preset: %d", rr.Code)
	}
	if rr := call(t, s.handleClientPackages, "POST", "/api/clients/packages", `{"preset":"adguard"}`); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"busy":true`) {
		t.Fatalf("install: %d %s", rr.Code, rr.Body)
	}
	if started != "adguard" {
		t.Fatal("install not started")
	}
	if rr := call(t, s.handleClientPackages, "DELETE", "/api/clients/packages", ""); rr.Code != 405 {
		t.Fatalf("delete: %d", rr.Code)
	}
}

func TestClientLoginAPI(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleClientLogin, "POST", "/api/clients/login", `{"uplink":"nope"}`); rr.Code != 404 {
		t.Fatalf("unknown uplink: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleClientLogin, "GET", "/api/clients/login?uplink=nope", ""); rr.Code != 404 {
		t.Fatalf("unknown uplink (get): %d", rr.Code)
	}
}
