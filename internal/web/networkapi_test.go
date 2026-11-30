package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

func callFrom(t *testing.T, h http.HandlerFunc, method, path, body, remote string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	h(rr, req)
	return rr
}

func TestVLANAPI(t *testing.T) {
	s := testAdmin(t)
	s.apply = newLiveApply()
	s.running = &config.Config{TUN: config.TUNConfig{Address: netip.MustParsePrefix("10.66.0.1/24")}}
	const lan = "192.0.2.1:5555"
	// a VLAN routed through an uplink that does not exist
	if rr := callFrom(t, s.handleVLANs, "PUT", "/api/vlans", `{"vlans":[{"id":10,"parent":"lo","address":"10.10.0.1/24","uplinks":["nope"]}]}`, lan); rr.Code != 400 || !strings.Contains(rr.Body.String(), "unknown uplink") {
		t.Fatalf("unknown uplink: %d %s", rr.Code, rr.Body)
	}
	if rr := callFrom(t, s.handleVLANs, "PUT", "/api/vlans", `{"vlans":[{"id":10,"parent":"lo","address":"10.66.0.9/24"}]}`, lan); rr.Code != 400 || !strings.Contains(rr.Body.String(), "tunnel") {
		t.Fatalf("overlap with tun: %d %s", rr.Code, rr.Body)
	}
	if rr := callFrom(t, s.handleVLANs, "PUT", "/api/vlans", `{"vlans":[{"id":10,"parent":"nosuch0","address":"10.10.0.1/24"}]}`, lan); rr.Code != 400 || !strings.Contains(rr.Body.String(), "does not exist") {
		t.Fatalf("missing parent: %d %s", rr.Code, rr.Body)
	}
	ok := `{"vlans":[{"id":10,"name":"IoT","parent":"lo","address":"10.10.0.1/24","uplinks":["direct"],"isolate":true,"dhcp":{"enabled":true,"range_start":"10.10.0.100","range_end":"10.10.0.150"}}]}`
	if rr := callFrom(t, s.handleVLANs, "PUT", "/api/vlans", ok, lan); rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	if v, _ := s.store.GetSetting("vlans"); !strings.Contains(v, `"isolate":true`) || !strings.Contains(v, `"range_end":"10.10.0.150"`) {
		t.Fatalf("stored: %s", v)
	}
	// admin VLAN while connected from the LAN: refused (lock-out)
	adm := `{"vlans":[{"id":20,"parent":"lo","address":"10.20.0.1/24","admin":true}]}`
	if rr := callFrom(t, s.handleVLANs, "PUT", "/api/vlans", adm, lan); rr.Code != 400 || !strings.Contains(rr.Body.String(), "lock you out") {
		t.Fatalf("lock-out: %d %s", rr.Code, rr.Body)
	}
	// … from inside that VLAN it is fine, with a rollback window
	rr := callFrom(t, s.handleVLANs, "PUT", "/api/vlans?confirm=60", adm, "10.20.0.7:4444")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "rollback_token") {
		t.Fatalf("admin VLAN from inside: %d %s", rr.Code, rr.Body)
	}
	if rr := callFrom(t, s.handleVLANs, "GET", "/api/vlans", "", "10.20.0.7:4444"); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"your_vlan":20`) {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	// the generic settings endpoint does not take vlans (no lock-out check there)
	if rr := call(t, s.handleSettings, "PUT", "/api/settings", `{"vlans":"[]"}`); rr.Code != 400 {
		t.Fatalf("vlans via settings: %d", rr.Code)
	}
	if rr := call(t, s.handleVLANs, "PUT", "/api/vlans", `{"vlans":[{"id":10,"address":"10.10.0.1/24","bogus":1}]}`); rr.Code != 400 {
		t.Fatalf("unknown field: %d", rr.Code)
	}
	// client discovery switches
	if rr := call(t, s.handleNetworkSettings, "PUT", "/api/network/settings", `{"clients_log":"no"}`); rr.Code != 200 {
		t.Fatalf("clients_log: %d %s", rr.Code, rr.Body)
	}
	if v, _ := s.store.GetSetting("clients_log"); v != "no" {
		t.Fatalf("clients_log stored %q", v)
	}
	if rr := call(t, s.handleNetworkSettings, "PUT", "/api/network/settings", `{"no_log":"yes"}`); rr.Code != 400 {
		t.Fatalf("other keys: %d", rr.Code)
	}
	if rr := call(t, s.handleNetwork, "GET", "/api/network", ""); rr.Code != 404 {
		t.Fatalf("without runtime: %d", rr.Code)
	}
}
