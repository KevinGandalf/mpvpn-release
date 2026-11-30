package web

import (
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
)

func TestMgmtAPI(t *testing.T) {
	s := testAdmin(t)
	s.mgmt = mgmtwg.New() // not started (no TUN in this test): no handshakes
	if rr := call(t, s.handleMgmt, "PUT", "/api/mgmtwg", `{"mgmt_wg":"yes","mgmt_wg_lan":"no"}`); rr.Code != 400 {
		t.Fatalf("lock without devices: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleMgmtDevices, "POST", "/api/mgmtwg/devices", `{"name":"bad/name"}`); rr.Code != 400 {
		t.Fatalf("bad name: %d", rr.Code)
	}
	rr := call(t, s.handleMgmtDevices, "POST", "/api/mgmtwg/devices", `{"name":"MacBook"}`)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "AllowedIPs = 10.255.77.0/24") || !strings.Contains(rr.Body.String(), "data:image/png;base64,") {
		t.Fatalf("add: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleMgmt, "PUT", "/api/mgmtwg", `{"mgmt_wg":"yes","mgmt_wg_lan":"no"}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "handshake") {
		t.Fatalf("lock without a handshake: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleMgmt, "PUT", "/api/mgmtwg", `{"mgmt_wg":"yes","mgmt_wg_port":"51999","mgmt_wg_endpoint":"home.example.org"}`); rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleMgmt, "GET", "/api/mgmtwg", ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"mgmt_wg_port":"51999"`) || !strings.Contains(rr.Body.String(), "MacBook") {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleSettings, "PUT", "/api/settings", `{"mgmt_wg_lan":"no"}`); rr.Code != 400 {
		t.Fatalf("lock via generic settings: %d", rr.Code)
	}
	if rr := call(t, s.handleMgmtDevices, "DELETE", "/api/mgmtwg/devices?name=MacBook", ""); rr.Code != 200 {
		t.Fatalf("delete: %d %s", rr.Code, rr.Body)
	}
}
