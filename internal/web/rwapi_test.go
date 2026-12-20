package web

import (
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
)

func TestRoadWarriorAPI(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleRW, "GET", "/api/roadwarrior", ""); rr.Code != 503 {
		t.Fatalf("without server: %d", rr.Code)
	}
	s.rw = mgmtwg.NewOn(mgmtwg.RWInterface) // not started (no TUN in this test)
	s.mgmt = mgmtwg.New()
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg_mtu":"900"}`); rr.Code != 400 {
		t.Fatalf("bad MTU: %d", rr.Code)
	}
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg_address":"8.8.8.1/24"}`); rr.Code != 400 {
		t.Fatalf("public network accepted: %d", rr.Code)
	}
	if rr := call(t, s.handleMgmt, "PUT", "/api/mgmtwg", `{"mgmt_wg":"yes"}`); rr.Code != 200 {
		t.Fatalf("mgmt on: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg":"yes","rw_wg_address":"10.255.77.5/24"}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "overlaps") {
		t.Fatalf("overlap: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg":"yes","rw_wg_port":"51830"}`); rr.Code != 400 {
		t.Fatalf("same port: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg":"yes","rw_wg_endpoint":"home.example.org","rw_wg_dns":"9.9.9.9"}`); rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	rr := call(t, s.handleRWDevices, "POST", "/api/roadwarrior/devices", `{"name":"iPhone"}`)
	body := rr.Body.String()
	for _, want := range []string{"AllowedIPs = 0.0.0.0/0, ::/0", "PresharedKey = ", "MTU = 1280", "DNS = 9.9.9.9", "home.example.org:51831", "data:image/png;base64,"} {
		if rr.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("add lacks %q: %d %s", want, rr.Code, body)
		}
	}
	psk := mgmtwg.RWPeers(s.store)[0].PSK
	rr = call(t, s.handleRW, "GET", "/api/roadwarrior", "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "iPhone") || strings.Contains(rr.Body.String(), psk) {
		t.Fatalf("get (PSK must not appear): %d %s", rr.Code, rr.Body)
	}
	// DNS back to the box
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg_dns":"box"}`); rr.Code != 200 {
		t.Fatalf("dns box: %d %s", rr.Code, rr.Body)
	}
	if set, _ := s.rwSettings(); set["rw_wg_dns"] != "" {
		t.Fatalf("dns not reset: %q", set["rw_wg_dns"])
	}
	if rr := call(t, s.handleRWDevices, "DELETE", "/api/roadwarrior/devices?name=iPhone", ""); rr.Code != 200 || len(mgmtwg.RWPeers(s.store)) != 0 {
		t.Fatalf("delete: %d %s", rr.Code, rr.Body)
	}
}
