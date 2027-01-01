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

type fakeH3 struct{}

func (fakeH3) Status() map[string]any { return map[string]any{"running": true, "fingerprint": "ab12"} }
func (fakeH3) Fingerprint() string    { return "ab12" }

func TestRoadWarriorHTTP3API(t *testing.T) {
	s := testAdmin(t)
	s.rw = mgmtwg.NewOn(mgmtwg.RWInterface)
	s.h3 = fakeH3{}
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_h3_masquerade":"ftp://x"}`); rr.Code != 400 {
		t.Fatalf("bad masquerade: %d", rr.Code)
	}
	if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_wg":"yes","rw_wg_endpoint":"home.example.org:51831","rw_h3":"yes","rw_h3_domain":"none","rw_h3_masquerade":"https://www.example.org"}`); rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	rr := call(t, s.handleRWDevices, "POST", "/api/roadwarrior/devices", `{"name":"Pixel"}`)
	body := rr.Body.String()
	for _, want := range []string{`"h3_link":"hysteria2://`, "@home.example.org:443/?insecure=1\\u0026pinSHA256=ab12#Pixel", `"h3_qr":"data:image/png`} {
		if rr.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("device lacks %q: %s", want, body)
		}
	}
	old := mgmtwg.RWH3Hashes(s.store)["Pixel"]
	rr = call(t, s.handleRWH3Link, "POST", "/api/roadwarrior/h3link", `{"name":"Pixel"}`)
	if rr.Code != 200 || mgmtwg.RWH3Hashes(s.store)["Pixel"] == old {
		t.Fatalf("new link: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleRWH3Link, "POST", "/api/roadwarrior/h3link", `{"name":"nobody"}`); rr.Code != 404 {
		t.Fatalf("unknown device: %d", rr.Code)
	}
	// with a domain: real certificate, no pin
	call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_h3_domain":"vpn.example.org"}`)
	rr = call(t, s.handleRWH3Link, "POST", "/api/roadwarrior/h3link", `{"name":"Pixel"}`)
	if !strings.Contains(rr.Body.String(), "@vpn.example.org:443/?sni=vpn.example.org#Pixel") || strings.Contains(rr.Body.String(), "pinSHA256") {
		t.Fatalf("domain link: %s", rr.Body)
	}
	rr = call(t, s.handleRW, "GET", "/api/roadwarrior", "")
	if !strings.Contains(rr.Body.String(), `"with_password":["Pixel"]`) || !strings.Contains(rr.Body.String(), `"rw_h3_masquerade":"https://www.example.org"`) {
		t.Fatalf("get: %s", rr.Body)
	}
}

func TestRoadWarriorCertSettings(t *testing.T) {
	s := twoFAAdmin(t)
	s.rw = mgmtwg.NewOn(mgmtwg.RWInterface)
	s.h3 = fakeH3{}
	for _, bad := range []string{`{"rw_h3_acme":"ftp"}`, `{"rw_h3_dns":"route53"}`, `{"rw_h3_error_page":"err.html"}`, `{"rw_h3_email":"nope"}`, `{"rw_h3_dns_token":"a b"}`} {
		if rr := call(t, s.handleRW, "PUT", "/api/roadwarrior", bad); rr.Code != 400 {
			t.Fatalf("%s: %d", bad, rr.Code)
		}
	}
	if raw, _ := s.store.GetSecret(rwH3TokenName); raw != "" {
		t.Fatal("token stored by a rejected request")
	}
	rr := callPw(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_h3_acme":"dns","rw_h3_dns":"desec","rw_h3_dns_token":"tok-12345","rw_h3_email":"me@example.org","rw_h3_error_page":"/etc/mpvpn/err.html","rw_h3_server":"-"}`, adminPw)
	if rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	if tok, _ := s.store.GetSecret(rwH3TokenName); tok != "tok-12345" {
		t.Fatalf("token: %q", tok)
	}
	if raw, _ := s.store.GetSetting("secret:" + rwH3TokenName); strings.Contains(raw, "tok-12345") {
		t.Fatal("token stored in clear")
	}
	body := call(t, s.handleRW, "GET", "/api/roadwarrior", "").Body.String()
	for _, want := range []string{`"rw_h3_acme":"dns"`, `"rw_h3_dns":"desec"`, `"rw_h3_dns_token":"set"`, `"rw_h3_server":"-"`, `"rw_h3_error_page":"/etc/mpvpn/err.html"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("get lacks %s: %s", want, body)
		}
	}
	if strings.Contains(body, "tok-12345") {
		t.Fatal("token sent to the browser")
	}
	// empty keeps, none deletes
	call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_h3_dns_token":""}`)
	if tok, _ := s.store.GetSecret(rwH3TokenName); tok != "tok-12345" {
		t.Fatal("empty token field deleted the token")
	}
	call(t, s.handleRW, "PUT", "/api/roadwarrior", `{"rw_h3_dns_token":"none"}`)
	if tok, _ := s.store.GetSecret(rwH3TokenName); tok != "" {
		t.Fatal("none did not delete the token")
	}
}
