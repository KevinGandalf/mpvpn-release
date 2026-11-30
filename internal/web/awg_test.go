package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const testAWG = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.8.1.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 20\nH1 = 100-200\nH2 = 300\nH3 = 400\nH4 = 500\nI1 = <b 0xc0ffee><r 16>\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"

// The Verbindung form sends the type of its section: the conf must match.
func TestUplinkTypeFromForm(t *testing.T) {
	s := testAdmin(t)
	post := func(name, typ, conf string) (int, string) {
		b, _ := json.Marshal(map[string]any{"name": name, "type": typ, "conf": conf, "weight": 100, "enabled": true})
		rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(b))
		return rr.Code, rr.Body.String()
	}
	if c, b := post("awg-fra", "amneziawg", testAWG); c != 200 {
		t.Fatalf("AmneziaWG: %d %s", c, b)
	}
	if c, b := post("wg-as-awg", "amneziawg", testWGQuick); c != 400 || !strings.Contains(b, "WireGuard configuration") {
		t.Fatalf("WireGuard in the AmneziaWG section: %d %s", c, b)
	}
	if c, b := post("awg-as-wg", "wireguard", testAWG); c != 400 || !strings.Contains(b, "AmneziaWG section") {
		t.Fatalf("AmneziaWG in the WireGuard section: %d %s", c, b)
	}
	if c, _ := post("plain", "", testWGQuick); c != 200 {
		t.Fatal("without type (API, scripts) anything goes as before")
	}
	bad := strings.Replace(testAWG, "Jmax = 70", "Jmax = 10", 1)
	if c, b := post("awg-bad", "amneziawg", bad); c != 400 || !strings.Contains(b, "Jmin") {
		t.Fatalf("Jmin > Jmax: %d %s", c, b)
	}
	if c, b := post("awg-bad2", "amneziawg", strings.Replace(testAWG, "H1 = 100-200", "H1 = 200-100", 1)); c != 400 || !strings.Contains(b, "H1") {
		t.Fatalf("H1 range backwards: %d %s", c, b)
	}
	rr := call(t, s.handleUplinks, http.MethodGet, "/api/uplinks", "")
	var ups []struct{ Name, Type string }
	_ = json.Unmarshal(rr.Body.Bytes(), &ups)
	types := map[string]string{}
	for _, u := range ups {
		types[u.Name] = u.Type
	}
	if types["awg-fra"] != "amneziawg" || types["plain"] != "wireguard" {
		t.Fatalf("types in the list: %v", types)
	}
}

func TestImportAmneziaWG(t *testing.T) {
	s := testAdmin(t)
	b, _ := json.Marshal(importReq{Files: []importFile{{Name: "amnezia_for_awg.conf", Content: testAWG + "J1 = <b 0x01>\n"}}})
	// J1 sits after [Peer] here: only [Interface] keys count – no warning
	rr := call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b))
	var out struct{ Results []importResult }
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if rr.Code != 200 || len(out.Results) != 1 || out.Results[0].Type != "amneziawg" || out.Results[0].Error != "" || out.Results[0].Server != "192.0.2.1:51820" {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	conf := strings.Replace(testAWG, "Jc = 4", "Jc = 4\nItime = 60", 1)
	b, _ = json.Marshal(importReq{Files: []importFile{{Name: "x.conf", Content: conf}}})
	rr = call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b))
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Results[0].Warnings) != 1 || out.Results[0].Warnings[0] != "itime" {
		t.Fatalf("AWG 1.5 key not reported: %+v", out.Results[0])
	}
}

func TestTransportSectionChecked(t *testing.T) {
	s := testAdmin(t)
	bad := testWGQuick + "[Transport]\nOrder = udp, socks5\n"
	b, _ := json.Marshal(map[string]any{"name": "tr-bad", "conf": bad, "weight": 100, "enabled": true})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(b)); rr.Code != 400 || !strings.Contains(rr.Body.String(), "socks5 needs") {
		t.Fatalf("broken [Transport] stored: %d %s", rr.Code, rr.Body)
	}
	good := testWGQuick + "[Transport]\nSOCKS5 = socks5://10.64.0.1:1080\n"
	b, _ = json.Marshal(map[string]any{"name": "tr-ok", "conf": good, "weight": 100, "enabled": true})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(b)); rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
}
