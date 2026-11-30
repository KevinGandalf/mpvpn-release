package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

const wgConf = "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.64.0.2/32\n\n[Peer]\nPublicKey = cHVi\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n"

func TestObfuscationUplinkAPI(t *testing.T) {
	s := testAdmin(t)
	id, err := s.store.CreateUplink(&store.UplinkRow{Name: "wg1", Weight: 100, Conf: wgConf, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// invalid URL refused, nothing stored
	if rr := call(t, s.handleObfuscationUplink, "PUT", "/api/obfuscation/uplink", `{"id":1,"url":"http://x","token":"t"}`); rr.Code != 400 {
		t.Fatalf("bad url: %d %s", rr.Code, rr.Body)
	}
	body := `{"id":` + itoa(id) + `,"url":"wss://relay.example/tunnel","token":"tok-123","mode":"always","sni":"cdn.example"}`
	if rr := call(t, s.handleObfuscationUplink, "PUT", "/api/obfuscation/uplink", body); rr.Code != 200 {
		t.Fatalf("set: %d %s", rr.Code, rr.Body)
	}
	u, _ := s.store.GetUplink(id)
	if !strings.Contains(u.Conf, "[Obfuscation]\nURL = wss://relay.example/tunnel\nToken = tok-123\nMode = always\nSNI = cdn.example\n") || !strings.Contains(u.Conf, "Endpoint = 1.2.3.4:51820") {
		t.Fatalf("conf:\n%s", u.Conf)
	}
	// change keeps the token when the field is empty, no duplicate section
	body = `{"id":` + itoa(id) + `,"url":"wss://relay.example/other","mode":"auto"}`
	if rr := call(t, s.handleObfuscationUplink, "PUT", "/api/obfuscation/uplink", body); rr.Code != 200 {
		t.Fatalf("change: %d %s", rr.Code, rr.Body)
	}
	u, _ = s.store.GetUplink(id)
	if strings.Count(u.Conf, "[Obfuscation]") != 1 || !strings.Contains(u.Conf, "Token = tok-123") || !strings.Contains(u.Conf, "/other") {
		t.Fatalf("change conf:\n%s", u.Conf)
	}
	// GET lists it without the token
	rr := call(t, s.handleObfuscation, "GET", "/api/obfuscation", "")
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "tok-123") || !strings.Contains(rr.Body.String(), `"has_token":true`) {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	// remove
	if rr := call(t, s.handleObfuscationUplink, "PUT", "/api/obfuscation/uplink", `{"id":`+itoa(id)+`,"remove":true}`); rr.Code != 200 {
		t.Fatalf("remove: %d", rr.Code)
	}
	u, _ = s.store.GetUplink(id)
	if strings.Contains(u.Conf, "Obfuscation") || !strings.Contains(u.Conf, "[Peer]") {
		t.Fatalf("after remove:\n%s", u.Conf)
	}
}

func TestObfuscationRelaySettings(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleObfuscation, "PUT", "/api/obfuscation", `{"obfs_enabled":"yes","obfs_mode":"tls"}`); rr.Code != 400 {
		t.Fatalf("relay without token: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleObfuscation, "PUT", "/api/obfuscation", `{"obfs_enabled":"yes","obfs_mode":"tls","obfs_listen":":443","token":"relay-token-1234567890"}`); rr.Code != 200 {
		t.Fatalf("relay: %d %s", rr.Code, rr.Body)
	}
	if v, _ := s.store.GetSetting("obfs_mode"); v != "tls" {
		t.Fatalf("mode %q", v)
	}
	if tok, _ := s.store.GetSecret("obfs_token"); tok != "relay-token-1234567890" {
		t.Fatalf("token %q", tok)
	}
	if raw, _ := s.store.GetSetting("secret:obfs_token"); strings.Contains(raw, "relay-token") {
		t.Fatal("token stored in clear text")
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestObfuscationClientSection(t *testing.T) {
	s := testAdmin(t)
	s.obfsBuiltIn = true
	s.obfsPin = func() string { return "ab12cd" }
	if rr := call(t, s.handleObfuscationClient, "GET", "/api/obfuscation/client?host=vps.example.com", ""); rr.Code != 400 {
		t.Fatalf("without token: %d %s", rr.Code, rr.Body)
	}
	_ = s.store.SetSecret(obfsTokenName, "relay-token-1234567890")
	_ = s.store.SetSetting("obfs_listen", ":8443")
	if rr := call(t, s.handleObfuscationClient, "GET", "/api/obfuscation/client", ""); rr.Code != 400 {
		t.Fatalf("without host: %d", rr.Code)
	}
	rr := call(t, s.handleObfuscationClient, "GET", "/api/obfuscation/client?host=vps.example.com", "")
	b := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(b, `URL = wss://vps.example.com:8443/tunnel`) || !strings.Contains(b, "Token = relay-token-1234567890") || !strings.Contains(b, "Pin = ab12cd") {
		t.Fatalf("section: %d %s", rr.Code, b)
	}
}
