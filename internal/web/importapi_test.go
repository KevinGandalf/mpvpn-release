package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testCAPEM(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestImportWireGuardAndOpenVPN(t *testing.T) {
	s := testAdmin(t)
	ovpn := "client\ndev tun\nproto udp\nremote de-ber.prod.surfshark.com 1194\nauth-user-pass\ncipher AES-256-CBC\n<ca>\n" + testCAPEM(t) + "</ca>\n"
	files := []importFile{
		{Name: "mullvad-de-fra-wg-001.conf", Content: testWGQuick},
		{Name: "de-ber.prod.surfshark.comsurfshark_openvpn_udp.ovpn", Content: ovpn},
		{Name: "notes.txt", Content: "hello"},
	}
	call1 := func(req importReq) []importResult {
		b, _ := json.Marshal(req)
		rr := call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b))
		if rr.Code != 200 {
			t.Fatalf("%d %s", rr.Code, rr.Body)
		}
		var out struct{ Results []importResult }
		json.Unmarshal(rr.Body.Bytes(), &out)
		return out.Results
	}
	// preview without credentials: OpenVPN asks for them, nothing stored
	r := call1(importReq{Files: files})
	if r[0].Type != "wireguard" || r[0].Uplink != "mullvad-de-fra-wg-001" || r[0].LocalIP != "10.250.0.2" || r[0].Error != "" {
		t.Fatalf("wg: %+v", r[0])
	}
	if r[1].Type != "openvpn" || !r[1].NeedsAuth || r[1].Uplink != "surfshark-de-ber-udp" || !strings.Contains(r[1].Server, "de-ber.prod.surfshark.com") || r[1].Error == "" {
		t.Fatalf("ovpn: %+v", r[1])
	}
	if r[2].Error == "" {
		t.Fatalf("txt accepted: %+v", r[2])
	}
	if ups, _ := s.store.ListUplinks(); len(ups) != 0 {
		t.Fatal("preview stored uplinks")
	}
	// commit with credentials
	r = call1(importReq{Files: files, Username: "alice", Password: "pw 1", Commit: true})
	if !r[0].Created || !r[1].Created || r[2].Created {
		t.Fatalf("commit: %+v", r)
	}
	ups, _ := s.store.ListUplinks()
	if len(ups) != 2 {
		t.Fatalf("stored %d", len(ups))
	}
	for _, u := range ups {
		if u.Name == "surfshark-de-ber-udp" && (!strings.Contains(u.Conf, "<auth-user-pass>\nalice\npw 1\n</auth-user-pass>") || u.LocalIP != "") {
			t.Fatalf("ovpn stored without credentials: %q", u.Conf)
		}
	}
	// a second import of the same files gets new names instead of clashing
	r = call1(importReq{Files: files[:1], Commit: true})
	if !r[0].Created || r[0].Uplink != "mullvad-de-fra-wg-001-2" {
		t.Fatalf("dedup: %+v", r[0])
	}
	// a name chosen in the preview that exists is refused
	files[0].Uplink = "mullvad-de-fra-wg-001"
	if r = call1(importReq{Files: files[:1], Commit: true}); r[0].Created || !strings.Contains(r[0].Error, "exists") {
		t.Fatalf("clash: %+v", r[0])
	}
}

func TestPQFlag(t *testing.T) {
	s := testAdmin(t)
	body, _ := json.Marshal(map[string]any{"name": "wg-pq", "conf": testWGQuick, "weight": 1, "pq": true})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(body)); rr.Code != 200 {
		t.Fatalf("WireGuard with pq (Mullvad ephemeral peer): %d %s", rr.Code, rr.Body)
	}
	ovpn := "client\nremote vpn.example.net 1194\nauth-user-pass\n<ca>\n" + testCAPEM(t) + "</ca>\n<auth-user-pass>\nu\np\n</auth-user-pass>\n"
	body, _ = json.Marshal(map[string]any{"name": "ov-pq", "conf": ovpn, "weight": 1, "pq": true, "enabled": true})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(body)); rr.Code != 200 {
		t.Fatalf("OpenVPN with pq: %d %s", rr.Code, rr.Body)
	}
	ups, _ := s.store.ListUplinks()
	if len(ups) != 2 || !ups[0].PQ || !ups[1].PQ {
		t.Fatalf("stored: %+v", ups)
	}
	if rr := call(t, s.handleUplinkByID, http.MethodPut, "/api/uplinks/2", `{"pq":false}`); rr.Code != 200 {
		t.Fatalf("switch off: %d %s", rr.Code, rr.Body)
	}
	if u, _ := s.store.GetUplink(2); u.PQ {
		t.Fatal("pq still on")
	}
	rr := call(t, s.handleUplinks, http.MethodGet, "/api/uplinks", "")
	if !strings.Contains(rr.Body.String(), `"type":"openvpn"`) {
		t.Fatalf("type missing: %s", rr.Body)
	}
}

func TestImportIKEv2WithCertificate(t *testing.T) {
	s := testAdmin(t)
	prof := "[IKEv2]\nServer = de-fra.prod.surfshark.com\nRemoteID = de-fra.prod.surfshark.com\nUsername = u\nPassword = p\n"
	caPEM := testCAPEM(t)
	blk, _ := pem.Decode([]byte(caPEM))
	run := func(req importReq) *importResult {
		b, _ := json.Marshal(req)
		rr := call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b))
		if rr.Code != 200 {
			t.Fatalf("%d %s", rr.Code, rr.Body)
		}
		var out struct{ Results []importResult }
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return &out.Results[0]
	}
	if r := run(importReq{Files: []importFile{{Name: "ss.ikev2", Content: prof}}}); r.Type != "ipsec" || r.CA != "system" || r.Error != "" {
		t.Fatalf("without certificate: %+v", r)
	}
	// DER file (as the browser sends it: base64 of the bytes) → stored inline
	r := run(importReq{Files: []importFile{{Name: "ss.ikev2", Content: prof, Uplink: "ss-fra"}}, CA: base64.StdEncoding.EncodeToString(blk.Bytes), CAName: "surfshark_ikev2.crt", Commit: true})
	if r.CA != "file" || !r.Created {
		t.Fatalf("with DER: %+v", r)
	}
	ups, _ := s.store.ListUplinks()
	found := false
	for _, u := range ups {
		if u.Name == "ss-fra" {
			found = strings.Contains(u.Conf, "BEGIN CERTIFICATE") && !strings.Contains(u.Conf, "CA = system")
		}
	}
	if !found {
		t.Fatalf("stored without the certificate: %+v", ups)
	}
	if r := run(importReq{Files: []importFile{{Name: "x.ikev2", Content: prof}}, CA: base64.StdEncoding.EncodeToString([]byte(caPEM))}); r.CA != "file" || r.Error != "" {
		t.Fatalf("with PEM: %+v", r)
	}
	b, _ := json.Marshal(importReq{Files: []importFile{{Name: "x.ikev2", Content: prof}}, CA: base64.StdEncoding.EncodeToString([]byte("junk"))})
	if rr := call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b)); rr.Code != 400 {
		t.Fatalf("junk certificate: %d", rr.Code)
	}
}

// A file copied from iPad notes (U+2028 line breaks) is repaired and stored
// clean; a file with an empty PrivateKey is refused with a check hint.
func TestImportPastedFromPhone(t *testing.T) {
	s := testAdmin(t)
	call1 := func(req importReq) []importResult {
		b, _ := json.Marshal(req)
		rr := call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b))
		if rr.Code != 200 {
			t.Fatalf("%d %s", rr.Code, rr.Body)
		}
		var out struct{ Results []importResult }
		json.Unmarshal(rr.Body.Bytes(), &out)
		return out.Results
	}
	phone := strings.ReplaceAll(strings.TrimSpace(testWGQuick), "\n", " ")
	r := call1(importReq{Files: []importFile{{Name: "ipad.conf", Content: phone}}, Commit: true})
	if !r[0].Created || r[0].LocalIP != "10.250.0.2" || r[0].Check == nil || r[0].Check.Issues[0].Level != "fixed" {
		t.Fatalf("%+v", r[0])
	}
	ups, _ := s.store.ListUplinks()
	if len(ups) != 1 || strings.ContainsRune(ups[0].Conf, ' ') {
		t.Fatalf("stored %+v", ups)
	}
	bad := strings.Replace(testWGQuick, "PrivateKey = ", "PrivateKey = \n#", 1)
	r = call1(importReq{Files: []importFile{{Name: "shared.conf", Content: bad}}})
	if r[0].Error == "" || !strings.Contains(r[0].Error, "PrivateKey") || r[0].Check == nil || r[0].Check.OK {
		t.Fatalf("%+v", r[0])
	}
}
