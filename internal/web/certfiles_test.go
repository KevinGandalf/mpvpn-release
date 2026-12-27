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

func testClientPair(t *testing.T) (string, string) {
	t.Helper()
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "client"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "ca"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

func b64File(name, body string) certFile {
	return certFile{Name: name, Data: base64.StdEncoding.EncodeToString([]byte(body))}
}

func TestOpenVPNSeparateCertificateFiles(t *testing.T) {
	s := testAdmin(t)
	ca := testCAPEM(t)
	cert, key := testClientPair(t)
	certs := []certFile{b64File("client.key", key), b64File("client.crt", cert), b64File("ca.crt", ca)}
	prof := "client\nremote 87-1-de.cg-dialup.net 443\nproto udp\nauth-user-pass\nca ca.crt\ncert client.crt\nkey client.key\n"
	run := func(req importReq) importResult {
		t.Helper()
		b, _ := json.Marshal(req)
		rr := call(t, s.handleUplinkImport, http.MethodPost, "/api/uplinks/import", string(b))
		if rr.Code != 200 {
			t.Fatalf("%d %s", rr.Code, rr.Body)
		}
		var out struct{ Results []importResult }
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return out.Results[0]
	}
	files := []importFile{{Name: "openvpn.ovpn", Content: prof}}

	// without the files the preview names them, with server and login field
	r := run(importReq{Files: files, Type: "openvpn"})
	if strings.Join(r.Missing, " ") != "ca.crt client.crt client.key" || !strings.HasPrefix(r.Error, "needs the files") || !r.NeedsAuth || r.Uplink != "cg-dialup-87-1-de-udp" {
		t.Fatalf("missing files: %+v", r)
	}
	r = run(importReq{Files: files, Type: "openvpn", Certs: certs, Username: "u", Password: "p", Commit: true})
	if !r.Created || len(r.Certs) != 3 || len(r.Missing) != 0 {
		t.Fatalf("import: %+v", r)
	}
	u, _ := s.store.GetUplink(1)
	for _, want := range []string{ca, cert, key} {
		if !strings.Contains(u.Conf, want) {
			t.Fatalf("not inline:\n%s", u.Conf)
		}
	}
	if strings.Contains(maskConf(u.Conf), key) {
		t.Fatal("key not masked")
	}

	// existing uplink: new files replace the old ones, the login stays
	cert2, key2 := testClientPair(t)
	b, _ := json.Marshal(map[string]any{"certs": []certFile{b64File("client.crt", cert2), b64File("client.key", key2)}})
	if rr := call(t, s.handleUplinkByID, http.MethodPut, "/api/uplinks/1", string(b)); rr.Code != 200 {
		t.Fatalf("edit: %d %s", rr.Code, rr.Body)
	}
	got, _ := s.store.GetUplink(1)
	if !strings.Contains(got.Conf, key2) || !strings.Contains(got.Conf, cert2) || strings.Contains(got.Conf, key) || !strings.Contains(got.Conf, ca) || !strings.Contains(got.Conf, "u\np") || !got.Enabled || got.Name != u.Name {
		t.Fatalf("after edit: %+v", got)
	}
	// together with an edited (masked) profile
	masked := strings.Replace(maskConf(got.Conf), " 443", " 1194", 1)
	b, _ = json.Marshal(map[string]any{"conf": masked, "certs": []certFile{b64File("ca.crt", testCAPEM(t))}})
	if rr := call(t, s.handleUplinkByID, http.MethodPut, "/api/uplinks/1", string(b)); rr.Code != 200 {
		t.Fatalf("edit masked: %d %s", rr.Code, rr.Body)
	}
	if got, _ = s.store.GetUplink(1); !strings.Contains(got.Conf, key2) || strings.Contains(got.Conf, ca) || !strings.Contains(got.Conf, " 1194") {
		t.Fatalf("after masked edit:\n%s", got.Conf)
	}
	// a certificate without its key is refused and nothing changes
	b, _ = json.Marshal(map[string]any{"certs": []certFile{b64File("client.crt", cert)}})
	if rr := call(t, s.handleUplinkByID, http.MethodPut, "/api/uplinks/1", string(b)); rr.Code != 400 || !strings.Contains(rr.Body.String(), "belong together") {
		t.Fatalf("mismatch: %d %s", rr.Code, rr.Body)
	}

	// form: pasted profile plus files
	b, _ = json.Marshal(map[string]any{"name": "cg", "conf": prof + "<auth-user-pass>\nu\np\n</auth-user-pass>\n", "type": "openvpn", "weight": 1, "enabled": true, "certs": certs})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(b)); rr.Code != 200 {
		t.Fatalf("create: %d %s", rr.Code, rr.Body)
	}
	b, _ = json.Marshal(map[string]any{"name": "wg", "conf": testWGQuick, "weight": 1, "certs": certs})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(b)); rr.Code != 400 {
		t.Fatalf("WireGuard with certificates: %d", rr.Code)
	}
}
