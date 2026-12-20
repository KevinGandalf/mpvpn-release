package ikev2conf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) (der []byte, pemText string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseAdGuardStyle(t *testing.T) {
	_, ca := testCA(t)
	conf := "# AdGuard Frankfurt\n[IKEv2]\nServer = 169.150.209.168\nRemoteID = dtpt-de-fra-16-x.adguard.io\n" +
		"Username = user1\nPassword = pass1\nMTU = 1400\nCiphers = aes256gcm, aes256cbc-sha256\nFoo = bar\n" + ca
	if !IsProfile(conf) {
		t.Fatal("IsProfile false")
	}
	c, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "169.150.209.168:500" || c.RemoteID != "dtpt-de-fra-16-x.adguard.io" || !c.EAP() {
		t.Fatalf("%+v", c)
	}
	if len(c.CAs) != 1 || c.SystemRoots {
		t.Fatalf("CA: %d system=%v", len(c.CAs), c.SystemRoots)
	}
	if c.MTU != 1400 || len(c.Ciphers) != 2 || len(c.Unknown) != 1 {
		t.Fatalf("mtu/ciphers/unknown: %d %v %v", c.MTU, c.Ciphers, c.Unknown)
	}
}

func TestParseErrors(t *testing.T) {
	for name, conf := range map[string]string{
		"no server":      "[IKEv2]\nUsername = a\nPassword = b\n",
		"no password":    "[IKEv2]\nServer = 1.2.3.4\nUsername = a\n",
		"eap and psk":    "[IKEv2]\nServer = 1.2.3.4\nUsername = a\nPassword = b\nPSK = c\n",
		"psk no localid": "[IKEv2]\nServer = 1.2.3.4\nPSK = c\n",
		"ipv6 server":    "[IKEv2]\nServer = [2001:db8::1]:500\nUsername = a\nPassword = b\n",
		"bad cipher":     "[IKEv2]\nServer = 1.2.3.4\nUsername = a\nPassword = b\nCiphers = des\n",
		"key block":      "[IKEv2]\nServer = 1.2.3.4\nUsername = a\nPassword = b\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"other section":  "[IKEv2]\nServer = 1.2.3.4\n[Peer]\n",
		"ca path":        "[IKEv2]\nServer = 1.2.3.4\nUsername = a\nPassword = b\nCA = /etc/x.crt\n",
	} {
		if _, err := Parse(conf); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if IsProfile("[Interface]\nPrivateKey = x\n") || IsProfile("client\nremote a 1194\n") {
		t.Fatal("WireGuard/OpenVPN detected as IKEv2")
	}
}

func TestSystemRootsAndPSK(t *testing.T) {
	c, err := Parse("[IKEv2]\nServer = vpn.example.net:4500\nUsername = a\nPassword = b\n")
	if err != nil || !c.SystemRoots || c.Server != "vpn.example.net:4500" {
		t.Fatalf("%v %+v", err, c)
	}
	c, err = Parse("[IKEv2]\nServer = 1.2.3.4\nPSK = k\nLocalID = me@x\nRemoteID = gw\n")
	if err != nil || c.EAP() || c.PSK != "k" {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestBuildFromDERAndRedact(t *testing.T) {
	der, _ := testCA(t)
	conf, err := Build("169.150.209.168", "srv.example", "u", "p", "", "", der)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(conf)
	if err != nil || len(c.CAs) != 1 {
		t.Fatalf("%v %+v", err, c)
	}
	r := Redacted(conf)
	if strings.Contains(r, "= p\n") || !strings.Contains(r, "Password = ***") {
		t.Fatal(r)
	}
	// no CA -> system roots; newline injection is dropped
	conf, err = Build("1.2.3.4", "", "u", "p\nPSK = x", "", "", nil)
	if err == nil {
		t.Fatalf("password with newline accepted: %q", conf)
	}
	conf, err = Build("1.2.3.4", "", "u", "p", "", "", nil)
	if err != nil || !strings.Contains(conf, "CA = system") {
		t.Fatalf("%v %q", err, conf)
	}
}

func TestWithCA(t *testing.T) {
	der, pemText := testCA(t)
	_, other := testCA(t)
	base := "[IKEv2]\nServer = de-fra.prod.surfshark.com\nRemoteID = de-fra.prod.surfshark.com\nUsername = u\nPassword = p\nCA = system\n"
	for name, ca := range map[string][]byte{"DER": der, "PEM": []byte(pemText)} {
		conf, err := WithCA(base, ca)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c, err := Parse(conf)
		if err != nil || len(c.CAs) != 1 || strings.Contains(conf, "CA = system") {
			t.Fatalf("%s: %v\n%s", name, err, conf)
		}
		// a second file replaces the first, never two CAs
		conf2, err := WithCA(conf, []byte(other))
		if c2, _ := Parse(conf2); err != nil || len(c2.CAs) != 1 || strings.Contains(conf2, strings.TrimSpace(pemText)) {
			t.Fatalf("%s: replace: %v\n%s", name, err, conf2)
		}
	}
	if _, err := WithCA(base, []byte("not a certificate")); err == nil {
		t.Fatal("garbage accepted")
	}
	if conf, err := WithCA(base, nil); err != nil || conf != base {
		t.Fatal("empty CA must leave the profile alone")
	}
}

func TestPQKeys(t *testing.T) {
	base := "[IKEv2]\nServer = 1.2.3.4\nUsername = a\nPassword = b\n"
	c, err := Parse(base)
	if err != nil || c.PQMode() != "auto" || c.PQKEM() != "mlkem768" {
		t.Fatalf("defaults: %v %v", c, err)
	}
	for in, want := range map[string]string{"require": "require", "yes": "require", "Off": "off", "no": "off", "auto": "auto"} {
		c, err := Parse(base + "PQ = " + in + "\n")
		if err != nil || c.PQMode() != want {
			t.Errorf("PQ = %s: %v %v", in, c.PQMode(), err)
		}
	}
	if c, err := Parse(base + "KEM = ML-KEM1024\n"); err != nil || c.PQKEM() != "mlkem1024" {
		t.Fatalf("KEM: %v", err)
	}
	for _, bad := range []string{"PQ = maybe\n", "KEM = mlkem512\n", "KEM = kyber\n"} {
		if _, err := Parse(base + bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	out, err := SetPQ(base+"PQ = off\nKEM = mlkem1024\n", "require", "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := Parse(out); c.PQMode() != "require" || c.PQKEM() != "mlkem768" || strings.Count(out, "PQ =") != 1 || !strings.HasPrefix(out, "[IKEv2]\nPQ = require\n") {
		t.Fatalf("SetPQ: %q", out)
	}
	if _, err := SetPQ(base, "sometimes", ""); err == nil {
		t.Fatal("bad mode accepted")
	}
}
