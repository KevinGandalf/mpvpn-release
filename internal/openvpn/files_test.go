package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

type testPKI struct{ ca, caDER, cert, key []byte }

func newPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "client"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caTpl, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	p := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }
	return testPKI{ca: p("CERTIFICATE", caDER), caDER: caDER, cert: p("CERTIFICATE", der), key: p("PRIVATE KEY", kb)}
}

// the layout of a CyberGhost profile
const cgProfile = "client\r\nremote 87-1-de.cg-dialup.net 443\r\ndev tun\r\nproto udp\r\nauth-user-pass\r\n" +
	"cipher AES-256-CBC\r\nauth SHA256\r\nremote-cert-tls server\r\n\r\nca ca.crt\r\ncert client.crt\r\nkey client.key\r\n"

const creds = "<auth-user-pass>\nu\np\n</auth-user-pass>\n"

func TestWithFilesSeparateCertificates(t *testing.T) {
	k := newPKI(t)
	if m := MissingFiles(cgProfile); len(m) != 3 || m[0].Name != "ca.crt" || m[1].Name != "client.crt" || m[2].Name != "client.key" {
		t.Fatalf("missing: %+v", m)
	}
	if r := FirstRemote(cgProfile); r != "udp://87-1-de.cg-dialup.net:443" {
		t.Fatalf("remote %q", r)
	}
	if _, err := Parse(cgProfile + creds); err == nil || !strings.Contains(err.Error(), "ca needs the file ca.crt") {
		t.Fatalf("without files: %v", err)
	}
	for name, files := range map[string][]File{
		"names":       {{"client.key", k.key}, {"client.crt", k.cert}, {"ca.crt", k.ca}},
		"other names": {{"a.pem", k.cert}, {"ca.cert", k.ca}, {"b.pem", k.key}},
		"content":     {{"x.pem", k.key}, {"y.pem", k.cert}, {"z.der", k.caDER}},
		"bundle":      {{"both.pem", append(append([]byte("Bag Attributes\n"), k.cert...), k.key...)}, {"root.pem", k.ca}},
	} {
		out, used, err := WithFiles(cgProfile, files, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(used) != len(files) || len(MissingFiles(out)) != 0 {
			t.Fatalf("%s: used %v, missing %v", name, used, MissingFiles(out))
		}
		c, err := Parse(out + creds)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		if string(c.Cert) != string(k.cert) || string(c.Key) != string(k.key) {
			t.Fatalf("%s: wrong certificate or key", name)
		}
	}
	// only some of the files: the rest is still named
	out, _, err := WithFiles(cgProfile, []File{{"ca.crt", k.ca}}, false)
	if m := MissingFiles(out); err != nil || len(m) != 2 || m[0].Name != "client.crt" {
		t.Fatalf("partial: %v %+v", err, m)
	}
}

func TestWithFilesReplace(t *testing.T) {
	old, k := newPKI(t), newPKI(t)
	stored, _, err := WithFiles(cgProfile+creds, []File{{"ca.crt", old.ca}, {"client.crt", old.cert}, {"client.key", old.key}}, false)
	if err != nil {
		t.Fatal(err)
	}
	// an import never touches what the profile already has
	if out, used, err := WithFiles(stored, []File{{"client.key", k.key}}, false); err != nil || out != stored || used != nil {
		t.Fatalf("import changed a complete profile: %v %v", used, err)
	}
	out, _, err := WithFiles(stored, []File{{"ca.crt", k.ca}, {"client.crt", k.cert}, {"client.key", k.key}}, true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(out)
	if err != nil || string(c.Cert) != string(k.cert) || string(c.Key) != string(k.key) || c.Username != "u" || strings.Count(out, "<ca>") != 1 {
		t.Fatalf("replace: %v\n%s", err, out)
	}
	if _, _, err := WithFiles(stored, []File{{"client.crt", k.cert}}, true); err == nil || !strings.Contains(err.Error(), "do not belong together") {
		t.Fatalf("certificate without its key: %v", err)
	}
}

func TestWithFilesTLSAuth(t *testing.T) {
	k := newPKI(t)
	static, err := os.ReadFile("testdata/static-key.txt")
	if err != nil {
		t.Fatal(err)
	}
	prof := "client\nremote a.example 1194\nca \"C:\\\\vpn\\\\ca.crt\"\ntls-auth ta.key 1\n" + creds
	files := []File{{"ca.crt", k.ca}, {"ta.key", static}}
	for _, replace := range []bool{false, true} {
		out, _, err := WithFiles(prof, files, replace)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse(out)
		if err != nil || c.TLSAuth == nil || c.TLSCrypt != nil || c.KeyDirection != 1 {
			t.Fatalf("tls-auth: %v\n%s", err, out)
		}
	}
	if _, _, err := WithFiles(cgProfile, []File{{"ta.key", static}}, true); err == nil || !strings.Contains(err.Error(), "neither tls-auth") {
		t.Fatalf("static key without a use: %v", err)
	}
}

func TestWithFilesErrors(t *testing.T) {
	a, b := newPKI(t), newPKI(t)
	enc := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")})
	for want, files := range map[string][]File{
		"neither a certificate nor a key": {{"client.p12", []byte("junk")}},
		"passphrase":                      {{"client.key", enc}},
		"two files fit ca":                {{"one.pem", a.ca}, {"two.pem", b.ca}},
		"do not belong together":          {{"client.crt", a.cert}, {"client.key", b.key}},
	} {
		if _, _, err := WithFiles(cgProfile, files, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
