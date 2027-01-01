package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Another customer of the same provider has a certificate of the same CA. It
// must not work as the server's.
func TestClientCertificateIsNoServer(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := func(cn string, usage ...x509.ExtKeyUsage) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: usage}
	}
	ca := tmpl("ca")
	ca.IsCA, ca.BasicConstraintsValid = true, true
	sign := func(c *x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, c, ca, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := x509.ParseCertificate(der)
		return out
	}
	pool := x509.NewCertPool()
	pool.AddCert(sign(ca))
	server, customer, plain := sign(tmpl("s", x509.ExtKeyUsageServerAuth)), sign(tmpl("c", x509.ExtKeyUsageClientAuth)), sign(tmpl("p"))
	both := sign(tmpl("b", x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth))
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
		tls  string
		ok   bool
	}{
		{"server", server, "", true}, {"server, checked", server, "server", true},
		{"both usages", both, "server", true},
		{"no usage", plain, "", true}, {"no usage, checked", plain, "server", false},
		{"customer", customer, "", false}, {"customer, checked", customer, "server", false},
	} {
		s := &Session{cfg: &Config{CA: pool, RemoteCertTLS: tc.tls}}
		if err := s.verifyServer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.cert}}); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	conf := strings.Replace(profile(t, "<auth-user-pass>\nu\np\n</auth-user-pass>"), "remote-cert-tls server", `remote-cert-eku "TLS Web Server Authentication"`, 1)
	c, err := Parse(conf)
	if err != nil || c.RemoteCertTLS != "server" {
		t.Errorf("remote-cert-eku: %v %v", c, err)
	}
}
