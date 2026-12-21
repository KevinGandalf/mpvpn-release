package hy2

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestACMEPebble issues real certificates from Pebble (Let's Encrypt's test
// CA) with all three challenges. Manual:
//
//	HY2_PEBBLE=<dir with pebble, pebble-challtestsrv> HY2_PEBBLE_SRC=<pebble module dir> go test -run ACMEPebble ./internal/hy2
func TestACMEPebble(t *testing.T) {
	bin, src := os.Getenv("HY2_PEBBLE"), os.Getenv("HY2_PEBBLE_SRC")
	if bin == "" || src == "" {
		t.Skip("manual: set HY2_PEBBLE and HY2_PEBBLE_SRC")
	}
	cts := exec.Command(filepath.Join(bin, "pebble-challtestsrv"), "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "")
	if err := cts.Start(); err != nil {
		t.Fatal(err)
	}
	defer cts.Process.Kill()
	pb := exec.Command(filepath.Join(bin, "pebble"), "-config", "test/config/pebble-config.json", "-dnsserver", "127.0.0.1:8053")
	pb.Dir = src
	pb.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
	if err := pb.Start(); err != nil {
		t.Fatal(err)
	}
	defer pb.Process.Kill()
	time.Sleep(2 * time.Second)
	ca, _ := os.ReadFile(filepath.Join(src, "test/certs/pebble.minica.pem"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

	hookDir := t.TempDir()
	hook := filepath.Join(hookDir, "hook.sh")
	os.WriteFile(hook, []byte(`#!/bin/sh
case "$1" in
present) curl -s -d "{\"host\":\"$2.\",\"value\":\"$3\"}" http://127.0.0.1:8055/set-txt ;;
cleanup) curl -s -d "{\"host\":\"$2.\"}" http://127.0.0.1:8055/clear-txt ;;
esac
`), 0o755)

	for _, tc := range []struct {
		challenge, domain string
		port              string
	}{
		{"tls-alpn", "alpn.example.test", "5001"},
		{"http", "http.example.test", "5003"},
		{"dns", "dns.example.test", "5004"},
	} {
		t.Run(tc.challenge, func(t *testing.T) {
			o := Options{Listen: "127.0.0.1:" + tc.port, HTTPS: true, CacheDir: t.TempDir(), Domain: tc.domain,
				Auth: func(string) (string, bool) { return "", false },
				Cert: CertOptions{Challenge: tc.challenge, Directory: "https://127.0.0.1:14000/dir", HTTPClient: hc, HTTPListen: "127.0.0.1:5002",
					DNS: DNSOptions{Provider: "hook", Hook: hook, Wait: -1}}}
			s, err := Start(o)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			deadline := time.Now().Add(60 * time.Second)
			for time.Now().Before(deadline) && s.CertStatus().NotAfter.IsZero() {
				time.Sleep(time.Second)
			}
			st := s.CertStatus()
			if st.NotAfter.IsZero() || st.Error != "" || st.Source != "acme" || st.Challenge != tc.challenge {
				t.Fatalf("not issued: %+v", st)
			}
			t.Logf("%s: issuer %q, valid until %s", tc.challenge, st.Issuer, st.NotAfter.Format(time.DateOnly))
			// the HTTPS side serves it
			conn, err := tls.Dial("tcp", "127.0.0.1:"+tc.port, &tls.Config{ServerName: tc.domain, InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := conn.ConnectionState().PeerCertificates[0].DNSNames; len(got) != 1 || got[0] != tc.domain {
				t.Fatal(got)
			}
			conn.Close()
		})
	}
}
