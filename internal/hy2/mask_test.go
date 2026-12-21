package hy2

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Nothing a visitor or prober can see names the software or the machine.
func TestMasqueradeNoTraces(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "site")
	os.MkdirAll(filepath.Join(site, "docs"), 0o755)
	os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>Praxis Dr. Muster</h1>"), 0o644)
	os.WriteFile(filepath.Join(site, "docs", "a.txt"), []byte("x"), 0o644)
	errPage := filepath.Join(dir, "err.html")
	os.WriteFile(errPage, []byte("<h1>Fehler {{status}}</h1>"), 0o644)

	host, _ := os.Hostname()
	for _, tc := range []struct {
		name       string
		o          Options
		root, e404 string
	}{
		{"builtin", Options{}, "Welcome to nginx!", "<center>nginx</center>"},
		{"dir+errorpage", Options{Masquerade: site, ErrorPage: errPage}, "Praxis Dr. Muster", "Fehler 404"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.o
			o.Listen, o.HTTPS, o.CacheDir = "127.0.0.1:0", true, filepath.Join(dir, tc.name)
			o.Cert.SelfName = "home.example.org"
			o.Auth = func(pw string) (string, bool) { return "d", pw == "geheim" }
			s, err := Start(o)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var seen []*x509.Certificate
			hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error { seen = append(seen, cs.PeerCertificates...); return nil }}}}
			get := func(method, p string) (int, http.Header, string) {
				req, _ := http.NewRequest(method, "https://"+s.TCPAddr().String()+p, nil)
				r, err := hc.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(r.Body)
				r.Body.Close()
				return r.StatusCode, r.Header, string(b)
			}
			check := func(what string, h http.Header, body string) {
				all := strings.ToLower(body)
				for k, v := range h {
					all += " " + strings.ToLower(k+": "+strings.Join(v, ","))
				}
				for _, bad := range []string{"mpvpn", "hysteria", "page not found", "go-http", strings.ToLower(host)} {
					if bad != "" && strings.Contains(all, bad) {
						t.Errorf("%s reveals %q: %s", what, bad, all)
					}
				}
			}
			code, h, body := get("GET", "/")
			if code != 200 || !strings.Contains(body, tc.root) || h.Get("Server") != "nginx" {
				t.Fatalf("root %d %v %q", code, h, body)
			}
			check("root", h, body)
			code, h, body = get("GET", "/admin/login.php")
			if code != 404 || !strings.Contains(body, tc.e404) {
				t.Fatalf("404 %d %q", code, body)
			}
			check("404", h, body)
			code, h, body = get("GET", "/docs/")
			if code != 404 || strings.Contains(body, "a.txt") {
				t.Fatalf("directory listing: %d %q", code, body)
			}
			code, h, body = get("POST", "/auth")
			if code != 405 {
				t.Fatalf("POST %d", code)
			}
			check("405", h, body)
			// over HTTP/3: a login with a wrong password looks like any request
			c := dialClient(t, s.Addr().String())
			defer c.qc.CloseWithError(0, "")
			r1 := c.do(t, "POST", "hysteria", "/auth", "falsch")
			b1, _ := io.ReadAll(r1.Body)
			r2 := c.do(t, "POST", "hysteria", "/auth", "")
			b2, _ := io.ReadAll(r2.Body)
			if r1.StatusCode != 405 || r1.StatusCode != r2.StatusCode || string(b1) != string(b2) || r1.Header.Get("Hysteria-UDP") != "" {
				t.Fatalf("wrong login distinguishable: %d/%d %q %q", r1.StatusCode, r2.StatusCode, b1, b2)
			}
			check("h3 login", r1.Header, string(b1))
			// the certificate names only the public name
			for _, c := range seen {
				if c.Subject.String() != "CN=home.example.org" || len(c.IPAddresses) > 0 || len(c.DNSNames) != 1 {
					t.Fatalf("certificate reveals: %v %v %v", c.Subject, c.DNSNames, c.IPAddresses)
				}
			}
			if st := s.CertStatus(); st.Source != "self-signed" || st.Pin == "" || st.Domain != "home.example.org" {
				t.Fatalf("status %+v", st)
			}
		})
	}
}

// An old certificate (organisation, LAN addresses) is replaced by a neutral one.
func TestOldCertificateReplaced(t *testing.T) {
	dir := t.TempDir()
	_, cp, kp, _ := NeutralSelfSigned("other.example.org")
	os.WriteFile(filepath.Join(dir, "h3-cert.pem"), cp, 0o644)
	os.WriteFile(filepath.Join(dir, "h3-key.pem"), kp, 0o600)
	c, err := loadOrCreateNeutral(filepath.Join(dir, "h3-cert.pem"), filepath.Join(dir, "h3-key.pem"), "home.example.org")
	if err != nil {
		t.Fatal(err)
	}
	l, _ := x509.ParseCertificate(c.Certificate[0])
	if l.Subject.CommonName != "home.example.org" {
		t.Fatal(l.Subject)
	}
	c2, _ := loadOrCreateNeutral(filepath.Join(dir, "h3-cert.pem"), filepath.Join(dir, "h3-key.pem"), "home.example.org")
	if string(c2.Certificate[0]) != string(c.Certificate[0]) {
		t.Fatal("a fitting certificate must be kept (the pin)")
	}
}
