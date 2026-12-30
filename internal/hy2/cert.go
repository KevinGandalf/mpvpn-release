package hy2

import (
	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"

	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// Let's Encrypt directories.
const (
	LetsEncryptURL        = acme.LetsEncryptURL
	LetsEncryptStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// CertOptions says where the certificate comes from.
//
//   - Domain set, no CertFile: ACME (Let's Encrypt) with Challenge
//     tls-alpn (TCP 443, default), http (TCP 80) or dns (TXT record via
//     a DNS provider API or a hook script – works without any open port).
//   - CertFile/KeyFile: own files (e.g. from certbot), reloaded on change.
//   - neither: self-signed for SelfName; the clients pin it.
type CertOptions struct {
	Challenge string // tls-alpn | http | dns
	Email     string // ACME contact, optional
	Staging   bool   // Let's Encrypt staging (test certificates)
	// Directory overrides the ACME directory URL (tests, other CAs).
	Directory string
	// HTTPClient for ACME and DNS APIs (tests: trust the test CA).
	HTTPClient *http.Client
	// HTTPListen is the address of the HTTP-01 listener (default ":80").
	HTTPListen string
	DNS        DNSOptions
	CertFile   string
	KeyFile    string
	// Managed looks up the certificate of the certificate management
	// (internal/certs) for a name; set only when one is assigned to the
	// HTTP/3 access. It then replaces all other sources.
	Managed func(name string) *tls.Certificate
	// SelfName is the name in a self-signed certificate (the public name
	// of the box); nothing else – no product name, no host name, no LAN
	// addresses – goes into it.
	SelfName string
}

// CertStatus for the admin UI and the shell.
type CertStatus struct {
	Source    string    `json:"source"` // letsencrypt | acme | files | self-signed | managed
	Domain    string    `json:"domain,omitempty"`
	Challenge string    `json:"challenge,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	LastTry   time.Time `json:"last_try,omitzero"`
	Error     string    `json:"error,omitempty"`
	Pin       string    `json:"pin,omitempty"`
}

type certSource interface {
	getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
	tcpConfig() *tls.Config // TLS config of the HTTPS (TCP) listener
	httpHandler(fallback http.Handler) http.Handler
	start(stop <-chan struct{})
	status() CertStatus
}

func newCertSource(o Options) (certSource, error) {
	dir := o.CacheDir
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "mpvpn-h3")
	}
	c := o.Cert
	switch {
	case c.Managed != nil && o.Domain != "":
		return &managedCert{domain: o.Domain, get: c.Managed}, nil
	case c.CertFile != "" || c.KeyFile != "":
		f := &fileCert{certFile: c.CertFile, keyFile: c.KeyFile}
		if _, err := f.load(); err != nil {
			return nil, err
		}
		return f, nil
	case o.Domain != "":
		dirURL := c.Directory
		if dirURL == "" {
			dirURL = LetsEncryptURL
			if c.Staging {
				dirURL = LetsEncryptStagingURL
			}
		}
		if strings.EqualFold(c.Challenge, "dns") {
			p, err := certs.NewDNSProvider(c.DNS, c.HTTPClient)
			if err != nil {
				return nil, err
			}
			return &dnsCert{domain: o.Domain, dir: filepath.Join(dir, "acme-dns"), dirURL: dirURL, email: c.Email, hc: c.HTTPClient, provider: p, wait: c.DNS.Wait, resolver: o.Resolver}, nil
		}
		ch := strings.ToLower(c.Challenge)
		if ch == "" {
			ch = "tls-alpn"
		}
		if ch != "tls-alpn" && ch != "http" {
			return nil, fmt.Errorf("unknown ACME challenge %q (tls-alpn, http or dns)", c.Challenge)
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(o.Domain),
			Cache:      autocert.DirCache(filepath.Join(dir, "acme")),
			Email:      c.Email,
			Client:     &acme.Client{DirectoryURL: dirURL, HTTPClient: c.HTTPClient},
		}
		return &autoCert{m: m, domain: o.Domain, challenge: ch, lets: c.Directory == ""}, nil
	default:
		name := c.SelfName
		if name == "" {
			name = "localhost"
		}
		s := &selfCert{}
		var err error
		s.cert, err = loadOrCreateNeutral(filepath.Join(dir, "h3-cert.pem"), filepath.Join(dir, "h3-key.pem"), name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(s.cert.Certificate[0])
		s.pin = hex.EncodeToString(sum[:])
		return s, nil
	}
}

func baseTCP() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
}

// --- self-signed -----------------------------------------------------------------

type selfCert struct {
	cert tls.Certificate
	pin  string
}

func (s *selfCert) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return &s.cert, nil
}
func (s *selfCert) tcpConfig() *tls.Config {
	c := baseTCP()
	c.Certificates = []tls.Certificate{s.cert}
	return c
}
func (s *selfCert) httpHandler(f http.Handler) http.Handler { return f }
func (s *selfCert) start(<-chan struct{})                   {}
func (s *selfCert) status() CertStatus {
	st := CertStatus{Source: "self-signed", Pin: s.pin}
	if l, err := x509.ParseCertificate(s.cert.Certificate[0]); err == nil {
		st.NotAfter, st.Domain = l.NotAfter, l.Subject.CommonName
	}
	return st
}

// loadOrCreateNeutral keeps a self-signed pair. A certificate made by an
// older version (organisation, host name, LAN addresses in it) or for
// another name is replaced.
func loadOrCreateNeutral(certFile, keyFile, name string) (tls.Certificate, error) {
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		if l, err := x509.ParseCertificate(c.Certificate[0]); err == nil && neutral(l, name) && time.Until(l.NotAfter) > 30*24*time.Hour {
			return c, nil
		}
		slog.Info("http3 access: replacing the self-signed certificate (new name, expiring or not neutral)")
	}
	cert, certPEM, keyPEM, err := NeutralSelfSigned(name)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err == nil {
		_ = os.WriteFile(keyFile, keyPEM, 0o600)
		if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
			slog.Warn("http3 access: cannot keep the certificate – the pin changes on restart", "error", err)
		}
	}
	return cert, nil
}

func neutral(l *x509.Certificate, name string) bool {
	if len(l.Subject.Organization) > 0 || len(l.IPAddresses) > 0 || l.Subject.CommonName != name {
		return false
	}
	return len(l.DNSNames) == 1 && l.DNSNames[0] == name || len(l.DNSNames) == 0 && net.ParseIP(name) != nil
}

// NeutralSelfSigned makes a certificate that names only name (see
// tlsutil.GenerateNeutral).
func NeutralSelfSigned(name string) (tls.Certificate, []byte, []byte, error) {
	return tlsutil.GenerateNeutral(name)
}

// --- certificate management (internal/certs) --------------------------------------

type managedCert struct {
	domain string
	get    func(string) *tls.Certificate
}

func (m *managedCert) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := m.get(m.domain); c != nil {
		return c, nil
	}
	return nil, errors.New("certificate not issued yet")
}
func (m *managedCert) tcpConfig() *tls.Config {
	c := baseTCP()
	c.GetCertificate = m.getCertificate
	return c
}
func (m *managedCert) httpHandler(h http.Handler) http.Handler { return h }
func (m *managedCert) start(<-chan struct{})                   {}
func (m *managedCert) status() CertStatus {
	st := CertStatus{Source: "managed", Domain: m.domain}
	c := m.get(m.domain)
	if c == nil {
		st.Error = "certificate not issued yet"
	}
	return leafStatus(st, c)
}

// --- own files -------------------------------------------------------------------

type fileCert struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	mod               time.Time
	checked           time.Time
	err               string
}

func (f *fileCert) load() (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cert != nil && time.Since(f.checked) < time.Minute {
		return f.cert, nil
	}
	f.checked = time.Now()
	st, err := os.Stat(f.certFile)
	if err == nil && f.cert != nil && st.ModTime().Equal(f.mod) {
		return f.cert, nil
	}
	c, lerr := tls.LoadX509KeyPair(f.certFile, f.keyFile)
	if lerr != nil {
		f.err = lerr.Error()
		if f.cert != nil {
			return f.cert, nil // keep the old one until the new files are complete
		}
		return nil, fmt.Errorf("certificate files: %w", lerr)
	}
	if err == nil {
		f.mod = st.ModTime()
	}
	f.cert, f.err = &c, ""
	return f.cert, nil
}

func (f *fileCert) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) { return f.load() }
func (f *fileCert) tcpConfig() *tls.Config {
	c := baseTCP()
	c.GetCertificate = f.getCertificate
	return c
}
func (f *fileCert) httpHandler(h http.Handler) http.Handler { return h }
func (f *fileCert) start(<-chan struct{})                   {}
func (f *fileCert) status() CertStatus {
	c, _ := f.load()
	f.mu.Lock()
	defer f.mu.Unlock()
	return leafStatus(CertStatus{Source: "files", Error: f.err}, c)
}

func leafStatus(st CertStatus, c *tls.Certificate) CertStatus {
	if c == nil || len(c.Certificate) == 0 {
		return st
	}
	if l, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
		st.NotAfter = l.NotAfter
		if st.Domain == "" && len(l.DNSNames) > 0 {
			st.Domain = l.DNSNames[0]
		}
		st.Issuer = l.Issuer.CommonName
		if len(l.Issuer.Organization) > 0 {
			st.Issuer = strings.TrimSpace(l.Issuer.Organization[0] + " " + l.Issuer.CommonName)
		}
	}
	return st
}

// --- ACME with autocert (TLS-ALPN-01 on TCP 443, HTTP-01 on TCP 80) -----------

type autoCert struct {
	m         *autocert.Manager
	domain    string
	challenge string
	lets      bool
	mu        sync.Mutex
	st        CertStatus
}

func (a *autoCert) getCertificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if h.ServerName == "" { // probes without SNI still get the certificate
		h2 := *h
		h2.ServerName = a.domain
		h = &h2
	}
	return a.m.GetCertificate(h)
}

func (a *autoCert) tcpConfig() *tls.Config {
	c := a.m.TLSConfig() // adds acme-tls/1 for TLS-ALPN-01
	c.MinVersion = tls.VersionTLS12
	c.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName == "" {
			h2 := *h
			h2.ServerName = a.domain
			h = &h2
		}
		return a.m.GetCertificate(h)
	}
	return c
}

func (a *autoCert) httpHandler(f http.Handler) http.Handler {
	h := a.m.HTTPHandler(f)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, err := net.SplitHostPort(r.Host); err == nil {
			r.Host = host // the host policy compares names without a port
		}
		h.ServeHTTP(w, r)
	})
}

// start fetches the certificate right away (not on the first visitor) and
// checks it twice a day; autocert renews 30 days before expiry.
func (a *autoCert) start(stop <-chan struct{}) {
	if a.challenge == "http" {
		_ = a.m.HTTPHandler(nil) // allow http-01
	}
	go func() {
		wait := time.Duration(0)
		for {
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
			c, err := a.m.GetCertificate(&tls.ClientHelloInfo{ServerName: a.domain, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, SupportedCurves: []tls.CurveID{tls.CurveP256}, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12}})
			a.mu.Lock()
			a.st.LastTry = time.Now()
			if err != nil {
				a.st.Error = err.Error()
				slog.Warn("http3 access: certificate not issued yet", "domain", a.domain, "challenge", a.challenge, "error", err)
				wait = min(max(2*wait, 5*time.Minute), time.Hour)
			} else {
				a.st = leafStatus(CertStatus{LastTry: a.st.LastTry}, c)
				wait = 12 * time.Hour
			}
			a.mu.Unlock()
		}
	}()
}

func (a *autoCert) status() CertStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.st
	st.Source, st.Domain, st.Challenge = "acme", a.domain, a.challenge
	if a.lets {
		st.Source = "letsencrypt"
	}
	return st
}

// CachedCertStatus reads the certificate the server keeps on disk (for the
// shell; the running service has the live status). Empty Source: none yet.
func CachedCertStatus(o Options) CertStatus {
	dir := o.CacheDir
	var file string
	st := CertStatus{Domain: o.Domain}
	if o.Cert.Managed != nil && o.Domain != "" {
		return (&managedCert{domain: o.Domain, get: o.Cert.Managed}).status()
	}
	switch {
	case o.Cert.CertFile != "":
		st.Source, file = "files", o.Cert.CertFile
	case o.Domain != "" && strings.EqualFold(o.Cert.Challenge, "dns"):
		st.Source, st.Challenge, file = "letsencrypt", "dns", filepath.Join(dir, "acme-dns", o.Domain+".crt")
	case o.Domain != "":
		st.Source, st.Challenge, file = "letsencrypt", strings.ToLower(o.Cert.Challenge), filepath.Join(dir, "acme", o.Domain)
	default:
		st.Source, file = "self-signed", filepath.Join(dir, "h3-cert.pem")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		st.Error = "no certificate yet"
		return st
	}
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		l, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			break
		}
		st.NotAfter, st.Issuer = l.NotAfter, l.Issuer.CommonName
		if st.Source == "self-signed" {
			st.Domain, st.Issuer = l.Subject.CommonName, ""
			sum := sha256.Sum256(blk.Bytes)
			st.Pin = hex.EncodeToString(sum[:])
		}
		return st
	}
	st.Error = "no certificate in " + file
	return st
}
