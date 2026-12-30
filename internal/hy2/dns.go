package hy2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
)

// DNSOptions for the DNS-01 challenge (see certs.DNSOptions).
type DNSOptions = certs.DNSOptions

// --- ACME with DNS-01 --------------------------------------------------------------

type dnsCert struct {
	domain, dir, dirURL, email string
	hc                         *http.Client
	provider                   certs.DNSProvider
	wait                       time.Duration
	resolver                   *net.Resolver
	mu                         sync.Mutex
	cert                       *tls.Certificate
	st                         CertStatus
}

func (d *dnsCert) files() (string, string) {
	return filepath.Join(d.dir, d.domain+".crt"), filepath.Join(d.dir, d.domain+".key")
}

func (d *dnsCert) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cert == nil {
		return nil, errors.New("certificate not issued yet")
	}
	return d.cert, nil
}
func (d *dnsCert) tcpConfig() *tls.Config {
	c := baseTCP()
	c.GetCertificate = d.getCertificate
	return c
}
func (d *dnsCert) httpHandler(f http.Handler) http.Handler { return f }

func (d *dnsCert) status() CertStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := leafStatus(d.st, d.cert)
	st.Source, st.Domain, st.Challenge = "letsencrypt", d.domain, "dns"
	if d.dirURL != LetsEncryptURL && d.dirURL != LetsEncryptStagingURL {
		st.Source = "acme"
	}
	return st
}

func (d *dnsCert) start(stop <-chan struct{}) {
	if c, err := tls.LoadX509KeyPair(d.files()); err == nil {
		d.mu.Lock()
		d.cert = &c
		d.mu.Unlock()
	}
	go func() {
		wait := time.Duration(0)
		for {
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
			d.mu.Lock()
			c := d.cert
			d.mu.Unlock()
			if certs.RenewDue(c) {
				err := d.issue(stop)
				d.mu.Lock()
				d.st.LastTry = time.Now()
				d.st.Error = ""
				if err != nil {
					d.st.Error = err.Error()
				}
				d.mu.Unlock()
				if err != nil {
					slog.Warn("http3 access: dns-01 certificate failed", "domain", d.domain, "error", err)
					wait = min(max(2*wait, 5*time.Minute), 6*time.Hour)
					continue
				}
				slog.Info("http3 access: certificate issued (dns-01)", "domain", d.domain)
			}
			wait = 12 * time.Hour
		}
	}()
}

func (d *dnsCert) accountKey() (crypto.Signer, error) {
	p := filepath.Join(d.dir, "account.key")
	if b, err := os.ReadFile(p); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return nil, err
	}
	return k, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func (d *dnsCert) issue(stop <-chan struct{}) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	key, err := d.accountKey()
	if err != nil {
		return err
	}
	cp, kp, err := certs.Issue(ctx, certs.IssueOptions{AccountKey: key, Directory: d.dirURL, Email: d.email, HTTPClient: d.hc,
		Domains: []string{d.domain}, DNS: d.provider, Wait: d.wait, Resolver: d.resolver})
	if err != nil {
		return err
	}
	c, err := tls.X509KeyPair(cp, kp)
	if err != nil {
		return err
	}
	cf, kf := d.files()
	_ = os.WriteFile(kf, kp, 0o600)
	_ = os.WriteFile(cf, cp, 0o644)
	d.mu.Lock()
	d.cert = &c
	d.mu.Unlock()
	return nil
}
