package hy2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// DNSOptions for the DNS-01 challenge: the TXT record _acme-challenge.<domain>
// is set through a provider's API or a script. Needs no open port at all.
type DNSOptions struct {
	// Provider: cloudflare (API token with Zone.DNS edit), desec (token),
	// duckdns (account token, domain *.duckdns.org) or hook (script).
	Provider string
	Token    string
	// Hook is a script called as: hook present|cleanup <fqdn> <value>.
	Hook string
	// Wait for the record to show up in DNS (default 2 min; the challenge
	// is answered after at most this time even if the check fails).
	Wait time.Duration
	// API base URL override (tests).
	APIBase string
}

type dnsProvider interface {
	present(ctx context.Context, fqdn, value string) error
	cleanup(ctx context.Context, fqdn, value string) error
}

func newDNSProvider(o DNSOptions, hc *http.Client) (dnsProvider, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	switch strings.ToLower(o.Provider) {
	case "cloudflare":
		if o.Token == "" {
			return nil, errors.New("dns-01 cloudflare: API token missing")
		}
		return &cloudflare{token: o.Token, base: def(o.APIBase, "https://api.cloudflare.com/client/v4"), hc: hc}, nil
	case "desec":
		if o.Token == "" {
			return nil, errors.New("dns-01 desec: token missing")
		}
		return &desec{token: o.Token, base: def(o.APIBase, "https://desec.io/api/v1"), hc: hc}, nil
	case "duckdns":
		if o.Token == "" {
			return nil, errors.New("dns-01 duckdns: token missing")
		}
		return &duckdns{token: o.Token, base: def(o.APIBase, "https://www.duckdns.org"), hc: hc}, nil
	case "hook":
		if o.Hook == "" {
			return nil, errors.New("dns-01 hook: script missing")
		}
		return hook(o.Hook), nil
	default:
		return nil, fmt.Errorf("dns-01: unknown provider %q (cloudflare, desec, duckdns, hook)", o.Provider)
	}
}

func def(v, d string) string {
	if v != "" {
		return strings.TrimRight(v, "/")
	}
	return d
}

func apiJSON(ctx context.Context, hc *http.Client, method, u string, hdr map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, u, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

// candidates: a.b.example.org → a.b.example.org, b.example.org, example.org
func zoneCandidates(fqdn string) []string {
	parts := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	var out []string
	for i := 0; i < len(parts)-1; i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// Cloudflare: https://developers.cloudflare.com/api/resources/dns/subresources/records/
type cloudflare struct {
	token, base string
	hc          *http.Client
	mu          sync.Mutex
	ids         map[string]string // value → record id
}

func (c *cloudflare) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.token}
}

func (c *cloudflare) zone(ctx context.Context, fqdn string) (string, error) {
	for _, z := range zoneCandidates(fqdn) {
		var r struct {
			Result []struct{ ID string } `json:"result"`
		}
		if err := apiJSON(ctx, c.hc, "GET", c.base+"/zones?name="+url.QueryEscape(z), c.hdr(), nil, &r); err != nil {
			return "", err
		}
		if len(r.Result) > 0 {
			return r.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: no zone for %s", fqdn)
}

func (c *cloudflare) present(ctx context.Context, fqdn, value string) error {
	z, err := c.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	var r struct {
		Result struct{ ID string } `json:"result"`
	}
	if err := apiJSON(ctx, c.hc, "POST", c.base+"/zones/"+z+"/dns_records", c.hdr(), map[string]any{"type": "TXT", "name": fqdn, "content": value, "ttl": 60}, &r); err != nil {
		return err
	}
	c.mu.Lock()
	if c.ids == nil {
		c.ids = map[string]string{}
	}
	c.ids[value] = z + "/dns_records/" + r.Result.ID
	c.mu.Unlock()
	return nil
}

func (c *cloudflare) cleanup(ctx context.Context, fqdn, value string) error {
	c.mu.Lock()
	id := c.ids[value]
	delete(c.ids, value)
	c.mu.Unlock()
	if id == "" {
		return nil
	}
	return apiJSON(ctx, c.hc, "DELETE", c.base+"/zones/"+id, c.hdr(), nil, nil)
}

// deSEC: https://desec.readthedocs.io/en/latest/dns/rrsets.html
type desec struct {
	token, base string
	hc          *http.Client
}

func (d *desec) hdr() map[string]string {
	return map[string]string{"Authorization": "Token " + d.token}
}

func (d *desec) split(ctx context.Context, fqdn string) (zone, sub string, err error) {
	var r []struct {
		Name string `json:"name"`
	}
	if err := apiJSON(ctx, d.hc, "GET", d.base+"/domains/?owns_qname="+url.QueryEscape(fqdn), d.hdr(), nil, &r); err != nil {
		return "", "", err
	}
	if len(r) == 0 {
		return "", "", fmt.Errorf("desec: no domain owns %s", fqdn)
	}
	return r[0].Name, strings.TrimSuffix(strings.TrimSuffix(fqdn, r[0].Name), "."), nil
}

func (d *desec) set(ctx context.Context, fqdn string, records []string) error {
	zone, sub, err := d.split(ctx, fqdn)
	if err != nil {
		return err
	}
	// PUT on the rrset list creates, replaces or (empty records) deletes
	return apiJSON(ctx, d.hc, "PUT", d.base+"/domains/"+zone+"/rrsets/", d.hdr(),
		[]map[string]any{{"subname": sub, "type": "TXT", "ttl": 3600, "records": records}}, nil)
}

func (d *desec) present(ctx context.Context, fqdn, value string) error {
	return d.set(ctx, fqdn, []string{`"` + value + `"`})
}
func (d *desec) cleanup(ctx context.Context, fqdn, _ string) error {
	return d.set(ctx, fqdn, []string{})
}

// DuckDNS: https://www.duckdns.org/spec.jsp – one TXT per domain, valid for
// all names below it.
type duckdns struct {
	token, base string
	hc          *http.Client
}

func (d *duckdns) call(ctx context.Context, fqdn, txt string, clear bool) error {
	name := strings.TrimSuffix(strings.TrimSuffix(fqdn, "."), ".duckdns.org")
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	q := url.Values{"domains": {name}, "token": {d.token}, "txt": {txt}}
	if clear {
		q.Set("clear", "true")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", d.base+"/update?"+q.Encode(), nil)
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if !strings.HasPrefix(strings.TrimSpace(string(b)), "OK") {
		return fmt.Errorf("duckdns: %s", strings.TrimSpace(string(b)))
	}
	return nil
}

func (d *duckdns) present(ctx context.Context, fqdn, v string) error {
	return d.call(ctx, fqdn, v, false)
}
func (d *duckdns) cleanup(ctx context.Context, fqdn, _ string) error {
	return d.call(ctx, fqdn, "", true)
}

// hook runs a script: hook present|cleanup <fqdn> <value>.
type hook string

func (h hook) run(ctx context.Context, action, fqdn, value string) error {
	out, err := exec.CommandContext(ctx, string(h), action, fqdn, value).CombinedOutput()
	if err != nil {
		return fmt.Errorf("dns hook %s: %v: %s", action, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func (h hook) present(ctx context.Context, f, v string) error { return h.run(ctx, "present", f, v) }
func (h hook) cleanup(ctx context.Context, f, v string) error { return h.run(ctx, "cleanup", f, v) }

// --- ACME with DNS-01 --------------------------------------------------------------

type dnsCert struct {
	domain, dir, dirURL, email string
	hc                         *http.Client
	provider                   dnsProvider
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
			if need(c) {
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

// need: no certificate, or less than 30 days left.
func need(c *tls.Certificate) bool {
	if c == nil || len(c.Certificate) == 0 {
		return true
	}
	l, err := x509.ParseCertificate(c.Certificate[0])
	return err != nil || time.Until(l.NotAfter) < 30*24*time.Hour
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
	cl := &acme.Client{Key: key, DirectoryURL: d.dirURL, HTTPClient: d.hc}
	acct := &acme.Account{}
	if d.email != "" {
		acct.Contact = []string{"mailto:" + d.email}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("account: %w", err)
	}
	o, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(d.domain))
	if err != nil {
		return fmt.Errorf("order: %w", err)
	}
	for _, u := range o.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var ch *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "dns-01" {
				ch = c
			}
		}
		if ch == nil {
			return errors.New("the CA offers no dns-01 challenge")
		}
		val, err := cl.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return err
		}
		fqdn := "_acme-challenge." + z.Identifier.Value
		if err := d.provider.present(ctx, fqdn, val); err != nil {
			return fmt.Errorf("set TXT %s: %w", fqdn, err)
		}
		d.waitTXT(ctx, fqdn, val)
		_, err = cl.Accept(ctx, ch)
		if err == nil {
			_, err = cl.WaitAuthorization(ctx, z.URI)
		}
		if cerr := d.provider.cleanup(context.WithoutCancel(ctx), fqdn, val); cerr != nil {
			slog.Warn("http3 access: TXT record not removed", "fqdn", fqdn, "error", cerr)
		}
		if err != nil {
			return fmt.Errorf("dns-01 check: %w", err)
		}
	}
	fin, uri := o.FinalizeURL, o.URI
	if o, err = cl.WaitOrder(ctx, uri); err != nil {
		return err
	}
	// Some CAs leave finalize or the order URL out of the poll answer.
	if o.FinalizeURL == "" {
		o.FinalizeURL = fin
	}
	if o.URI == "" {
		o.URI = uri
	}
	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{d.domain}}, ck)
	if err != nil {
		return err
	}
	ders, _, err := cl.CreateCertFromOrder(ctx, o, csr, true)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	var cp []byte
	for _, der := range ders {
		cp = append(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	kd, _ := x509.MarshalECPrivateKey(ck)
	kp := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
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

// waitTXT waits until the record is visible (or the wait is over).
func (d *dnsCert) waitTXT(ctx context.Context, fqdn, val string) {
	wait := d.wait
	if wait == 0 {
		wait = 2 * time.Minute
	}
	if wait < 0 {
		return
	}
	r := d.resolver
	if r == nil {
		r = net.DefaultResolver
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if txts, err := r.LookupTXT(ctx, fqdn); err == nil {
			for _, t := range txts {
				if t == val {
					time.Sleep(5 * time.Second)
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
