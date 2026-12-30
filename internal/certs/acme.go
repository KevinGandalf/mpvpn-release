package certs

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
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
)

// Let's Encrypt directories.
const (
	LetsEncryptURL        = acme.LetsEncryptURL
	LetsEncryptStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// IssueOptions for one certificate. With DNS the names are proven by TXT
// records (DNS-01), without by HTTP-01 through HTTP01Handler.
type IssueOptions struct {
	AccountKey crypto.Signer
	Directory  string
	Email      string
	HTTPClient *http.Client
	Domains    []string
	DNS        DNSProvider
	// Alias: the records go to _acme-challenge.<Alias> instead; the CA gets
	// there by a CNAME on _acme-challenge.<domain>.
	Alias string
	// Wait for the TXT record to show up in DNS (0: 2 min, < 0: not at all).
	Wait     time.Duration
	Resolver *net.Resolver
}

// Issue orders a certificate and returns the chain and its new key (PEM).
func Issue(ctx context.Context, o IssueOptions) (certPEM, keyPEM []byte, err error) {
	cl := &acme.Client{Key: o.AccountKey, DirectoryURL: o.Directory, HTTPClient: o.HTTPClient, UserAgent: "acme-client"}
	acct := &acme.Account{}
	if o.Email != "" {
		acct.Contact = []string{"mailto:" + o.Email}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("account: %w", err)
	}
	ord, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(o.Domains...))
	if err != nil {
		return nil, nil, fmt.Errorf("order: %w", err)
	}
	if err := authorize(ctx, cl, ord, o); err != nil {
		return nil, nil, err
	}
	fin, uri := ord.FinalizeURL, ord.URI
	if ord, err = cl.WaitOrder(ctx, uri); err != nil {
		return nil, nil, fmt.Errorf("order: %w", err)
	}
	// Some CAs leave finalize or the order URL out of the poll answer.
	if ord.FinalizeURL == "" {
		ord.FinalizeURL = fin
	}
	if ord.URI == "" {
		ord.URI = uri
	}
	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: o.Domains}, ck)
	if err != nil {
		return nil, nil, err
	}
	ders, _, err := cl.CreateCertFromOrder(ctx, ord, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate: %w", err)
	}
	for _, der := range ders {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	kd, err := x509.MarshalECPrivateKey(ck)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), nil
}

type pendingAuthz struct {
	name string // without "*."
	uri  string
	ch   *acme.Challenge
}

// authorize proves all names of the order. The answers are published
// together: a name and its wildcard need two values at the same record.
func authorize(ctx context.Context, cl *acme.Client, ord *acme.Order, o IssueOptions) error {
	kind := "http-01"
	if o.DNS != nil {
		kind = "dns-01"
	}
	var todo []pendingAuthz
	for _, u := range ord.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		i := slices.IndexFunc(z.Challenges, func(c *acme.Challenge) bool { return c.Type == kind })
		if i < 0 {
			return fmt.Errorf("the CA offers no %s check for %s", kind, z.Identifier.Value)
		}
		todo = append(todo, pendingAuthz{name: strings.TrimPrefix(z.Identifier.Value, "*."), uri: z.URI, ch: z.Challenges[i]})
	}
	hidden := false
	if o.DNS != nil {
		records, at := map[string][]string{}, map[string]string{} // record → values, checked name → value
		for _, p := range todo {
			val, err := cl.DNS01ChallengeRecord(p.ch.Token)
			if err != nil {
				return err
			}
			fqdn := "_acme-challenge." + p.name
			at[fqdn] = val
			if o.Alias != "" {
				fqdn = "_acme-challenge." + o.Alias
			}
			records[fqdn] = append(records[fqdn], val)
		}
		defer func() {
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			for fqdn, vals := range records {
				if err := o.DNS.cleanup(cctx, fqdn, vals); err != nil {
					slog.Warn("certificates: TXT record not removed", "fqdn", fqdn, "error", err)
				}
			}
		}()
		for fqdn, vals := range records {
			if err := o.DNS.present(ctx, fqdn, vals); err != nil {
				return fmt.Errorf("set TXT %s: %w", fqdn, err)
			}
		}
		hidden = !waitTXT(ctx, o, at)
	} else {
		for _, p := range todo {
			body, err := cl.HTTP01ChallengeResponse(p.ch.Token)
			if err != nil {
				return err
			}
			path := cl.HTTP01ChallengePath(p.ch.Token)
			http01.Store(path, body)
			defer http01.Delete(path)
		}
	}
	for _, p := range todo {
		if _, err := cl.Accept(ctx, p.ch); err != nil {
			return fmt.Errorf("%s check of %s: %w", kind, p.name, err)
		}
	}
	for _, p := range todo {
		if _, err := cl.WaitAuthorization(ctx, p.uri); err != nil {
			if hidden {
				return fmt.Errorf("%s check of %s (the TXT record was not visible in DNS): %w", kind, p.name, err)
			}
			return fmt.Errorf("%s check of %s: %w", kind, p.name, err)
		}
	}
	return nil
}

// waitTXT waits until every record is visible (or the wait is over).
func waitTXT(ctx context.Context, o IssueOptions, want map[string]string) bool {
	wait := o.Wait
	if wait == 0 {
		wait = 2 * time.Minute
	}
	if wait < 0 || len(want) == 0 {
		return true
	}
	r := o.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	sleep := func(d time.Duration) {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	deadline := time.Now().Add(wait)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		seen := 0
		for fqdn, val := range want {
			if txts, err := r.LookupTXT(ctx, fqdn); err == nil && slices.Contains(txts, val) {
				seen++
			}
		}
		sleep(5 * time.Second) // also after success: the other name servers of the zone
		if seen == len(want) {
			return true
		}
	}
	return false
}

// RenewDue: no certificate, or two thirds of its lifetime are over (90 days:
// 30 days before the end, 45 days: 15).
func RenewDue(c *tls.Certificate) bool {
	if c == nil || len(c.Certificate) == 0 {
		return true
	}
	l, err := x509.ParseCertificate(c.Certificate[0])
	return err != nil || !time.Now().Before(RenewAt(l))
}

// RenewAt is the time from which a certificate is renewed.
func RenewAt(l *x509.Certificate) time.Time {
	return l.NotAfter.Add(-l.NotAfter.Sub(l.NotBefore) / 3)
}

// --- HTTP-01 -----------------------------------------------------------------------

var (
	http01       sync.Map // path → answer
	http01Shared atomic.Int32
)

// HTTP01Handler answers the open HTTP-01 checks and hands everything else to
// next (nil: 404).
func HTTP01Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, ok := http01.Load(r.URL.Path); ok {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(v.(string)))
			return
		}
		if next == nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ShareHTTP01 says that another server on TCP 80 uses HTTP01Handler, so the
// manager needs no listener of its own. Call release when it stops.
func ShareHTTP01() (release func()) {
	http01Shared.Add(1)
	return sync.OnceFunc(func() { http01Shared.Add(-1) })
}
