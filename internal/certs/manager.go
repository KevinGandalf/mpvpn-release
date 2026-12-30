package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

// Services that can use a certificate.
const (
	UseAdmin = "admin" // admin UI
	UseH3    = "h3"    // HTTP/3 access of the road warrior
	UseObfs  = "obfs"  // obfuscation relay
)

const (
	listKey   = "certificates"      // setting: JSON list of Cert
	stateKey  = "certificate_state" // setting: JSON map id → State
	tokenKey  = "cert_dns_token:"   // secret per certificate
	pairKey   = "cert_pair:"        // secret per certificate: JSON pair
	acctKey   = "acme_account_key"  // secret: PEM
	maxCerts  = 20
	maxNames  = 20
	minManual = 24 * time.Hour // between two manual renewals (limits of Let's Encrypt)
)

// Cert is one managed certificate.
type Cert struct {
	ID        string   `json:"id"`
	Domains   []string `json:"domains"`
	Challenge string   `json:"challenge"` // dns | http
	Provider  string   `json:"provider,omitempty"`
	Hook      string   `json:"hook,omitempty"`
	// Alias: see IssueOptions.Alias.
	Alias string `json:"alias,omitempty"`
	// Staging issues a test certificate: it proves that the check works and
	// is never handed to a service.
	Staging bool     `json:"staging,omitempty"`
	Use     []string `json:"use,omitempty"`
}

// State of the last attempt, kept so that a restart does not repeat a failing
// order at once.
type State struct {
	LastTry time.Time `json:"last_try,omitzero"`
	NextTry time.Time `json:"next_try,omitzero"`
	Error   string    `json:"error,omitempty"`
	Fails   int       `json:"fails,omitempty"`
	Force   bool      `json:"force,omitempty"` // renew now
}

// Status of a certificate for the admin UI and the shell.
type Status struct {
	Cert
	State
	// Status: valid | expiring (renewal overdue and failing) | expired |
	// issuing | pending | error (never issued)
	Status    string    `json:"status"`
	TokenSet  bool      `json:"token_set"`
	Issuer    string    `json:"issuer,omitempty"`
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	RenewAt   time.Time `json:"renew_at,omitzero"`
	Test      bool      `json:"test,omitempty"` // the certificate on hand is a test one
}

// Store is the admin database.
type Store interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
	GetSecret(key string) (string, error)
	SetSecret(key, value string) error
}

type pair struct {
	Cert    string `json:"cert"`
	Key     string `json:"key"`
	Staging bool   `json:"staging,omitempty"`
}

type issued struct {
	raw     string
	cert    *tls.Certificate
	leaf    *x509.Certificate
	staging bool
}

// Manager keeps the certificates of the box valid.
type Manager struct {
	store Store
	// OnChange runs after a certificate was issued.
	OnChange func()
	// HTTPClient for ACME and the DNS APIs (nil: default).
	HTTPClient *http.Client
	// Directory overrides the ACME directory (tests).
	Directory string
	// HTTPListen is the HTTP-01 listener, open only during a check (":80").
	HTTPListen string
	// Control sets socket options of that listener.
	Control func(network, address string, c syscall.RawConn) error
	// Wait and APIBase: see IssueOptions and DNSOptions (tests).
	Wait    time.Duration
	APIBase string

	mu    sync.Mutex // list, state and pairs in the store
	have  map[string]*issued
	list  []Cert
	busy  string
	kick  chan struct{}
	clock func() time.Time
}

// New returns a manager; the stored certificates are usable at once, Run
// renews them.
func New(s Store) *Manager {
	m := &Manager{store: s, HTTPListen: ":80", have: map[string]*issued{}, kick: make(chan struct{}, 1), clock: time.Now}
	m.Reload()
	return m
}

// Reload reads the list again (changed from the shell or by a restore) and
// wakes the worker.
func (m *Manager) Reload() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.load()
	m.mu.Unlock()
	m.wake()
}

func (m *Manager) wake() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// load: m.mu held.
func (m *Manager) load() {
	m.list = nil
	if v, err := m.store.GetSetting(listKey); err != nil {
		slog.Error("certificates: list not readable", "error", err)
	} else if v != "" {
		if err := json.Unmarshal([]byte(v), &m.list); err != nil {
			slog.Error("certificates: list not readable", "error", err)
		}
	}
	have := map[string]*issued{}
	for _, c := range m.list {
		raw, err := m.store.GetSecret(pairKey + c.ID)
		if err != nil || raw == "" {
			continue
		}
		if old := m.have[c.ID]; old != nil && old.raw == raw {
			have[c.ID] = old
			continue
		}
		if is, err := parsePair(raw); err == nil {
			have[c.ID] = is
		} else {
			slog.Warn("certificates: stored certificate not usable", "id", c.ID, "error", err)
		}
	}
	m.have = have
}

func parsePair(raw string) (*issued, error) {
	var p pair
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair([]byte(p.Cert), []byte(p.Key))
	if err != nil {
		return nil, err
	}
	l, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &issued{raw: raw, cert: &c, leaf: l, staging: p.Staging}, nil
}

func (m *Manager) states() map[string]State {
	st := map[string]State{}
	if v, _ := m.store.GetSetting(stateKey); v != "" {
		_ = json.Unmarshal([]byte(v), &st)
	}
	return st
}

func (m *Manager) setState(id string, s State) error {
	st := m.states()
	for k := range st {
		if !slices.ContainsFunc(m.list, func(c Cert) bool { return c.ID == k }) {
			delete(st, k)
		}
	}
	st[id] = s
	b, _ := json.Marshal(st)
	return m.store.SetSetting(stateKey, string(b))
}

func (m *Manager) saveList() error {
	b, _ := json.Marshal(m.list)
	return m.store.SetSetting(listKey, string(b))
}

// For returns the certificate assigned to a service that covers name, nil if
// there is none (yet). Test and expired certificates are never returned.
func (m *Manager) For(use, name string) *tls.Certificate {
	if m == nil || name == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var best *issued
	for _, c := range m.list {
		is := m.have[c.ID]
		if is == nil || is.staging || !slices.Contains(c.Use, use) || is.leaf.VerifyHostname(name) != nil || m.clock().After(is.leaf.NotAfter) {
			continue
		}
		if best == nil || is.leaf.NotAfter.After(best.leaf.NotAfter) {
			best = is
		}
	}
	if best == nil {
		return nil
	}
	return best.cert
}

// Assigned reports whether a (real) certificate for name is meant for the
// service, issued or not.
func (m *Manager) Assigned(use, name string) bool {
	if m == nil || name == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.list, func(c Cert) bool { return !c.Staging && slices.Contains(c.Use, use) && c.Covers(name) })
}

// NeedsHTTP: a certificate is checked over TCP 80.
func (m *Manager) NeedsHTTP() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.list, func(c Cert) bool { return c.Challenge == "http" })
}

// Covers reports whether one of the names (or wildcards) matches name.
func (c Cert) Covers(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range c.Domains {
		if d == name {
			return true
		}
		if base, ok := strings.CutPrefix(d, "*."); ok {
			if _, rest, ok := strings.Cut(name, "."); ok && rest == base {
				return true
			}
		}
	}
	return false
}

// FirstName is the first name that is not a wildcard ("" if there is none).
func (c Cert) FirstName() string {
	for _, d := range c.Domains {
		if !strings.HasPrefix(d, "*.") {
			return d
		}
	}
	return ""
}

// Normalize checks c and brings its names into the form used in certificates.
func Normalize(c *Cert) error {
	var names []string
	for _, d := range c.Domains {
		for _, n := range strings.FieldsFunc(d, func(r rune) bool { return strings.ContainsRune(", \t\r\n;", r) }) {
			n, err := normalizeName(n)
			if err != nil {
				return err
			}
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return errors.New("certificate: at least one domain is needed")
	}
	if len(names) > maxNames {
		return fmt.Errorf("certificate: at most %d domains", maxNames)
	}
	c.Domains = names
	wild := slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "*.") })
	c.Challenge, c.Provider, c.Hook = strings.ToLower(strings.TrimSpace(c.Challenge)), strings.ToLower(strings.TrimSpace(c.Provider)), strings.TrimSpace(c.Hook)
	switch c.Challenge {
	case "http":
		if wild {
			return errors.New("certificate: a wildcard (*.) needs the DNS check")
		}
		c.Provider, c.Hook, c.Alias = "", "", ""
	case "dns":
		switch c.Provider {
		case "cloudflare", "hetzner", "desec", "duckdns":
			c.Hook = ""
		case "hook":
			if !filepath.IsAbs(c.Hook) {
				return errors.New("certificate: the DNS script needs an absolute path")
			}
		default:
			return errors.New("certificate: unknown DNS provider (cloudflare, hetzner, desec, duckdns, hook)")
		}
		if c.Alias = strings.TrimPrefix(strings.TrimSpace(c.Alias), "_acme-challenge."); c.Alias != "" {
			a, err := normalizeName(c.Alias)
			if err != nil {
				return err
			}
			if strings.HasPrefix(a, "*.") {
				return fmt.Errorf("certificate: %q is not a valid domain", c.Alias)
			}
			c.Alias = a
		}
		if c.Provider == "duckdns" {
			// one TXT record for everything
			if len(names) > 1 {
				return errors.New("certificate: DuckDNS holds one record only – one certificate per name")
			}
			if n := names[0]; c.Alias == "" && !strings.HasSuffix(n, ".duckdns.org") || c.Alias != "" && !strings.HasSuffix(c.Alias, ".duckdns.org") {
				return errors.New("certificate: DuckDNS works for *.duckdns.org names only")
			}
		}
	default:
		return errors.New("certificate: the check is dns or http")
	}
	var use []string
	for _, u := range []string{UseAdmin, UseH3, UseObfs} {
		if slices.Contains(c.Use, u) {
			use = append(use, u)
		}
	}
	for _, u := range c.Use {
		if !slices.Contains(use, u) {
			return fmt.Errorf("certificate: unknown service %q (admin, h3, obfs)", u)
		}
	}
	c.Use = use
	return nil
}

// localSuffixes: names no public CA issues for.
var localSuffixes = []string{".local", ".lan", ".home", ".internal", ".localhost", ".localdomain", ".home.arpa", ".fritz.box", ".test", ".example", ".invalid"}

func normalizeName(s string) (string, error) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	base, wild := strings.CutPrefix(n, "*.")
	bad := fmt.Errorf("certificate: %q is not a valid domain", s)
	if strings.ContainsAny(base, "*/:@_") || net.ParseIP(base) != nil {
		return "", bad
	}
	a, err := idna.Lookup.ToASCII(base)
	if err != nil || len(a) > 253 || !strings.Contains(a, ".") {
		return "", bad
	}
	for _, suf := range localSuffixes {
		if strings.HasSuffix("."+a, suf) {
			return "", fmt.Errorf("certificate: %q is a local name – Let's Encrypt needs a public domain", s)
		}
	}
	if wild {
		a = "*." + a
	}
	return a, nil
}

// Save adds (ID empty) or changes a certificate. token: "" keeps the stored
// API token.
func (m *Manager) Save(c Cert, token string) (Cert, error) {
	if err := Normalize(&c); err != nil {
		return c, err
	}
	token = strings.TrimSpace(token)
	if len(token) > 512 || strings.ContainsAny(token, " \t\r\n") {
		return c, errors.New("certificate: the API token is one line without spaces")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	i := -1
	if c.ID != "" {
		if i = slices.IndexFunc(m.list, func(x Cert) bool { return x.ID == c.ID }); i < 0 {
			return c, errors.New("certificate not found")
		}
		if m.busy == c.ID {
			return c, errors.New("certificate: it is being issued right now – try again in a few minutes")
		}
	} else if len(m.list) >= maxCerts {
		return c, fmt.Errorf("certificate: at most %d certificates", maxCerts)
	}
	needsTok := c.Challenge == "dns" && c.Provider != "hook"
	if needsTok && token == "" {
		if i < 0 || m.list[i].Provider != c.Provider {
			return c, errors.New("certificate: the API token of the DNS provider is missing")
		}
		if old, _ := m.store.GetSecret(tokenKey + c.ID); old == "" {
			return c, errors.New("certificate: the API token of the DNS provider is missing")
		}
	}
	if is := m.have[c.ID]; i >= 0 && c.Staging && is != nil && !is.staging {
		return c, errors.New("certificate: there is a real certificate already – add a new entry for a test")
	}
	if i < 0 {
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		c.ID = hex.EncodeToString(b)
	}
	if !needsTok {
		token = ""
	}
	if token != "" || !needsTok {
		if err := m.store.SetSecret(tokenKey+c.ID, token); err != nil {
			return c, err
		}
	}
	if i < 0 {
		m.list = append(m.list, c)
	} else {
		m.list[i] = c
	}
	if err := m.saveList(); err != nil {
		m.load()
		return c, err
	}
	// changed settings: try again at once
	if err := m.setState(c.ID, State{}); err != nil {
		return c, err
	}
	m.wake()
	return c, nil
}

// Delete removes a certificate with its key and token.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	i := slices.IndexFunc(m.list, func(x Cert) bool { return x.ID == id })
	if i < 0 {
		return errors.New("certificate not found")
	}
	if m.busy == id {
		return errors.New("certificate: it is being issued right now – try again in a few minutes")
	}
	m.list = slices.Delete(m.list, i, i+1)
	if err := m.saveList(); err != nil {
		m.load()
		return err
	}
	delete(m.have, id)
	return errors.Join(m.store.SetSecret(tokenKey+id, ""), m.store.SetSecret(pairKey+id, ""))
}

// Renew orders a new certificate now (or retries a failed order).
func (m *Manager) Renew(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	i := slices.IndexFunc(m.list, func(x Cert) bool { return x.ID == id })
	if i < 0 {
		return errors.New("certificate not found")
	}
	st := m.states()[id]
	if m.busy == id || !st.LastTry.IsZero() && st.Error != "" && m.clock().Sub(st.LastTry) < time.Minute {
		return errors.New("certificate: tried a moment ago – please wait a minute")
	}
	if !m.due(m.list[i]) && st.Error == "" && m.clock().Sub(st.LastTry) < minManual {
		return errors.New("certificate: issued less than a day ago – Let's Encrypt limits how often that is possible")
	}
	st.Force, st.NextTry = true, time.Time{}
	if err := m.setState(id, st); err != nil {
		return err
	}
	m.wake()
	return nil
}

// due: no certificate that fits the settings, or its renewal is due.
func (m *Manager) due(c Cert) bool {
	is := m.have[c.ID]
	if is == nil || is.staging != c.Staging || !m.clock().Before(RenewAt(is.leaf)) {
		return true
	}
	a, b := slices.Clone(is.leaf.DNSNames), slices.Clone(c.Domains)
	slices.Sort(a)
	slices.Sort(b)
	return !slices.Equal(a, b)
}

// List returns all certificates with their status.
func (m *Manager) List() []Status {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	states, now := m.states(), m.clock()
	out := []Status{}
	for _, c := range m.list {
		s := Status{Cert: c, State: states[c.ID]}
		tok, _ := m.store.GetSecret(tokenKey + c.ID)
		s.TokenSet = tok != ""
		is := m.have[c.ID]
		if is != nil {
			s.NotBefore, s.NotAfter, s.RenewAt, s.Test = is.leaf.NotBefore, is.leaf.NotAfter, RenewAt(is.leaf), is.staging
			s.Issuer = strings.TrimSpace(strings.Join(is.leaf.Issuer.Organization, " ") + " " + is.leaf.Issuer.CommonName)
		}
		switch {
		case m.busy == c.ID:
			s.Status = "issuing"
		case is == nil && s.Error != "":
			s.Status = "error"
		case is == nil:
			s.Status = "pending"
		case now.After(is.leaf.NotAfter):
			s.Status = "expired"
		case s.Error != "":
			s.Status = "expiring"
		case m.due(c) || s.Force:
			s.Status = "pending"
		default:
			s.Status = "valid"
		}
		out = append(out, s)
	}
	return out
}

// Run issues and renews until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		for m.step(ctx) {
		}
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		case <-time.After(5 * time.Minute):
		}
	}
}

// step handles the next certificate that is due; false: nothing to do.
func (m *Manager) step(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	m.mu.Lock()
	states := m.states()
	var c Cert
	for _, x := range m.list {
		if st := states[x.ID]; (st.Force || m.due(x)) && !m.clock().Before(st.NextTry) {
			c = x
			break
		}
	}
	if c.ID == "" {
		m.mu.Unlock()
		return false
	}
	m.busy = c.ID
	key, err := m.accountKey()
	token, terr := m.store.GetSecret(tokenKey + c.ID)
	m.mu.Unlock()

	var raw string
	if err = errors.Join(err, terr); err == nil {
		slog.Info("certificates: ordering", "domains", strings.Join(c.Domains, ","), "check", c.Challenge, "test", c.Staging)
		raw, err = m.issue(ctx, c, key, token)
	}

	m.mu.Lock()
	m.busy = ""
	if ctx.Err() != nil { // shutting down: not a failure
		m.mu.Unlock()
		return false
	}
	st := State{LastTry: m.clock()}
	if err == nil {
		var is *issued
		if is, err = parsePair(raw); err == nil {
			m.have[c.ID] = is // used even if the database cannot be written
			err = m.store.SetSecret(pairKey+c.ID, raw)
		}
	}
	if err != nil {
		st.Error, st.Fails = err.Error(), states[c.ID].Fails+1
		// 5 min, 10, 20 … at most 12 h (Let's Encrypt: 5 failures per name and hour)
		st.NextTry = st.LastTry.Add(min(5*time.Minute<<min(st.Fails-1, 10), 12*time.Hour))
		slog.Warn("certificates: not issued", "domains", strings.Join(c.Domains, ","), "error", err, "next_try", st.NextTry.Format(time.DateTime))
	} else {
		slog.Info("certificates: issued", "domains", strings.Join(c.Domains, ","), "valid_until", m.have[c.ID].leaf.NotAfter.Format(time.DateOnly))
	}
	if serr := m.setState(c.ID, st); serr != nil {
		slog.Error("certificates: state not saved", "error", serr)
		m.mu.Unlock()
		return false // no fast loop of orders
	}
	m.mu.Unlock()
	if err == nil && m.OnChange != nil {
		m.OnChange()
	}
	return true
}

// issue returns the new pair as JSON.
func (m *Manager) issue(ctx context.Context, c Cert, key crypto.Signer, token string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	o := IssueOptions{AccountKey: key, Directory: m.Directory, HTTPClient: m.HTTPClient, Domains: c.Domains, Alias: c.Alias, Wait: m.Wait}
	if o.Directory == "" {
		o.Directory = LetsEncryptURL
		if c.Staging {
			o.Directory = LetsEncryptStagingURL
		}
	}
	if c.Challenge == "dns" {
		p, err := NewDNSProvider(DNSOptions{Provider: c.Provider, Token: token, Hook: c.Hook, APIBase: m.APIBase}, m.HTTPClient)
		if err != nil {
			return "", err
		}
		o.DNS = p
	} else if http01Shared.Load() == 0 {
		lc := net.ListenConfig{Control: m.Control}
		ln, err := lc.Listen(ctx, "tcp4", m.HTTPListen)
		if err != nil {
			return "", fmt.Errorf("the HTTP check needs TCP port 80 on this box: %w", err)
		}
		srv := &http.Server{Handler: HTTP01Handler(nil), ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
	}
	cp, kp, err := Issue(ctx, o)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(pair{Cert: string(cp), Key: string(kp), Staging: c.Staging})
	return string(b), err
}

func (m *Manager) accountKey() (crypto.Signer, error) {
	// not readable (a backup of another box): a new account does as well
	if v, err := m.store.GetSecret(acctKey); err == nil {
		if blk, _ := pem.Decode([]byte(v)); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return k, m.store.SetSecret(acctKey, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
}
