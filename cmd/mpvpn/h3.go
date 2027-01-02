package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/hy2"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/web"
)

// h3Access runs the road-warrior access hidden as HTTP/3 (internal/hy2).
// The server is restarted only when its options change; the device
// passwords are swapped live.
type h3Access struct {
	mu     sync.Mutex
	srv    *hy2.Server
	opts   hy2.Options
	key    string
	err    string
	hashes atomic.Pointer[map[string]string] // device → password hash
}

func (h *h3Access) auth(pw string) (string, bool) {
	m := h.hashes.Load()
	if m == nil || pw == "" {
		return "", false
	}
	want := mgmtwg.H3Hash(pw)
	dev, ok := "", false
	for name, hash := range *m { // constant time over all devices
		if subtle.ConstantTimeCompare([]byte(hash), []byte(want)) == 1 {
			dev, ok = name, true
		}
	}
	return dev, ok
}

// h3TokenName is the encrypted admin-database secret with the API token of
// the DNS provider (ACME dns-01).
const h3TokenName = "rw_h3_dns_token"

func h3Options(c *config.Config, db *store.Store) (hy2.Options, bool) {
	h := c.RoadWarrior.HTTP3.WithDefaults()
	tok := ""
	if db != nil {
		tok, _ = db.GetSecret(h3TokenName)
	}
	if tok == "" && h.DNSTokenFile != "" {
		if b, err := os.ReadFile(h.DNSTokenFile); err == nil {
			tok = strings.TrimSpace(string(b))
		} else {
			slog.Warn("http3 access: DNS token file", "error", err)
		}
	}
	self := h.Domain
	if self == "" {
		self = rwHost(c)
	}
	o := hy2.Options{
		Listen:       net.JoinHostPort("", strconv.Itoa(h.Port)),
		HTTPS:        h.HTTPSOn(),
		Domain:       h.Domain,
		CacheDir:     filepath.Join(statedir.Dir(), "h3"),
		Masquerade:   h.Masquerade,
		ErrorPage:    h.ErrorPage,
		ServerHeader: h.ServerHeader,
		Cert: hy2.CertOptions{
			Challenge: h.Challenge(),
			Email:     h.Email,
			Staging:   h.Staging,
			DNS:       hy2.DNSOptions{Provider: h.DNSProvider, Token: tok, Hook: h.DNSHook},
			CertFile:  h.CertFile,
			KeyFile:   h.KeyFile,
			SelfName:  self,
		},
		AllowLAN: c.RoadWarrior.LANAccess,
		Mark:     stack.PolicyMark,
	}
	// A certificate of the certificate management assigned to this access
	// replaces its own; until it is issued, one the access already has stays.
	if certMgr.Assigned(certs.UseH3, h.Domain) {
		get := func(name string) *tls.Certificate { return certMgr.For(certs.UseH3, name) }
		if get(h.Domain) != nil || hy2.CachedCertStatus(o).Error != "" {
			o.Cert.Managed = get
		}
	}
	return o, c.RoadWarrior.Enabled && h.Enabled
}

// rwHost is the public host name of the box from the road-warrior
// endpoint (without port), "" if unset.
func rwHost(c *config.Config) string {
	ep := c.RoadWarrior.Endpoint
	if host, _, err := net.SplitHostPort(ep); err == nil {
		return host
	}
	return ep
}

// h3Key changes whenever the server has to be restarted (the DNS token only
// as a hash).
func h3Key(o hy2.Options) string {
	o.Auth, o.Front = nil, nil
	managed := o.Cert.Managed != nil
	o.Cert.Managed = nil
	o.Cert.DNS.Token = fmt.Sprintf("%x", sha256.Sum256([]byte(o.Cert.DNS.Token)))
	return fmt.Sprintf("%+v managed:%v", o, managed)
}

// apply starts, restarts or stops the server for the live config.
func (h *h3Access) apply(c *config.Config, db *store.Store) {
	if h == nil || db == nil {
		return
	}
	m := mgmtwg.RWH3Hashes(db)
	h.hashes.Store(&m)
	o, on := h3Options(c, db)
	key := ""
	if on {
		key = h3Key(o)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if key == h.key && (h.srv != nil || !on) {
		return
	}
	if h.srv != nil {
		_ = h.srv.Close()
		h.srv = nil
	}
	h.key, h.err = key, ""
	if !on {
		return
	}
	o.Auth = h.auth
	if t := tgProxy.Load(); t != nil {
		o.Front = t.web.Handler
	}
	srv, err := hy2.Start(o)
	if err != nil {
		h.err = err.Error()
		slog.Error("http3 access: start failed", "error", err)
		return
	}
	h.srv, h.opts = srv, o
	if !c.TUN.CaptureDefault {
		slog.Warn("http3 access: tun.capture_default_route is off – connections of the devices leave over the WAN, not the uplinks")
	}
}

// H3Status for the admin UI.
func (h *h3Access) Status() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := map[string]any{"running": h.srv != nil, "error": h.err}
	if h.srv != nil {
		st["fingerprint"] = h.srv.Fingerprint()
		st["devices"] = h.srv.Devices()
		st["port"] = h.opts.Listen
		st["cert"] = h.srv.CertStatus()
	}
	return st
}

// Fingerprint of the self-signed certificate ("" = real certificate or off).
func (h *h3Access) Fingerprint() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv == nil {
		return ""
	}
	return h.srv.Fingerprint()
}

func (h *h3Access) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		_ = h.srv.Close()
		h.srv = nil
	}
}

// h3Iface keeps a nil *h3Access a nil interface for the admin UI.
func h3Iface(h *h3Access) web.HTTP3Access {
	if h == nil {
		return nil
	}
	return h
}
