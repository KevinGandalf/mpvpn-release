package main

import (
	"crypto/subtle"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"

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

func h3Options(c *config.Config) (hy2.Options, bool) {
	h := c.RoadWarrior.HTTP3.WithDefaults()
	return hy2.Options{
		Listen:     net.JoinHostPort("", strconv.Itoa(h.Port)),
		HTTPS:      h.HTTPSOn(),
		Domain:     h.Domain,
		CacheDir:   filepath.Join(statedir.Dir(), "h3"),
		Masquerade: h.Masquerade,
		AllowLAN:   c.RoadWarrior.LANAccess,
		Mark:       stack.PolicyMark,
	}, c.RoadWarrior.Enabled && h.Enabled
}

// apply starts, restarts or stops the server for the live config.
func (h *h3Access) apply(c *config.Config, db *store.Store) {
	if h == nil || db == nil {
		return
	}
	m := mgmtwg.RWH3Hashes(db)
	h.hashes.Store(&m)
	o, on := h3Options(c)
	key := ""
	if on {
		key = o.Listen + "|" + strconv.FormatBool(o.HTTPS) + "|" + o.Domain + "|" + o.Masquerade + "|" + strconv.FormatBool(o.AllowLAN)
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
