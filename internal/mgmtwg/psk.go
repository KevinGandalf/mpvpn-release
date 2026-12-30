package mgmtwg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/pskservice"
)

// Preshared-key service of the road-warrior access (protocol and client:
// internal/pskservice). It listens only on the box's address in the tunnel,
// TCP, same port number as the WireGuard server.
//
// A device that asks gets a second WireGuard peer: its new key plus a random
// PSK that exists only in memory. The peer of the device file stays, so the
// device can always come back with its file (after a restart of either side).
// Both peers share the device's address; WireGuard gives an address to one
// peer only, so the peer with the newest handshake owns it (pskReconcile).

const (
	pskKeySecret = "rw_wg_psk_key"
	pskRenew     = time.Hour   // how often devices fetch a new key
	pskPending   = time.Minute // unused registrations are dropped
)

// How fast the address follows a new handshake: quick while a device is about
// to switch (packets in between are lost), otherwise only for devices that
// come back with their file.
const (
	pskTick     = 25 * time.Millisecond
	pskIdleTick = 500 * time.Millisecond
)

type ephPeer struct {
	pub, psk string // hex
	created  time.Time
}

// ephState is the short-lived side of one device.
type ephState struct {
	active, pending *ephPeer
	since           time.Time // active since
	rx, tx          int64     // traffic of short-lived peers that are gone
}

type pskServer struct {
	http *http.Server
	stop chan struct{}
}

// pskServiceKey returns the TLS key of the service (base64 PKCS#8), creating
// it on first use. The device files pin its public key, so it is kept.
func pskServiceKey(db Store) (string, error) {
	if k, _ := db.GetSecret(pskKeySecret); k != "" {
		return k, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return db.InitSecret(pskKeySecret, base64.StdEncoding.EncodeToString(der))
}

func pskCert(key string) (tls.Certificate, *x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pk, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	k, ok := pk.(*ecdsa.PrivateKey)
	if !ok {
		return tls.Certificate{}, nil, errors.New("psk service: not an ECDSA key")
	}
	// The certificate only carries the public key: no validity to manage.
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "psk"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)}
	c, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(c)
	return tls.Certificate{Certificate: [][]byte{c}, PrivateKey: k, Leaf: leaf}, leaf, err
}

// pskLine is the comment line for the device file ("" when the service is off).
func (c Config) pskLine() string {
	if !c.PSKService || c.PSKKey == "" {
		return ""
	}
	_, leaf, err := pskCert(c.PSKKey)
	if err != nil {
		return ""
	}
	return pskservice.Service{Addr: netip.AddrPortFrom(c.Address.Addr(), uint16(c.Port)), Pin: pskservice.Pin(leaf)}.Line()
}

func (s *Server) pskStartLocked(c Config) {
	s.pskErr = ""
	err := func() error {
		crt, _, err := pskCert(c.PSKKey)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp4", netip.AddrPortFrom(c.Address.Addr(), uint16(c.Port)).String())
		if err != nil {
			return err
		}
		tc := pskservice.TLSConfig()
		tc.Certificates = []tls.Certificate{crt}
		mux := http.NewServeMux()
		mux.HandleFunc("POST "+pskservice.Path, s.handlePSK)
		p := &pskServer{stop: make(chan struct{}), http: &http.Server{Handler: mux, ReadTimeout: 15 * time.Second,
			WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10,
			ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}}
		s.psk = p
		go p.http.Serve(tls.NewListener(ln, tc))
		go s.pskLoop(p.stop)
		return nil
	}()
	if err != nil {
		s.pskErr = "psk service: " + err.Error()
		slog.Error("wireguard server: preshared-key service", "interface", c.iface(), "error", err)
		return
	}
	slog.Info("wireguard server: preshared-key service up (TLS 1.3, X25519MLKEM768)", "interface", c.iface(), "tcp", c.Port)
}

func (s *Server) pskStopLocked() {
	if s.psk != nil {
		close(s.psk.stop)
		_ = s.psk.http.Close()
		s.psk = nil
	}
	s.pskErr = ""
}

func (s *Server) pskLoop(stop chan struct{}) {
	t := time.NewTicker(pskTick)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.mu.Lock()
			due := time.Since(last) >= pskIdleTick
			for _, st := range s.eph {
				due = due || st.pending != nil
			}
			if due && len(s.eph) > 0 && s.dev != nil {
				last = time.Now()
				s.pskReconcile(last)
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) handlePSK(w http.ResponseWriter, r *http.Request) {
	var req pskservice.Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || len(req.DeviceKey) != 32 || len(req.EphemeralKey) != 32 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	src, _ := netip.ParseAddrPort(r.RemoteAddr)
	ans, name, err := s.issuePSK(req, src.Addr().Unmap(), r.TLS)
	if err != nil {
		slog.Warn("wireguard server: preshared-key request refused", "from", src.Addr(), "error", err)
		http.Error(w, "refused", http.StatusForbidden) // no reason to the outside
		return
	}
	slog.Info("wireguard server: new preshared key issued", "device", name)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ans)
}

// issuePSK checks a request and adds the short-lived peer (still without an
// address: it gets that with its first handshake).
func (s *Server) issuePSK(req pskservice.Request, src netip.Addr, cs *tls.ConnectionState) (*pskservice.Response, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil || s.psk == nil {
		return nil, "", errors.New("service is off")
	}
	devKey := base64.StdEncoding.EncodeToString(req.DeviceKey)
	var p *Peer
	for i := range s.cfg.Peers {
		if s.cfg.Peers[i].PublicKey == devKey {
			p = &s.cfg.Peers[i]
		}
	}
	// WireGuard lets a device send only from its own address.
	if p == nil || p.IP != src.String() {
		return nil, "", errors.New("unknown device or wrong address")
	}
	static, err := base64.StdEncoding.DecodeString(p.PSK)
	if err != nil || len(static) != 32 {
		return nil, "", errors.New("device has no preshared key")
	}
	want, err := pskservice.ClientProof(cs, static, req.DeviceKey, req.EphemeralKey)
	if err != nil {
		return nil, "", err
	}
	if !hmac.Equal(want, req.Proof) {
		return nil, "", errors.New("wrong proof")
	}
	// The new key must be new: naming another device's key would replace that
	// device's PSK.
	eph := hex.EncodeToString(req.EphemeralKey)
	raw, err := s.dev.IpcGet()
	if err != nil {
		return nil, "", err
	}
	own, _ := PublicKey(s.cfg.PrivateKey)
	ownHex, _ := b64hex(own)
	if _, used := parsePeers(raw)[eph]; used || eph == ownHex || strings.Trim(eph, "0") == "" {
		return nil, "", errors.New("key is already in use")
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return nil, "", err
	}
	ans := &pskservice.Response{PSK: psk, RenewAfter: int(pskRenew / time.Second)}
	if ans.Proof, err = pskservice.ServerProof(cs, static, req.EphemeralKey, psk); err != nil {
		return nil, "", err
	}
	st := s.eph[devKey]
	if st == nil {
		st = &ephState{}
	}
	n := &ephPeer{pub: eph, psk: hex.EncodeToString(psk), created: time.Now()}
	u := ""
	if st.pending != nil {
		u = rmPeer(st.pending.pub)
	}
	if err := s.dev.IpcSet(u + fmt.Sprintf("public_key=%s\npreshared_key=%s\n", n.pub, n.psk)); err != nil {
		return nil, "", err
	}
	st.pending = n
	if s.eph == nil {
		s.eph = map[string]*ephState{}
	}
	s.eph[devKey] = st
	return ans, p.Name, nil
}

func rmPeer(pub string) string { return "public_key=" + pub + "\nremove=true\n" }

func ownIP(pub, ip string) string {
	return "public_key=" + pub + "\nupdate_only=true\nreplace_allowed_ips=true\nallowed_ip=" + ip + "/32\n"
}

// pskReconcile gives each device's address to the peer with the newest
// handshake and drops the short-lived peers that are replaced or unused.
func (s *Server) pskReconcile(now time.Time) {
	raw, err := s.dev.IpcGet()
	if err != nil {
		return
	}
	live := parsePeers(raw)
	for _, p := range s.cfg.Peers {
		st := s.eph[p.PublicKey]
		if st == nil {
			continue
		}
		dev, err := b64hex(p.PublicKey)
		if err != nil {
			continue
		}
		hs := func(e *ephPeer) time.Time {
			if e == nil {
				return time.Time{}
			}
			return live[e.pub].LastHandshake
		}
		gone := func(e *ephPeer) string {
			st.rx += live[e.pub].RX
			st.tx += live[e.pub].TX
			return rmPeer(e.pub)
		}
		file := live[dev].LastHandshake
		u, what := "", ""
		switch n := hs(st.pending); {
		case !n.IsZero() && n.After(file) && n.After(hs(st.active)):
			u, what = ownIP(st.pending.pub, p.IP), "device uses the new preshared key"
			if st.active != nil {
				u += gone(st.active)
			}
			st.active, st.pending, st.since = st.pending, nil, now
		case st.pending != nil && now.Sub(st.pending.created) > pskPending:
			u, what = gone(st.pending), "preshared key not used by the device, dropped"
			st.pending = nil
		}
		if st.active != nil && file.After(hs(st.active)) {
			u, what = u+ownIP(dev, p.IP)+gone(st.active), "device is back with the key of its file"
			st.active, st.since = nil, time.Time{}
		}
		if u == "" {
			continue
		}
		if err := s.dev.IpcSet(u); err != nil {
			slog.Error("wireguard server: preshared key", "device", p.Name, "error", err)
			continue
		}
		slog.Info("wireguard server: "+what, "device", p.Name)
	}
}

// peersUpdate is the UAPI text that changes the peers of the running device to
// those of c without touching the sessions of devices that stay.
func (s *Server) peersUpdate(c Config) (string, error) {
	keep := map[string]Peer{}
	for _, p := range c.Peers {
		keep[p.PublicKey] = p
	}
	var b strings.Builder
	for _, p := range s.cfg.Peers {
		n, ok := keep[p.PublicKey]
		st := s.eph[p.PublicKey]
		if st != nil && (!ok || !c.PSKService || n.PSK != p.PSK) {
			for _, e := range []*ephPeer{st.active, st.pending} {
				if e != nil {
					b.WriteString(rmPeer(e.pub))
				}
			}
			delete(s.eph, p.PublicKey)
		}
		if !ok {
			h, err := b64hex(p.PublicKey)
			if err != nil {
				return "", err
			}
			b.WriteString(rmPeer(h))
		}
	}
	u, err := c.peersUAPI()
	if err != nil {
		return "", err
	}
	b.WriteString(u)
	for _, p := range c.Peers { // the address stays with the short-lived key
		if st := s.eph[p.PublicKey]; st != nil && st.active != nil {
			b.WriteString(ownIP(st.active.pub, p.IP))
		}
	}
	return b.String(), nil
}
