// Package mgmtwg is the optional management WireGuard: a small WireGuard
// server on the box (interface mpvpn-mgmt) so the admin web interface and SSH
// can be reached from outside – only through this tunnel, never as an open
// port. Admin devices (laptop, phone) are peers; each gets its own key and a
// /32 address. The tunnel's addresses count as local, so the admin UI answers
// them like the LAN; optionally the admin UI answers ONLY them (LAN locked).
package mgmtwg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Interface is the name of the management tunnel interface.
const Interface = "mpvpn-mgmt"

// Peer is one admin device.
type Peer struct {
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"` // base64
	IP        string    `json:"ip"`         // address in the management network
	Created   time.Time `json:"created"`
	// PSK is the device's preshared key (base64, road-warrior access only).
	// It is never part of the JSON peer list: the store keeps it encrypted.
	PSK string `json:"-"`
}

// Config of the management tunnel (or of the road-warrior access, which runs
// the same server on its own interface).
type Config struct {
	Enabled    bool
	Interface  string       // default mpvpn-mgmt
	MTU        int          // default 1420
	Port       int          // UDP port (forward it on the router)
	Address    netip.Prefix // box address and network, e.g. 10.255.77.1/24
	PrivateKey string       // base64
	Endpoint   string       // public host[:port] for the client files
	Mark       uint32       // fwmark so replies bypass the VPN capture
	AdminPort  int          // admin UI port, for the client files
	ClientDNS  string       // road warrior: DNS server for the client files (default: box address)
	Keepalive  int          // road warrior: PersistentKeepalive in the client files (0 = off)
	Peers      []Peer
	// PSKService: devices can fetch fresh preshared keys inside the tunnel
	// (road warrior, see psk.go). PSKKey is its TLS key.
	PSKService bool
	PSKKey     string
}

// PeerStatus for the admin UI.
type PeerStatus struct {
	Peer
	LastHandshake time.Time `json:"last_handshake,omitzero"`
	Endpoint      string    `json:"endpoint,omitempty"`
	RX            int64     `json:"rx"`
	TX            int64     `json:"tx"`
	// PSKRotated: since when the device uses a preshared key from the service
	// (zero: the one of its file).
	PSKRotated time.Time `json:"psk_rotated,omitzero"`
}

// Status of the tunnel.
type Status struct {
	Running   bool         `json:"running"`
	Interface string       `json:"interface"`
	Address   string       `json:"address,omitempty"`
	Port      int          `json:"port,omitempty"`
	PublicKey string       `json:"public_key,omitempty"`
	Peers     []PeerStatus `json:"peers"`
	Error     string       `json:"error,omitempty"`
	// PSKService: the preshared-key service runs.
	PSKService bool   `json:"psk_service"`
	PSKError   string `json:"psk_error,omitempty"`
}

// Server runs the management tunnel.
type Server struct {
	mu  sync.Mutex
	cfg Config
	dev *device.Device
	tun tun.Device
	err string

	psk    *pskServer // nil: off
	pskErr string
	eph    map[string]*ephState // by the device's public key (base64)
}

// New returns a stopped server.
func New() *Server { return &Server{} }

// NewOn returns a stopped server for another interface (road warrior).
func NewOn(iface string) *Server { return &Server{cfg: Config{Interface: iface}} }

// NewKey returns a new WireGuard private key (base64).
func NewKey() (string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), nil
}

// PublicKey of a base64 private key.
func PublicKey(priv string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid WireGuard private key")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func b64hex(k string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid key %q", k)
	}
	return hex.EncodeToString(raw), nil
}

func (c Config) uapi(replacePeers bool) (string, error) {
	var b strings.Builder
	pk, err := b64hex(c.PrivateKey)
	if err != nil {
		return "", errors.New("management tunnel: invalid private key")
	}
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\n", pk, c.Port)
	if c.Mark != 0 {
		fmt.Fprintf(&b, "fwmark=%d\n", c.Mark)
	}
	if replacePeers {
		b.WriteString("replace_peers=true\n")
	}
	p, err := c.peersUAPI()
	if err != nil {
		return "", err
	}
	return b.String() + p, nil
}

func (c Config) peersUAPI() (string, error) {
	var b strings.Builder
	for _, p := range c.Peers {
		h, err := b64hex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("peer %s: %w", p.Name, err)
		}
		ip, err := netip.ParseAddr(p.IP)
		if err != nil {
			return "", fmt.Errorf("peer %s: address %q", p.Name, p.IP)
		}
		fmt.Fprintf(&b, "public_key=%s\n", h)
		if p.PSK != "" {
			ph, err := b64hex(p.PSK)
			if err != nil {
				return "", fmt.Errorf("peer %s: invalid preshared key", p.Name)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", ph)
		}
		fmt.Fprintf(&b, "replace_allowed_ips=true\nallowed_ip=%s/32\n", ip)
	}
	return b.String(), nil
}

func (c Config) iface() string {
	if c.Interface == "" {
		return Interface
	}
	return c.Interface
}

func (c Config) mtu() int {
	if c.MTU < 1280 || c.MTU > 1500 {
		return 1420
	}
	return c.MTU
}

// Apply starts, reconfigures or stops the tunnel.
func (s *Server) Apply(c Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !c.Enabled {
		s.stopLocked()
		s.cfg, s.err = c, ""
		return nil
	}
	if c.Port <= 0 || c.Port > 65535 || !c.Address.IsValid() || !c.Address.Addr().Is4() {
		s.err = c.iface() + ": port and IPv4 address/network are required"
		return errors.New(s.err)
	}
	restart := s.dev == nil || c.Address != s.cfg.Address || c.Port != s.cfg.Port || c.PrivateKey != s.cfg.PrivateKey ||
		c.iface() != s.cfg.iface() || c.mtu() != s.cfg.mtu() || c.Mark != s.cfg.Mark
	if restart {
		s.stopLocked()
		if err := s.startLocked(c); err != nil {
			s.err = err.Error()
			slog.Error("wireguard server: start failed", "interface", c.iface(), "error", err)
			return err
		}
		slog.Info("wireguard server up", "interface", c.iface(), "address", c.Address, "port", c.Port, "mtu", c.mtu(), "peers", len(c.Peers))
	} else {
		u, err := s.peersUpdate(c)
		if err == nil {
			err = s.dev.IpcSet(u)
		}
		if err != nil { // start over with exactly the configured peers
			s.eph = nil
			if u, err = c.uapi(true); err == nil {
				err = s.dev.IpcSet(u)
			}
		}
		if err != nil {
			s.err = err.Error()
			return err
		}
		slog.Info("wireguard server: peers updated", "interface", c.iface(), "peers", len(c.Peers))
	}
	if run := s.psk != nil; run != c.PSKService || c.PSKKey != s.cfg.PSKKey {
		s.pskStopLocked()
		if c.PSKService {
			s.pskStartLocked(c)
		}
	}
	s.cfg, s.err = c, ""
	return nil
}

func (s *Server) startLocked(c Config) error {
	ifn := c.iface()
	t, err := tun.CreateTUN(ifn, c.mtu())
	if err != nil {
		return fmt.Errorf("create %s: %w", ifn, err)
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ifn+" "))
	u, err := c.uapi(false)
	if err == nil {
		err = dev.IpcSet(u)
	}
	if err == nil {
		err = dev.Up()
	}
	if err == nil {
		err = ipCmd("addr", "replace", c.Address.String(), "dev", ifn)
	}
	if err == nil {
		err = ipCmd("link", "set", ifn, "mtu", strconv.Itoa(c.mtu()), "up")
	}
	if err != nil {
		dev.Close()
		return err
	}
	s.dev, s.tun = dev, t
	return nil
}

func (s *Server) stopLocked() {
	s.pskStopLocked()
	s.eph = nil
	if s.dev != nil {
		s.dev.Close() // closes the TUN as well
		s.dev, s.tun = nil, nil
		slog.Info("wireguard server down", "interface", s.cfg.iface())
	}
}

// Fail stops the tunnel and shows why it may not run.
func (s *Server) Fail(reason string) {
	s.mu.Lock()
	s.stopLocked()
	s.err = reason
	s.mu.Unlock()
}

// Close stops the tunnel.
func (s *Server) Close() { s.mu.Lock(); s.stopLocked(); s.mu.Unlock() }

var ipCmd = func(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %s: %w", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

// Status reports the tunnel and its peers (last handshake, traffic).
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Running: s.dev != nil, Interface: s.cfg.iface(), Error: s.err, PSKService: s.psk != nil, PSKError: s.pskErr, Peers: []PeerStatus{}}
	if s.cfg.Enabled {
		st.Address, st.Port = s.cfg.Address.String(), s.cfg.Port
		st.PublicKey, _ = PublicKey(s.cfg.PrivateKey)
	}
	live := map[string]PeerStatus{}
	if s.dev != nil {
		if raw, err := s.dev.IpcGet(); err == nil {
			live = parsePeers(raw)
		}
	}
	for _, p := range s.cfg.Peers {
		ps := PeerStatus{Peer: p}
		if h, err := b64hex(p.PublicKey); err == nil {
			if l, ok := live[h]; ok {
				ps.LastHandshake, ps.Endpoint, ps.RX, ps.TX = l.LastHandshake, l.Endpoint, l.RX, l.TX
			}
			if e := s.eph[p.PublicKey]; e != nil {
				ps.RX, ps.TX = ps.RX+e.rx, ps.TX+e.tx
				if e.active != nil {
					l := live[e.active.pub]
					ps.LastHandshake, ps.Endpoint, ps.PSKRotated = l.LastHandshake, l.Endpoint, e.since
					ps.RX, ps.TX = ps.RX+l.RX, ps.TX+l.TX
				}
			}
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

func parsePeers(raw string) map[string]PeerStatus {
	out := map[string]PeerStatus{}
	var cur string
	var p PeerStatus
	flush := func() {
		if cur != "" {
			out[cur] = p
		}
	}
	for _, l := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur, p = v, PeerStatus{}
		case "endpoint":
			p.Endpoint = v
		case "last_handshake_time_sec":
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				p.LastHandshake = time.Unix(n, 0)
			}
		case "last_handshake_time_nsec":
			if n, _ := strconv.ParseInt(v, 10, 64); !p.LastHandshake.IsZero() {
				p.LastHandshake = p.LastHandshake.Add(time.Duration(n))
			}
		case "rx_bytes":
			p.RX, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			p.TX, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return out
}

// NextIP is the lowest free address in the management network (after the box).
func NextIP(network netip.Prefix, peers []Peer) (netip.Addr, error) {
	used := map[netip.Addr]bool{network.Addr(): true}
	for _, p := range peers {
		if a, err := netip.ParseAddr(p.IP); err == nil {
			used[a] = true
		}
	}
	for a := network.Masked().Addr().Next(); network.Contains(a); a = a.Next() {
		if !used[a] && a.Next().IsValid() && network.Contains(a.Next()) { // not the broadcast address
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("management network is full")
}

// ClientConfig is the wg-quick file for an admin device: only the management
// network goes through the tunnel (AllowedIPs), so its normal internet is
// untouched.
func ClientConfig(c Config, p Peer, priv string) string {
	srvPub, _ := PublicKey(c.PrivateKey)
	ep := c.Endpoint
	if ep == "" {
		ep = "YOUR-PUBLIC-ADDRESS"
	}
	if _, _, err := netSplit(ep); err != nil {
		ep = ep + ":" + strconv.Itoa(c.Port)
	}
	return fmt.Sprintf(`# MPVPN management access – %s
# Admin UI: https://%s:%s/   (only through this tunnel)
[Interface]
PrivateKey = %s
Address = %s/32

[Peer]
PublicKey = %s
AllowedIPs = %s
Endpoint = %s
PersistentKeepalive = 25
`, p.Name, c.Address.Addr(), strconv.Itoa(max(c.AdminPort, 1)), priv, p.IP, srvPub, c.Address.Masked(), ep)
}

func netSplit(hp string) (string, string, error) {
	i := strings.LastIndex(hp, ":")
	if i < 0 || strings.Count(hp, ":") > 1 {
		return "", "", errors.New("no port")
	}
	if _, err := strconv.Atoi(hp[i+1:]); err != nil {
		return "", "", err
	}
	return hp[:i], hp[i+1:], nil
}

// EncodePeers / DecodePeers: the peer list as stored (setting mgmt_wg_peers).
func EncodePeers(ps []Peer) string {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	b, _ := json.Marshal(ps)
	return string(b)
}

func DecodePeers(s string) []Peer {
	var ps []Peer
	if strings.TrimSpace(s) != "" {
		_ = json.Unmarshal([]byte(s), &ps)
	}
	return ps
}
