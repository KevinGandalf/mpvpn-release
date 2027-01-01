package uplink

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	ipsec "github.com/n0madic/go-ipsec"
	tun2net "github.com/n0madic/go-tun2net"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// IsIPsec reports whether an uplink configuration is an IKEv2 profile.
func IsIPsec(conf string) bool { return ikev2conf.IsProfile(conf) }

// IPsecUplink is an IPsec/IKEv2 connection run entirely in userspace by
// go-ipsec (IKEv2 control plane + ESP data plane, NAT-T always on). The
// decrypted IP packets go into this uplink's own gVisor network stack – the
// same model as the WireGuard and OpenVPN uplinks – so connections to the
// provider are made by gVisor (one TCP fingerprint for every uplink type) and
// only marked UDP (port 500/4500) leaves the host. No strongSwan, no kernel
// XFRM, no TUN device. docs/ipsec-ikev2.md.
type IPsecUplink struct {
	tunnel
	cfg  *ikev2conf.Config
	mtu  int
	icfg ipsec.Config

	mu      sync.Mutex
	client  *ipsec.Client
	dev     tun.Device
	local   netip.Addr
	out     net.Conn // go-ipsec's outbound packet pipe (TunnelConn)
	detach  []func()
	closed  bool
	stop    chan struct{}
	dead    chan struct{} // closed to ask run() for a full redial
	heals   atomic.Int32
	lastErr atomic.Value // string
	info    atomic.Value // ipsecInfo
}

type ipsecInfo struct {
	Server  string
	LocalIP string
	DNS     []string
	Since   time.Time
}

// IPsecDialer opens the outer UDP socket (tests). nil: an unconnected UDP
// socket with MPVPN's fwmark, like WireGuard's – it leaves outside the
// tunnels and the kill switch lets it out.
var IPsecDialer func(ctx context.Context, network, addr string) (net.PacketConn, error)

type packetDialerFunc func(ctx context.Context, network, addr string) (net.PacketConn, error)

func (f packetDialerFunc) DialPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	return f(ctx, network, addr)
}

func markedPacketDialer(ctx context.Context, network, _ string) (net.PacketConn, error) {
	if network == "udp" {
		network = "udp4" // IPv6 stays off on MPVPN hosts
	}
	lc := net.ListenConfig{Control: markSocket}
	return lc.ListenPacket(ctx, network, ":0")
}

// NewIPsecUplink parses the profile and starts connecting in the background:
// the uplink is not healthy until the tunnel is up and a probe succeeded.
//
// requirePQ (the uplink's "PQ required" switch) overrides the profile's
// PQ = auto|off with require.
func NewIPsecUplink(name, conf string, mtu, weight int, requirePQ bool) (*IPsecUplink, error) {
	cfg, err := ikev2conf.Parse(conf)
	if err != nil {
		return nil, err
	}
	if requirePQ {
		cfg.PQ = "require"
	}
	if cfg.MTU > 0 {
		mtu = cfg.MTU
	}
	if mtu <= 0 || mtu > 1500 {
		mtu = 1400 // ESP-in-UDP overhead is larger than WireGuard's
	}
	u := &IPsecUplink{cfg: cfg, mtu: mtu, stop: make(chan struct{})}
	u.init(name, weight)
	u.icfg, err = buildIPsecConfig(cfg, mtu, slog.Default().With("uplink", name))
	if err != nil {
		return nil, err
	}
	if len(cfg.Unknown) > 0 {
		slog.Info("ipsec: profile keys ignored", "uplink", name, "keys", cfg.Unknown)
	}
	go u.run()
	return u, nil
}

func buildIPsecConfig(c *ikev2conf.Config, mtu int, log *slog.Logger) (ipsec.Config, error) {
	ic := ipsec.Config{Server: c.Server, MTU: uint32(mtu), Logger: log}
	no := false
	ic.RequestIPv6 = &no // IPv6 stays off on MPVPN hosts
	dial := IPsecDialer
	if dial == nil {
		dial = markedPacketDialer
	}
	ic.Transport = packetDialerFunc(dial)
	if c.RemoteID != "" {
		ic.RemoteID = identity(c.RemoteID)
	}
	if c.LocalID != "" {
		ic.LocalID = identity(c.LocalID)
	}
	if c.EAP() {
		ic.EAP = ipsec.EAPMSCHAPv2{Username: c.Username, Password: c.Password}
		if len(c.CAs) > 0 {
			pool := x509.NewCertPool()
			for _, ca := range c.CAs {
				pool.AddCert(ca)
			}
			ic.RootCAs = pool
		} else if c.RemoteID == "" {
			// System roots vouch for millions of names. Without a name to compare,
			// anyone on the way with any public certificate could pose as the
			// server and collect the MSCHAPv2 login, so the server address counts.
			host, _, err := net.SplitHostPort(c.Server)
			if err != nil {
				return ic, err
			}
			ic.RemoteID = identity(host)
		}
	} else {
		ic.PSK = c.PSK
	}
	for _, s := range c.Ciphers {
		var cs ipsec.CipherSuite
		switch s {
		case "aes256gcm":
			cs = ipsec.CipherSuiteAESGCM256
		case "chacha20poly1305":
			cs = ipsec.CipherSuiteChaCha20Poly1305
		case "aes256cbc-sha256":
			cs = ipsec.CipherSuiteAESCBC256SHA256
		default:
			return ic, fmt.Errorf("cipher %q", s)
		}
		ic.ESPCipherSuites = append(ic.ESPCipherSuites, cs)
		ic.IKECipherSuites = append(ic.IKECipherSuites, cs)
	}
	// Hybrid post-quantum IKE SA: ML-KEM as additional key exchange (RFC 9370
	// over IKE_INTERMEDIATE). auto offers it with classic fallback proposals.
	if c.PQMode() != "off" {
		ic.PostQuantum = ipsec.KeyExchangeMLKEM768
		if c.PQKEM() == "mlkem1024" {
			ic.PostQuantum = ipsec.KeyExchangeMLKEM1024
		}
		ic.PostQuantumRequired = c.PQMode() == "require"
	}
	return ic, nil
}

// identity: an IPv4 address, an e-mail (contains @) or a FQDN.
func identity(s string) ipsec.Identity {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return ipsec.IPv4(a)
	}
	if strings.Contains(s, "@") {
		return ipsec.Email(s)
	}
	return ipsec.FQDN(s)
}

// resolveServer turns a host name into an IPv4 address with the resolver the
// WireGuard endpoints use (go-ipsec would otherwise ask the system resolver,
// which on an MPVPN host is MPVPN itself – through a tunnel that might be
// this one).
func resolveServer(ctx context.Context, server string) (string, error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return "", err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(a.String(), port), nil
	}
	ips, err := endpointResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("resolve %s: %v", host, err)
	}
	return net.JoinHostPort(ips[0].Unmap().String(), port), nil
}

// run keeps the tunnel up: dial, attach to the network stack, wait until the
// uplink is torn down or declared dead, redial with backoff. go-ipsec's own
// auto-reconnect handles short outages (DPD, NAT timeout) in place; run only
// redials when that does not recover (maybeHeal) or the first dial fails.
func (u *IPsecUplink) run() {
	backoff := time.Second
	for {
		select {
		case <-u.stop:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		go func() {
			select {
			case <-u.stop:
			case <-ctx.Done():
			}
			cancel()
		}()
		ic := u.icfg
		srv, err := resolveServer(ctx, ic.Server)
		var c *ipsec.Client
		if err == nil {
			ic.Server = srv
			c, err = ipsec.Dial(ctx, ic)
		}
		cancel()
		if err != nil {
			u.lastErr.Store(err.Error())
			slog.Warn("ipsec: connect failed", "uplink", u.name, "error", err, "retry_in", backoff)
			if !u.sleep(backoff) {
				return
			}
			if isAuthError(err) {
				backoff = 5 * time.Minute // do not hammer a provider with wrong credentials
			} else if backoff *= 2; backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
			continue
		}
		dead := make(chan struct{})
		if err := u.attach(c, dead); err != nil {
			slog.Warn("ipsec: network stack", "uplink", u.name, "error", err)
			_ = c.Close()
			if !u.sleep(backoff) {
				return
			}
			continue
		}
		u.lastErr.Store("")
		backoff = time.Second
		cfg := c.Tunnel().Config()
		kx, pq := c.KeyExchange()
		slog.Info("ipsec: connected", "uplink", u.name, "server", srv, "ip", cfg.LocalIP, "dns", cfg.DNS, "key_exchange", kx, "post_quantum", pq)
		u.Kick()
		select {
		case <-u.stop:
			return // Close tears the client down
		case <-dead:
		}
		u.heals.Add(1)
		u.detachClient()
		_ = c.Close()
		slog.Warn("ipsec: tunnel dead – redialling", "uplink", u.name)
		if !u.sleep(time.Second) {
			return
		}
	}
}

func isAuthError(err error) bool {
	s := strings.ToUpper(err.Error())
	return strings.Contains(s, "AUTHENTICATION_FAILED") || strings.Contains(s, "EAP FAILURE") || strings.Contains(s, "EAP-FAILURE") ||
		// PQ = require against a server without ML-KEM: a configuration
		// problem, retrying fast does not help either
		strings.Contains(s, "DID NOT ACCEPT THE POST-QUANTUM")
}

func (u *IPsecUplink) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-u.stop:
		return false
	case <-t.C:
		return true
	}
}

// attach wires a connected client to a (new) network stack: outbound packets
// of the stack go to the client's TunnelConn, inbound ones from SetInbound
// into the stack. A go-ipsec in-place reconnect (OnReconfigure) gets a fresh
// stack too: the server session is new, old connections are gone anyway.
func (u *IPsecUplink) attach(c *ipsec.Client, dead chan struct{}) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	t := c.Tunnel()
	if err := u.newStackLocked(t.Config()); err != nil {
		return err
	}
	u.client, u.out, u.dead = c, t.TunnelConn(), dead
	u.detach = []func(){
		t.SetInbound(u.fromTunnel),
		t.OnReconfigure(func(cfg tun2net.TunConfig) {
			u.mu.Lock()
			err := u.newStackLocked(cfg)
			u.mu.Unlock()
			u.heals.Add(1)
			if err != nil {
				slog.Warn("ipsec: network stack after reconnect", "uplink", u.name, "error", err)
				u.markDead()
				return
			}
			slog.Info("ipsec: reconnected in place", "uplink", u.name, "ip", cfg.LocalIP)
			u.Kick()
		}),
	}
	return nil
}

// newStackLocked builds the gVisor stack for an assignment (u.mu held).
func (u *IPsecUplink) newStackLocked(cfg tun2net.TunConfig) error {
	if !cfg.LocalIP.Is4() {
		return errors.New("server assigned no IPv4 address")
	}
	var dns []netip.Addr
	for _, a := range cfg.DNS {
		if a.Is4() {
			dns = append(dns, a)
		}
	}
	u.setDNS("")
	if len(dns) > 0 {
		u.setDNS(net.JoinHostPort(dns[0].String(), "53"))
	} else {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	mtu := u.mtu
	if cfg.MTU > 0 && int(cfg.MTU) < mtu {
		mtu = int(cfg.MTU)
	}
	dev, n, err := netstack.CreateNetTUN([]netip.Addr{cfg.LocalIP}, dns, mtu)
	if err != nil {
		return err
	}
	old := u.dev
	u.dev, u.local = dev, cfg.LocalIP
	u.net.Store(n)
	if old != nil {
		_ = old.Close()
	}
	var ds []string
	for _, a := range dns {
		ds = append(ds, a.String())
	}
	u.info.Store(ipsecInfo{Server: u.icfg.Server, LocalIP: cfg.LocalIP.String(), DNS: ds, Since: time.Now()})
	go u.toTunnel(dev)
	return nil
}

// toTunnel reads what the network stack sends and hands it to go-ipsec (one
// Write = one IP datagram, ESP-encrypted there).
func (u *IPsecUplink) toTunnel(dev tun.Device) {
	bufs := [][]byte{make([]byte, 65535)}
	sizes := []int{0}
	for {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		u.mu.Lock()
		out := u.out
		u.mu.Unlock()
		if out == nil {
			continue
		}
		_, _ = out.Write(bufs[0][:sizes[0]])
	}
}

// fromTunnel hands a decrypted packet to the network stack (go-ipsec reuses
// the slice after return, so it is copied).
func (u *IPsecUplink) fromTunnel(ip []byte) {
	u.mu.Lock()
	dev := u.dev
	u.mu.Unlock()
	if dev == nil {
		return
	}
	buf := make([]byte, len(ip))
	copy(buf, ip)
	_, _ = dev.Write([][]byte{buf}, 0)
}

func (u *IPsecUplink) markDead() {
	u.mu.Lock()
	d := u.dead
	u.dead = nil
	u.mu.Unlock()
	if d != nil {
		close(d)
	}
}

func (u *IPsecUplink) detachClient() {
	u.mu.Lock()
	ds := u.detach
	u.detach, u.out, u.client = nil, nil, nil
	u.mu.Unlock()
	for _, d := range ds {
		d()
	}
}

// ipsecSilence: with probes failing and nothing received from the server for
// this long, go-ipsec's in-place reconnect has not recovered – redial.
var ipsecSilence = 45 * time.Second

// maybeHeal: failed probes alone mean little (the problem may be behind the
// server); failed probes and no ESP from the server for a while mean the
// tunnel is dead.
func (u *IPsecUplink) maybeHeal(failThreshold int) {
	if u.healthy.Load() || int(u.fails.Load()) < failThreshold {
		return
	}
	u.mu.Lock()
	c := u.client
	u.mu.Unlock()
	if c == nil {
		return
	}
	last := c.LastDataInbound()
	if last.IsZero() {
		if i, ok := u.info.Load().(ipsecInfo); ok {
			last = i.Since
		}
	}
	if time.Since(last) > ipsecSilence {
		slog.Warn("ipsec: no packets from the server – redialling", "uplink", u.name, "silent_for", time.Since(last).Round(time.Second))
		u.markDead()
	}
}

// Heals counts reconnects (in place and full redials).
func (u *IPsecUplink) Heals() int { return int(u.heals.Load()) }

// Status describes the connection for the admin UI.
func (u *IPsecUplink) Status() map[string]any {
	st := map[string]any{"type": "ipsec", "auth": "eap-mschapv2"}
	if !u.cfg.EAP() {
		st["auth"] = "psk"
	}
	if u.cfg.RemoteID != "" {
		st["remote_id"] = u.cfg.RemoteID
	}
	if i, ok := u.info.Load().(ipsecInfo); ok {
		st["remote"] = i.Server
		st["ip"] = i.LocalIP
		st["dns"] = i.DNS
		st["since"] = i.Since.UTC().Format(time.RFC3339)
	}
	u.mu.Lock()
	c := u.client
	u.mu.Unlock()
	st["pq_mode"] = u.cfg.PQMode()
	st["pq_required"] = u.cfg.PQMode() == "require"
	if c != nil {
		// Same fields as OpenVPN: the dashboard shows the badge "PQ" or "no PQ"
		// with the key exchange (e.g. x25519+mlkem768) in the tooltip.
		if kx, pq := c.KeyExchange(); kx != "" {
			st["group"] = kx
			st["pq"] = pq
		}
		st["rx_drops"] = c.RxDrops()
		if t := c.LastDataInbound(); !t.IsZero() {
			st["last_rx"] = t.UTC().Format(time.RFC3339)
		}
	}
	if e, _ := u.lastErr.Load().(string); e != "" {
		st["error"] = e
	}
	return st
}

func (u *IPsecUplink) Close() error {
	u.stopHealth()
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	close(u.stop)
	c, dev := u.client, u.dev
	u.mu.Unlock()
	u.detachClient()
	if c != nil {
		_ = c.Close()
	}
	if dev != nil {
		_ = dev.Close()
	}
	return nil
}

func (u *IPsecUplink) String() string { return fmt.Sprintf("ipsec uplink %s", u.name) }

// IPsecProbe is the result of a connection test.
type IPsecProbe struct {
	Server  string   `json:"server"`
	LocalIP string   `json:"local_ip"`
	DNS     []string `json:"dns,omitempty"`
	Took    string   `json:"took"`
	// KeyExchange is the IKE SA's key exchange (e.g. x25519+mlkem768), PQ
	// whether it includes ML-KEM.
	KeyExchange string `json:"key_exchange,omitempty"`
	PQ          bool   `json:"pq"`
}

// ProbeIPsec connects with a profile (IKE_SA_INIT, IKE_AUTH, first Child
// SA), reports the assigned address and disconnects again. Used by the admin
// UI's "test connection" button; nothing is stored or routed.
func ProbeIPsec(ctx context.Context, conf string) (*IPsecProbe, error) {
	c, err := ikev2conf.Parse(conf)
	if err != nil {
		return nil, err
	}
	ic, err := buildIPsecConfig(c, 1400, slog.Default().With("probe", "ipsec"))
	if err != nil {
		return nil, err
	}
	no := false
	ic.AutoReconnect = &no
	start := time.Now()
	srv, err := resolveServer(ctx, ic.Server)
	if err != nil {
		return nil, err
	}
	ic.Server = srv
	cl, err := ipsec.Dial(ctx, ic)
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	tc := cl.Tunnel().Config()
	p := &IPsecProbe{Server: srv, LocalIP: tc.LocalIP.String(), Took: time.Since(start).Round(time.Millisecond).String()}
	p.KeyExchange, p.PQ = cl.KeyExchange()
	for _, a := range tc.DNS {
		p.DNS = append(p.DNS, a.String())
	}
	return p, nil
}
