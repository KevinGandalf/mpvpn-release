package uplink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/openvpn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// IsOpenVPN reports whether an uplink configuration is an .ovpn profile.
func IsOpenVPN(conf string) bool { return openvpn.IsProfile(conf) }

// OVPNUplink is an OpenVPN connection driven by MPVPN's own client: the
// packets of a userspace network stack go through the OpenVPN data channel,
// exactly as WireGuard uplinks do it. No openvpn binary, no TUN device.
type OVPNUplink struct {
	tunnel
	cfg  *openvpn.Config
	mtu  int
	opts openvpn.Options

	mu      sync.Mutex
	sess    *openvpn.Session
	dev     tun.Device
	local   netip.Addr
	closed  bool
	stop    chan struct{}
	heals   atomic.Int32
	lastErr atomic.Value // string
	pushed  atomic.Value // openvpn.Pushed
}

// OVPNDialer replaces the dialer for the outer connections to OpenVPN
// servers (tests). nil: fwmarked sockets, like WireGuard's.
var OVPNDialer func(ctx context.Context, network, addr string) (net.Conn, error)

// ovpnTest holds test-only overrides.
var ovpnTest struct {
	renegotiate time.Duration
	noKeyExport bool
}

// NewOVPNUplink parses the profile and starts connecting in the background:
// the uplink is not healthy until the tunnel is up and a probe succeeded.
func NewOVPNUplink(name, profile string, mtu, weight int, requirePQ bool) (*OVPNUplink, error) {
	cfg, err := openvpn.Parse(profile)
	if err != nil {
		return nil, err
	}
	if mtu <= 0 || mtu > 1500 {
		mtu = 1420
	}
	u := &OVPNUplink{cfg: cfg, mtu: mtu, stop: make(chan struct{})}
	u.init(name, weight)
	dial := OVPNDialer
	if dial == nil {
		// Like WireGuard's UDP: marked sockets leave outside the tunnel
		// (fwmark -> main, allowed by the kill switch), and the server's
		// host name is resolved the same way.
		d := &net.Dialer{Control: markSocket, Resolver: endpointResolver, Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	u.opts = openvpn.Options{
		Dialer:           dial,
		OnPacket:         u.fromTunnel,
		Logger:           slog.Default().With("uplink", name),
		RenegotiateAfter: ovpnTest.renegotiate,
		NoKeyExport:      ovpnTest.noKeyExport,
		RequirePQ:        requirePQ,
	}
	if len(cfg.Unsupported) > 0 {
		slog.Info("openvpn: profile directives ignored", "uplink", name, "directives", cfg.Unsupported)
	}
	go u.run()
	return u, nil
}

// stableSession: a session that lasted this long resets the reconnect backoff.
var stableSession = 30 * time.Second

// run keeps the session up: connect, pump packets, reconnect with backoff.
func (u *OVPNUplink) run() {
	backoff := time.Second
	for {
		select {
		case <-u.stop:
			return
		default:
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-u.stop:
			case <-ctx.Done():
			}
			cancel()
		}()
		s, err := openvpn.Dial(ctx, u.cfg, u.opts)
		cancel()
		if err != nil {
			u.lastErr.Store(err.Error())
			slog.Warn("openvpn: connect failed", "uplink", u.name, "error", err, "retry_in", backoff)
			if !u.sleep(backoff) {
				return
			}
			if errors.Is(err, openvpn.ErrAuthFailed) {
				backoff = 5 * time.Minute // do not hammer a provider with wrong credentials
			} else if backoff *= 2; backoff > 15*time.Second {
				backoff = 15 * time.Second // a gateway wants its uplink back soon
			}
			continue
		}
		p := s.Pushed()
		u.pushed.Store(p)
		u.lastErr.Store("")
		if err := u.attach(s, p); err != nil {
			slog.Warn("openvpn: network stack", "uplink", u.name, "error", err)
			s.Close()
			if !u.sleep(backoff) {
				return
			}
			continue
		}
		slog.Info("openvpn: connected", "uplink", u.name, "remote", p.Remote.String(), "ip", p.LocalIP, "cipher", p.Cipher, "ekm", p.EKM, "key_exchange", p.Group, "post_quantum", p.PQ)
		u.Kick() // probe now instead of waiting for the next interval
		since := time.Now()
		select {
		case <-u.stop:
			s.Close()
			return
		case <-s.Done():
		}
		u.lastErr.Store(s.Err().Error())
		u.heals.Add(1)
		u.Kick()
		// A session that ends right after connecting (the server drops it, e.g.
		// another client with the same certificate) must not turn into a tight
		// reconnect loop: keep backing off until a session lasts.
		if time.Since(since) >= stableSession {
			backoff = time.Second
			slog.Warn("openvpn: connection lost – reconnecting", "uplink", u.name, "error", s.Err())
			continue
		}
		slog.Warn("openvpn: connection lost right after connecting – reconnecting", "uplink", u.name, "error", s.Err(), "lasted", time.Since(since).Round(time.Millisecond), "retry_in", backoff)
		if !u.sleep(backoff) {
			return
		}
		if backoff *= 2; backoff > 15*time.Second {
			backoff = 15 * time.Second
		}
	}
}

func (u *OVPNUplink) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-u.stop:
		return false
	case <-t.C:
		return true
	}
}

// attach connects a session to the network stack. The stack is kept across
// reconnects as long as the server assigns the same address (connections
// survive a short outage); a new address needs a new stack.
func (u *OVPNUplink) attach(s *openvpn.Session, p openvpn.Pushed) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	if len(p.DNS) > 0 {
		u.setDNS(net.JoinHostPort(p.DNS[0].String(), "53"))
	}
	if u.dev == nil || u.local != p.LocalIP {
		// resolver for host names dialled through the tunnel: the provider's
		// (pushed), else the one WireGuard uplinks use
		dns := p.DNS
		if len(dns) == 0 {
			dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		}
		dev, n, err := netstack.CreateNetTUN([]netip.Addr{p.LocalIP}, dns, u.mtu)
		if err != nil {
			return err
		}
		old := u.dev
		u.dev, u.local = dev, p.LocalIP
		u.net.Store(n)
		if old != nil {
			_ = old.Close()
		}
		go u.toTunnel(dev)
	}
	u.sess = s
	return nil
}

// toTunnel reads packets the network stack sends and puts them into the
// current session.
func (u *OVPNUplink) toTunnel(dev tun.Device) {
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
		s := u.sess
		u.mu.Unlock()
		if s == nil {
			continue
		}
		_ = s.WritePacket(bufs[0][:sizes[0]])
	}
}

// fromTunnel hands a packet from the server to the network stack.
func (u *OVPNUplink) fromTunnel(ip []byte) {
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

// maybeHeal: the reconnect loop heals OpenVPN uplinks whose session ended
// (ping-restart, errors). A session that is still open but has not heard
// from the server for a while is dead too – reconnect it right away instead
// of waiting for ping-restart. When the server's pings still arrive, failed
// probes mean the problem is behind the server; reconnecting would not help.
func (u *OVPNUplink) maybeHeal(failThreshold int) {
	if u.healthy.Load() || int(u.fails.Load()) < failThreshold {
		return
	}
	u.mu.Lock()
	s := u.sess
	u.mu.Unlock()
	if s != nil && s.Err() == nil && s.SinceReceive() > ovpnSilence {
		slog.Warn("openvpn: no packets from the server – reconnecting", "uplink", u.name, "silent_for", s.SinceReceive().Round(time.Second))
		s.Close()
	}
}

// ovpnSilence: servers ping at least every 10 s (keepalive 10 60).
var ovpnSilence = 25 * time.Second

// Heals counts reconnects.
func (u *OVPNUplink) Heals() int { return int(u.heals.Load()) }

// Status describes the connection for the admin UI.
func (u *OVPNUplink) Status() map[string]any {
	st := map[string]any{"type": "openvpn"}
	if p, ok := u.pushed.Load().(openvpn.Pushed); ok {
		st["remote"] = p.Remote.String()
		st["ip"] = p.LocalIP.String()
		st["cipher"] = p.Cipher
		st["group"] = p.Group
		st["pq"] = p.PQ
	}
	if u.opts.RequirePQ {
		st["pq_required"] = true
	}
	if e, _ := u.lastErr.Load().(string); e != "" {
		st["error"] = e
	}
	return st
}

func (u *OVPNUplink) Close() error {
	u.stopHealth()
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	close(u.stop)
	s, dev := u.sess, u.dev
	u.mu.Unlock()
	if s != nil {
		s.Close()
	}
	if dev != nil {
		_ = dev.Close()
	}
	return nil
}

func (u *OVPNUplink) String() string { return fmt.Sprintf("openvpn uplink %s", u.name) }
