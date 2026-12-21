package uplink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"golang.org/x/net/proxy"
)

// SOCKS5 proxy uplinks
//
// A proxy uplink sends its connections through a SOCKS5 proxy. With Via the
// proxy is reached through another uplink – its connections are made in that
// uplink's gVisor stack, inside the tunnel. That is Mullvad's SOCKS5 offer:
// every WireGuard relay runs a proxy (10.64.0.1:1080 for the own relay,
// <relay>-wg-socks5-NNN.relays.mullvad.net:1080 reachable from all other
// relays), so a "mullvad-fra" tunnel plus the SOCKS5 proxy of the Stockholm
// relay exits in Stockholm – multihop without a second WireGuard key. Without
// Via the proxy is reached over the WAN (any SOCKS5 provider); those sockets
// carry the MPVPN fwmark like every tunnel socket.
//
//	[SOCKS5]
//	Server   = se-sto-wg-socks5-001.relays.mullvad.net:1080
//	Via      = mullvad-fra
//	User     = …            (optional, RFC 1929)
//	Password = …
//	UDP      = auto         (auto: UDP ASSOCIATE, else through Via; proxy; via; off)
//
// TCP uses CONNECT, UDP uses UDP ASSOCIATE. A proxy without UDP support
// (UDP = auto finds out once) sends UDP flows through the Via uplink instead –
// still inside the tunnel, but exiting at Via's server – or, without Via,
// refuses them.

// ProxyConfig is a parsed [SOCKS5] section.
type ProxyConfig struct {
	Server   string
	Via      string
	User     string
	Password string
	UDP      string // auto, proxy, via, off
}

// IsProxy reports whether conf is a SOCKS5 proxy uplink.
func IsProxy(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		if strings.EqualFold(strings.TrimSpace(l), "[socks5]") {
			return true
		}
	}
	return false
}

// ParseProxy reads the [SOCKS5] section.
func ParseProxy(conf string) (*ProxyConfig, error) {
	c := &ProxyConfig{UDP: "auto"}
	in := false
	for _, raw := range strings.Split(strings.ReplaceAll(conf, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			in = strings.EqualFold(l, "[socks5]")
			if !in {
				return nil, fmt.Errorf("SOCKS5 uplink: unknown section %s", l)
			}
			continue
		}
		if !in {
			return nil, fmt.Errorf("SOCKS5 uplink: %q outside [SOCKS5]", l)
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return nil, fmt.Errorf("SOCKS5 uplink: line without '=': %q", l)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "server":
			c.Server = strings.TrimPrefix(strings.TrimPrefix(v, "socks5://"), "socks5h://")
		case "via":
			c.Via = v
		case "user", "username":
			c.User = v
		case "password", "pass":
			c.Password = v
		case "udp":
			c.UDP = strings.ToLower(v)
		default:
			return nil, fmt.Errorf("SOCKS5 uplink: unknown key %q (Server, Via, User, Password, UDP)", k)
		}
	}
	if c.Server == "" {
		return nil, errors.New("SOCKS5 uplink: Server = host:port is missing")
	}
	if _, _, err := net.SplitHostPort(c.Server); err != nil {
		return nil, fmt.Errorf("SOCKS5 uplink: Server %q: %v", c.Server, err)
	}
	if len(c.User) > 255 || len(c.Password) > 255 {
		return nil, errors.New("SOCKS5 uplink: user name and password at most 255 bytes each")
	}
	if strings.EqualFold(c.Via, "direct") {
		c.Via = ""
	}
	switch c.UDP {
	case "auto", "proxy", "via", "off":
	default:
		return nil, fmt.Errorf("SOCKS5 uplink: UDP = %q (auto, proxy, via, off)", c.UDP)
	}
	if c.UDP == "via" && c.Via == "" {
		return nil, errors.New("SOCKS5 uplink: UDP = via needs a Via uplink")
	}
	return c, nil
}

// Lookup finds a running uplink by name (set by main: the uplink set).
var Lookup func(name string) Uplink

// ProxyUplink is a SOCKS5 proxy, optionally reached through another uplink.
type ProxyUplink struct {
	tunnel
	cfg *ProxyConfig
	// base / baseUDP reach the proxy server another way than Via or the
	// WAN: client uplinks reach their client's SOCKS5 server inside its
	// network namespace (fremd.go).
	base    func(ctx context.Context, network, addr string) (net.Conn, error)
	baseUDP func(ctx context.Context) (net.PacketConn, error)
	udpOK   atomic.Int32 // 0 unknown, 1 the proxy relays UDP, 2 it does not
	closed  chan struct{}
	once    sync.Once
}

// NewProxyUplink starts a SOCKS5 proxy uplink (nothing is opened before the
// first connection; the health check finds out whether it works).
func NewProxyUplink(name, conf string, weight int) (*ProxyUplink, error) {
	c, err := ParseProxy(conf)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(c.Via, name) {
		return nil, errors.New("SOCKS5 uplink: Via must be another uplink")
	}
	u := &ProxyUplink{cfg: c, closed: make(chan struct{})}
	u.init(name, weight)
	u.healthy.Store(false)
	if c.UDP == "off" {
		u.udpOK.Store(2)
	}
	slog.Info("uplink: SOCKS5 proxy", "uplink", name, "server", c.Server, "via", orDirect(c.Via))
	return u, nil
}

func orDirect(v string) string {
	if v == "" {
		return "direct (WAN)"
	}
	return v
}

// Status for the admin UI.
func (u *ProxyUplink) Status() map[string]any {
	st := map[string]any{"type": "socks5", "server": u.cfg.Server, "via": orDirect(u.cfg.Via)}
	switch u.udpOK.Load() {
	case 1:
		st["udp"] = "proxy"
	case 2:
		if u.cfg.Via != "" && u.cfg.UDP != "off" {
			st["udp"] = "via " + u.cfg.Via
		} else {
			st["udp"] = "off"
		}
	}
	return st
}

// via returns the uplink the proxy is reached through (nil: direct).
func (u *ProxyUplink) via() (Uplink, error) {
	if u.cfg.Via == "" {
		return nil, nil
	}
	if Lookup == nil {
		return nil, errors.New("SOCKS5 uplink: uplink lookup not set")
	}
	v := Lookup(u.cfg.Via)
	if v == nil {
		return nil, fmt.Errorf("Via uplink %q is not running", u.cfg.Via)
	}
	if _, isProxy := v.(*ProxyUplink); isProxy {
		return nil, fmt.Errorf("Via uplink %q is a proxy itself – use a tunnel uplink", u.cfg.Via)
	}
	return v, nil
}

// forward dials the proxy server.
type forward struct{ u *ProxyUplink }

func (f forward) Dial(network, addr string) (net.Conn, error) {
	return f.DialContext(context.Background(), network, addr)
}

func (f forward) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.u.base != nil {
		return f.u.base(ctx, network, addr)
	}
	v, err := f.u.via()
	if err != nil {
		return nil, err
	}
	if v != nil {
		return v.DialContext(ctx, network, addr)
	}
	d := &net.Dialer{Control: markSocket, Resolver: endpointResolver, Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, addr)
}

func (u *ProxyUplink) auth() *proxy.Auth {
	if u.cfg.User == "" {
		return nil
	}
	return &proxy.Auth{User: u.cfg.User, Password: u.cfg.Password}
}

// dialTCP connects to addr through the proxy (CONNECT).
func (u *ProxyUplink) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	d, err := proxy.SOCKS5("tcp", u.cfg.Server, u.auth(), forward{u})
	if err != nil {
		return nil, err
	}
	return d.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
}

// probeDial is the health check: a TCP connect through the proxy.
func (u *ProxyUplink) probeDial(ctx context.Context, addr string) (net.Conn, error) {
	return u.dialTCP(ctx, addr)
}

func (u *ProxyUplink) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	u.metrics.IncActive()
	u.metrics.AddRequest()
	var c net.Conn
	var err error
	if strings.HasPrefix(network, "udp") {
		c, err = u.dialUDP(ctx, addr)
	} else {
		c, err = u.dialTCP(ctx, addr)
	}
	if err != nil {
		u.metrics.DecActive()
		return nil, err
	}
	return &countedConn{Conn: c, metrics: u.metrics}, nil
}

func (u *ProxyUplink) dialUDP(ctx context.Context, addr string) (net.Conn, error) {
	viaUDP := func() (net.Conn, error) {
		v, err := u.via()
		if err != nil {
			return nil, err
		}
		if v == nil || u.cfg.UDP == "off" || u.cfg.UDP == "proxy" {
			return nil, fmt.Errorf("uplink %s: the SOCKS5 proxy does not relay UDP", u.name)
		}
		return v.DialContext(ctx, "udp", addr)
	}
	if u.cfg.UDP == "via" || u.udpOK.Load() == 2 {
		return viaUDP()
	}
	c, err := u.associate(ctx, addr)
	if err == nil {
		if u.udpOK.Swap(1) != 1 {
			slog.Info("uplink: SOCKS5 proxy relays UDP", "uplink", u.name)
		}
		return c, nil
	}
	var refused *assocRefused
	if errors.As(err, &refused) && u.cfg.UDP == "auto" {
		if u.udpOK.Swap(2) != 2 {
			slog.Warn("uplink: SOCKS5 proxy has no UDP – UDP goes through the Via uplink", "uplink", u.name, "via", orDirect(u.cfg.Via), "reason", err)
		}
		return viaUDP()
	}
	return nil, err
}

type assocRefused struct{ err error }

func (e *assocRefused) Error() string { return e.err.Error() }
func (e *assocRefused) Unwrap() error { return e.err }

// associate opens a UDP ASSOCIATE for one destination.
func (u *ProxyUplink) associate(ctx context.Context, addr string) (net.Conn, error) {
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 UDP needs an IP destination: %w", err)
	}
	ctrl, err := forward{u}.DialContext(ctx, "tcp", u.cfg.Server)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = ctrl.SetDeadline(dl)
	}
	relay, err := transport.SOCKS5Associate(ctrl, &transport.SOCKS5Config{Server: u.cfg.Server, User: u.cfg.User, Password: u.cfg.Password})
	if err != nil {
		ctrl.Close()
		if strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "not supported") {
			return nil, &assocRefused{err}
		}
		return nil, err
	}
	_ = ctrl.SetDeadline(time.Time{})
	if !relay.Addr().IsValid() || relay.Addr().IsUnspecified() {
		if ra, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok {
			relay = netip.AddrPortFrom(ra.AddrPort().Addr().Unmap(), relay.Port())
		}
	}
	pc, err := u.listenUDP(ctx, relay)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	sc := &socksUDPConn{ctrl: ctrl, pc: pc, relay: net.UDPAddrFromAddrPort(relay), dst: dst}
	go func() { // the association ends with the control connection
		buf := make([]byte, 1)
		_, _ = ctrl.Read(buf)
		pc.Close()
	}()
	return sc, nil
}

// listenUDP opens the datagram socket towards the relay: in the Via
// uplink's stack, or a marked host socket.
func (u *ProxyUplink) listenUDP(ctx context.Context, relay netip.AddrPort) (net.PacketConn, error) {
	if u.baseUDP != nil {
		return u.baseUDP(ctx)
	}
	v, err := u.via()
	if err != nil {
		return nil, err
	}
	if v != nil {
		ch, ok := v.(Checked)
		if !ok {
			return nil, errors.New("Via uplink has no network stack")
		}
		n, err := ch.tun().stack()
		if err != nil {
			return nil, err
		}
		return n.ListenUDP(&net.UDPAddr{IP: net.IPv4zero}) // the stack panics on an address without family
	}
	lc := &net.ListenConfig{Control: markSocket}
	return lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
}

func (u *ProxyUplink) maybeHeal(int) {}

func (u *ProxyUplink) Close() error {
	u.stopHealth()
	u.once.Do(func() { close(u.closed) })
	return nil
}

func (u *ProxyUplink) String() string { return fmt.Sprintf("socks5 uplink %s", u.name) }

// socksUDPConn is one UDP flow through a SOCKS5 relay (RFC 1928 §7).
type socksUDPConn struct {
	ctrl  net.Conn
	pc    net.PacketConn
	relay net.Addr
	dst   netip.AddrPort
	buf   []byte
	mu    sync.Mutex
}

func (c *socksUDPConn) Write(p []byte) (int, error) {
	pkt := transport.AppendSocksAddr(append(make([]byte, 0, 22+len(p)), 0, 0, 0), c.dst)
	if _, err := c.pc.WriteTo(append(pkt, p...), c.relay); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksUDPConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf == nil {
		c.buf = make([]byte, 65535)
	}
	for {
		n, from, err := c.pc.ReadFrom(c.buf)
		if err != nil {
			return 0, err
		}
		if !sameUDP(from, c.relay) || n < 4 || c.buf[2] != 0 {
			continue
		}
		_, payload, err := transport.SplitSocksAddr(c.buf[3:n])
		if err != nil {
			continue
		}
		return copy(p, payload), nil
	}
}

func sameUDP(a, b net.Addr) bool {
	ua, ok1 := a.(*net.UDPAddr)
	ub, ok2 := b.(*net.UDPAddr)
	if !ok1 || !ok2 {
		return a.String() == b.String()
	}
	return ua.AddrPort().Addr().Unmap() == ub.AddrPort().Addr().Unmap() && ua.Port == ub.Port
}

func (c *socksUDPConn) Close() error {
	c.ctrl.Close()
	return c.pc.Close()
}
func (c *socksUDPConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *socksUDPConn) RemoteAddr() net.Addr               { return net.UDPAddrFromAddrPort(c.dst) }
func (c *socksUDPConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *socksUDPConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *socksUDPConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
