package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Packet carries datagrams to and from one fixed WireGuard peer.
type Packet interface {
	Name() string
	Send(p []byte) error
	// Recv blocks until a datagram from the peer arrives (payload only).
	Recv(buf []byte) (int, error)
	Close() error
}

// Env holds how sockets are opened: the uplink passes marked sockets (fwmark,
// they leave outside the tunnels) and its endpoint resolver.
type Env struct {
	Dial         func(ctx context.Context, network, addr string) (net.Conn, error)
	ListenPacket func(ctx context.Context, network, addr string) (net.PacketConn, error)
	Resolve      func(hostport string) (netip.AddrPort, error)
}

func (e Env) withDefaults() Env {
	if e.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		e.Dial = d.DialContext
	}
	if e.ListenPacket == nil {
		var lc net.ListenConfig
		e.ListenPacket = lc.ListenPacket
	}
	if e.Resolve == nil {
		e.Resolve = func(hp string) (netip.AddrPort, error) {
			a, err := net.ResolveUDPAddr("udp4", hp)
			if err != nil {
				return netip.AddrPort{}, err
			}
			return a.AddrPort(), nil
		}
	}
	return e
}

// --- plain UDP ---

type udpPacket struct {
	pc   net.PacketConn
	peer net.Addr
}

// OpenUDP is plain WireGuard over UDP from localPort (0: any) to peer.
func OpenUDP(env Env, localPort int, peer netip.AddrPort) (Packet, error) {
	env = env.withDefaults()
	pc, err := env.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", localPort))
	if err != nil {
		return nil, err
	}
	return &udpPacket{pc: pc, peer: net.UDPAddrFromAddrPort(peer)}, nil
}

func (u *udpPacket) Name() string { return UDP }
func (u *udpPacket) Send(p []byte) error {
	_, err := u.pc.WriteTo(p, u.peer)
	return err
}
func (u *udpPacket) Recv(buf []byte) (int, error) {
	for {
		n, from, err := u.pc.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		if sameAddr(from, u.peer) {
			return n, nil
		}
	}
}
func (u *udpPacket) Close() error { return u.pc.Close() }

func sameAddr(a, b net.Addr) bool {
	ua, ok1 := a.(*net.UDPAddr)
	ub, ok2 := b.(*net.UDPAddr)
	if !ok1 || !ok2 {
		return a.String() == b.String()
	}
	return ua.AddrPort().Addr().Unmap() == ub.AddrPort().Addr().Unmap() && ua.Port == ub.Port
}

// --- socks address (RFC 1928, also used by Shadowsocks) ---

func appendSocksAddr(b []byte, ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	if a.Is4() {
		b = append(b, 1)
		v := a.As4()
		b = append(b, v[:]...)
	} else {
		b = append(b, 4)
		v := a.As16()
		b = append(b, v[:]...)
	}
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

var errBadAddr = errors.New("bad socks address")

// splitSocksAddr returns the address at the start of b and the rest.
func splitSocksAddr(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, errBadAddr
	}
	var a netip.Addr
	var n int
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return netip.AddrPort{}, nil, errBadAddr
		}
		a, n = netip.AddrFrom4([4]byte(b[1:5])), 5
	case 4:
		if len(b) < 19 {
			return netip.AddrPort{}, nil, errBadAddr
		}
		a, n = netip.AddrFrom16([16]byte(b[1:17])).Unmap(), 17
	case 3: // domain name: answers from a peer we addressed by IP never use it
		if len(b) < 2 || len(b) < 2+int(b[1])+2 {
			return netip.AddrPort{}, nil, errBadAddr
		}
		n = 2 + int(b[1])
	default:
		return netip.AddrPort{}, nil, errBadAddr
	}
	port := binary.BigEndian.Uint16(b[n : n+2])
	return netip.AddrPortFrom(a, port), b[n+2:], nil
}

// --- Shadowsocks ---

type ssPacket struct {
	codec  *ssCodec
	pc     net.PacketConn
	server net.Addr
	peer   netip.AddrPort
	buf    []byte
	mu     sync.Mutex // Recv buffer
}

// OpenShadowsocks relays the datagrams through a Shadowsocks server.
func OpenShadowsocks(env Env, cfg *SSConfig, peer netip.AddrPort) (Packet, error) {
	env = env.withDefaults()
	codec, err := newSSCodec(cfg.Method, cfg.Password)
	if err != nil {
		return nil, err
	}
	srv, err := env.Resolve(cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks server %s: %w", cfg.Server, err)
	}
	pc, err := env.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	return &ssPacket{codec: codec, pc: pc, server: net.UDPAddrFromAddrPort(srv), peer: peer, buf: make([]byte, 65535)}, nil
}

func (s *ssPacket) Name() string { return Shadowsocks }
func (s *ssPacket) Send(p []byte) error {
	plain := appendSocksAddr(make([]byte, 0, 19+len(p)), s.peer)
	pkt, err := s.codec.seal(append(plain, p...))
	if err != nil {
		return err
	}
	_, err = s.pc.WriteTo(pkt, s.server)
	return err
}
func (s *ssPacket) Recv(buf []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		n, from, err := s.pc.ReadFrom(s.buf)
		if err != nil {
			return 0, err
		}
		if !sameAddr(from, s.server) {
			continue
		}
		plain, err := s.codec.open(s.buf[:n])
		if err != nil {
			continue // wrong key or garbage: drop
		}
		_, payload, err := splitSocksAddr(plain)
		if err != nil {
			continue
		}
		return copy(buf, payload), nil
	}
}
func (s *ssPacket) Close() error { return s.pc.Close() }

// --- SOCKS5 UDP ASSOCIATE ---

type socksPacket struct {
	ctrl  net.Conn // the association lives as long as this TCP connection
	pc    net.PacketConn
	relay net.Addr
	peer  netip.AddrPort
	buf   []byte
	mu    sync.Mutex

	dead     chan struct{}
	deadOnce sync.Once
}

// OpenSOCKS5 relays the datagrams through a SOCKS5 proxy (UDP ASSOCIATE,
// RFC 1928; user/password authentication RFC 1929).
func OpenSOCKS5(ctx context.Context, env Env, cfg *SOCKS5Config, peer netip.AddrPort) (Packet, error) {
	env = env.withDefaults()
	ctrl, err := env.Dial(ctx, "tcp4", cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("socks5 %s: %w", cfg.Server, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = ctrl.SetDeadline(dl)
	}
	relay, err := socksAssociate(ctrl, cfg)
	if err != nil {
		ctrl.Close()
		return nil, fmt.Errorf("socks5 %s: %w", cfg.Server, err)
	}
	_ = ctrl.SetDeadline(time.Time{})
	// A relay address 0.0.0.0 / :: means "the proxy's own address".
	if !relay.Addr().IsValid() || relay.Addr().IsUnspecified() {
		if ra, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok {
			relay = netip.AddrPortFrom(ra.AddrPort().Addr().Unmap(), relay.Port())
		}
	}
	pc, err := env.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	s := &socksPacket{ctrl: ctrl, pc: pc, relay: net.UDPAddrFromAddrPort(relay), peer: peer, buf: make([]byte, 65535), dead: make(chan struct{})}
	go s.watch()
	return s, nil
}

// watch closes the transport when the proxy ends the control connection.
func (s *socksPacket) watch() {
	_, _ = io.Copy(io.Discard, s.ctrl)
	s.deadOnce.Do(func() { close(s.dead) })
	s.pc.Close()
}

// SOCKS5Associate runs the SOCKS5 greeting, the login (RFC 1929) and UDP
// ASSOCIATE on c and returns the relay address the datagrams go to.
func SOCKS5Associate(c net.Conn, cfg *SOCKS5Config) (netip.AddrPort, error) {
	return socksAssociate(c, cfg)
}

// AppendSocksAddr / SplitSocksAddr: the SOCKS5 address format (RFC 1928).
func AppendSocksAddr(b []byte, ap netip.AddrPort) []byte      { return appendSocksAddr(b, ap) }
func SplitSocksAddr(b []byte) (netip.AddrPort, []byte, error) { return splitSocksAddr(b) }

func socksAssociate(c net.Conn, cfg *SOCKS5Config) (netip.AddrPort, error) {
	r := bufio.NewReader(c)
	methods := []byte{5, 1, 0}
	if cfg.User != "" {
		methods = []byte{5, 2, 0, 2}
	}
	if _, err := c.Write(methods); err != nil {
		return netip.AddrPort{}, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if hdr[0] != 5 {
		return netip.AddrPort{}, fmt.Errorf("not a SOCKS5 server")
	}
	switch hdr[1] {
	case 0:
	case 2:
		if cfg.User == "" {
			return netip.AddrPort{}, fmt.Errorf("proxy wants a user name and password")
		}
		req := []byte{1, byte(len(cfg.User))}
		req = append(req, cfg.User...)
		req = append(req, byte(len(cfg.Password)))
		req = append(req, cfg.Password...)
		if _, err := c.Write(req); err != nil {
			return netip.AddrPort{}, err
		}
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return netip.AddrPort{}, err
		}
		if hdr[1] != 0 {
			return netip.AddrPort{}, fmt.Errorf("user name or password rejected")
		}
	default:
		return netip.AddrPort{}, fmt.Errorf("no acceptable authentication method")
	}
	// UDP ASSOCIATE with an unknown client address (0.0.0.0:0)
	if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return netip.AddrPort{}, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(r, rep[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if rep[1] != 0 {
		return netip.AddrPort{}, fmt.Errorf("UDP ASSOCIATE refused (code %d)", rep[1])
	}
	var alen int
	switch rep[3] {
	case 1:
		alen = 4
	case 4:
		alen = 16
	default:
		return netip.AddrPort{}, fmt.Errorf("relay address type %d not supported", rep[3])
	}
	b := make([]byte, alen+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return netip.AddrPort{}, err
	}
	ap, _, err := splitSocksAddr(append([]byte{rep[3]}, b...))
	return ap, err
}

func (s *socksPacket) Name() string { return SOCKS5 }
func (s *socksPacket) Send(p []byte) error {
	select {
	case <-s.dead:
		return errors.New("socks5: proxy closed the association")
	default:
	}
	pkt := appendSocksAddr(append(make([]byte, 0, 22+len(p)), 0, 0, 0), s.peer)
	_, err := s.pc.WriteTo(append(pkt, p...), s.relay)
	return err
}
func (s *socksPacket) Recv(buf []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		n, from, err := s.pc.ReadFrom(s.buf)
		if err != nil {
			return 0, err
		}
		if !sameAddr(from, s.relay) || n < 4 || s.buf[2] != 0 { // fragments are not supported
			continue
		}
		_, payload, err := splitSocksAddr(s.buf[3:n])
		if err != nil {
			continue
		}
		return copy(buf, payload), nil
	}
}
func (s *socksPacket) Close() error {
	s.ctrl.Close()
	return s.pc.Close()
}
