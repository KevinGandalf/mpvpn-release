package tgproxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5 server (RFC 1928), CONNECT only. There is no login: who may use it is
// decided by the network – devices of the road-warrior tunnel (WireGuard has
// authenticated their address) and, when allowed, the LAN. The firewall keeps
// the port closed for everyone else (stack.InputGuard).

const (
	maxSocksConns     = 2048 // all clients
	maxSocksPerClient = 128
	handshakeTimeout  = 10 * time.Second
)

// SocksOptions are the settings in force.
type SocksOptions struct {
	Enabled bool
	Port    int
	Tunnel  netip.Prefix // box address and network of the road-warrior tunnel (invalid: off)
	LAN     bool         // local networks as well
	// LANAllowed refuses single local clients (isolated VLANs); nil = all.
	LANAllowed func(src netip.Addr) bool `json:"-"`
	Idle       time.Duration
	Pool       string // the tunnel choice; a change ends running connections
	// PortUsedBy names another service of this host on the port ("" = free).
	PortUsedBy string
}

// Socks is the SOCKS5 side.
type Socks struct {
	dial Dial

	mu    sync.Mutex // Apply
	ln    net.Listener
	port  int
	errs  atomic.Pointer[string]
	opts  atomic.Pointer[SocksOptions]
	cmu   sync.Mutex
	conns map[net.Conn]netip.Addr

	up, down atomic.Int64
	refused  atomic.Int64
}

// NewSocks creates the server (stopped).
func NewSocks(d Dial) *Socks {
	s := &Socks{dial: d, conns: map[net.Conn]netip.Addr{}}
	s.opts.Store(&SocksOptions{})
	return s
}

// Apply brings the server to o.
func (s *Socks) Apply(o SocksOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.opts.Load()
	s.opts.Store(&o)
	err := func() error {
		if !o.Enabled {
			s.stop()
			return nil
		}
		if o.PortUsedBy != "" {
			s.stop()
			return fmt.Errorf("telegram proxy: port %d is used by %s", o.Port, o.PortUsedBy)
		}
		if s.ln != nil && s.port == o.Port {
			return nil
		}
		s.stop()
		ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", o.Port))
		if err != nil {
			return fmt.Errorf("telegram proxy: cannot listen on port %d: %w", o.Port, err)
		}
		s.ln, s.port = ln, o.Port
		go s.serve(ln)
		return nil
	}()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.errs.Store(&msg)
	// whoever lost the permission, or runs over tunnels no longer chosen
	s.drop(func(c net.Conn, _ netip.Addr) bool { return old.Pool != o.Pool || !s.admit(c) })
	return err
}

func (s *Socks) stop() {
	if s.ln != nil {
		_ = s.ln.Close()
		s.ln = nil
	}
}

// Close stops the server and ends all connections.
func (s *Socks) Close() { _ = s.Apply(SocksOptions{}) }

func (s *Socks) drop(match func(net.Conn, netip.Addr) bool) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	for c, a := range s.conns {
		if match(c, a) {
			_ = c.Close()
		}
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		ap := t.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// admit decides by both ends of the connection, as a second line behind the
// firewall.
func (s *Socks) admit(c net.Conn) bool {
	o := s.opts.Load()
	src, dst := addrPort(c.RemoteAddr()).Addr(), addrPort(c.LocalAddr()).Addr()
	if !o.Enabled || !src.IsValid() {
		return false
	}
	if o.Tunnel.IsValid() && o.Tunnel.Contains(src) {
		return dst == o.Tunnel.Addr()
	}
	return o.LAN && (src.IsPrivate() || src.IsLoopback()) && (o.LANAllowed == nil || o.LANAllowed(src))
}

func (s *Socks) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // out of file descriptors
			continue
		}
		src := addrPort(c.RemoteAddr()).Addr()
		if !s.admit(c) || !s.track(c, src) {
			s.refused.Add(1)
			_ = c.Close()
			continue
		}
		go func() {
			defer s.untrack(c)
			defer c.Close()
			s.handle(c, src)
		}()
	}
}

func (s *Socks) track(c net.Conn, src netip.Addr) bool {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	n := 0
	for _, a := range s.conns {
		if a == src {
			n++
		}
	}
	if len(s.conns) >= maxSocksConns || n >= maxSocksPerClient {
		return false
	}
	s.conns[c] = src
	return true
}

func (s *Socks) untrack(c net.Conn) {
	s.cmu.Lock()
	delete(s.conns, c)
	s.cmu.Unlock()
}

// SOCKS5 reply codes.
const (
	repOK          = 0
	repRefused     = 2 // not allowed by ruleset
	repUnreachable = 4
	repCommand     = 7
	repAddrType    = 8
)

func reply(w io.Writer, code byte) {
	_, _ = w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func (s *Socks) handle(c net.Conn, src netip.Addr) {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReaderSize(c, 512)
	dst, code, err := readRequest(br, c)
	if err != nil {
		s.refused.Add(1)
		if code != 0 {
			reply(c, code)
		}
		return
	}
	if !Allowed(dst) {
		s.refused.Add(1)
		reply(c, repRefused)
		return
	}
	up, release, err := s.dial(src, dst)
	if err != nil {
		slog.Debug("telegram proxy: connect failed", "error", err)
		reply(c, repUnreachable)
		return
	}
	defer release()
	defer up.Close()
	reply(c, repOK)
	_ = c.SetDeadline(time.Time{})
	pipe(struct {
		io.Reader
		io.Writer
		io.Closer
	}{br, c, c}, up, s.opts.Load().Idle, &s.up, &s.down)
}

// readRequest reads greeting and request. code is the reply to send on err
// (0 = just close). An app that insists on a login gets any accepted: the
// network has already decided.
func readRequest(br *bufio.Reader, w io.Writer) (dst netip.AddrPort, code byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(br, h[:]); err != nil {
		return dst, 0, err
	}
	if h[0] != 5 || h[1] == 0 {
		return dst, 0, errors.New("not SOCKS5")
	}
	methods := make([]byte, h[1])
	if _, err = io.ReadFull(br, methods); err != nil {
		return dst, 0, err
	}
	method := byte(0xff)
	for _, m := range methods {
		if m == 0 || m == 2 && method != 0 {
			method = m
		}
	}
	if _, err = w.Write([]byte{5, method}); err != nil {
		return dst, 0, err
	}
	switch method {
	case 0xff:
		return dst, 0, errors.New("no usable login method")
	case 2:
		if err = skipLogin(br); err != nil {
			return dst, 0, err
		}
		if _, err = w.Write([]byte{1, 0}); err != nil {
			return dst, 0, err
		}
	}
	var q [4]byte
	if _, err = io.ReadFull(br, q[:]); err != nil {
		return dst, 0, err
	}
	if q[0] != 5 {
		return dst, 0, errors.New("bad request")
	}
	var ip netip.Addr
	switch q[3] {
	case 1:
		var b [4]byte
		if _, err = io.ReadFull(br, b[:]); err != nil {
			return dst, 0, err
		}
		ip = netip.AddrFrom4(b)
	case 4:
		var b [16]byte
		if _, err = io.ReadFull(br, b[:]); err != nil {
			return dst, 0, err
		}
		ip = netip.AddrFrom16(b).Unmap()
	case 3: // a name: only an address written as text is accepted, so that
		// nothing has to be looked up
		n, e := br.ReadByte()
		if e != nil {
			return dst, 0, e
		}
		b := make([]byte, n)
		if _, err = io.ReadFull(br, b); err != nil {
			return dst, 0, err
		}
		ip, _ = netip.ParseAddr(string(b))
		ip = ip.Unmap()
	default:
		return dst, repAddrType, errors.New("bad address type")
	}
	var p [2]byte
	if _, err = io.ReadFull(br, p[:]); err != nil {
		return dst, 0, err
	}
	if q[1] != 1 {
		return dst, repCommand, errors.New("only CONNECT")
	}
	if !ip.IsValid() {
		return dst, repRefused, errNotTelegram
	}
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(p[:])), 0, nil
}

func skipLogin(br *bufio.Reader) error {
	v, err := br.ReadByte()
	if err != nil {
		return err
	}
	if v != 1 {
		return errors.New("bad login")
	}
	for range 2 {
		n, err := br.ReadByte()
		if err != nil {
			return err
		}
		if _, err := br.Discard(int(n)); err != nil {
			return err
		}
	}
	return nil
}

// SocksStatus for the admin UI.
type SocksStatus struct {
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	Port    int    `json:"port"`
	Clients int    `json:"clients"`
	Active  int    `json:"active"`
	Up      int64  `json:"up"`
	Down    int64  `json:"down"`
	Refused int64  `json:"refused"`
}

// Status reports the running server.
func (s *Socks) Status() SocksStatus {
	s.mu.Lock()
	st := SocksStatus{Running: s.ln != nil, Port: s.port}
	s.mu.Unlock()
	if e := s.errs.Load(); e != nil {
		st.Error = *e
	}
	s.cmu.Lock()
	seen := map[netip.Addr]bool{}
	for _, a := range s.conns {
		seen[a] = true
	}
	st.Active, st.Clients = len(s.conns), len(seen)
	s.cmu.Unlock()
	st.Up, st.Down, st.Refused = s.up.Load(), s.down.Load(), s.refused.Load()
	return st
}
