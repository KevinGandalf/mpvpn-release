package uplink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/transport"
	"golang.zx2c4.com/wireguard/conn"
)

// chainBind sends the datagrams of one WireGuard peer over a list of
// transports ([Transport] Order: udp, shadowsocks, socks5, https) and falls
// back to the next one when the current one gets no answer:
//
//   - A handshake initiation that stays without any datagram back for
//     SwitchAfter moves the uplink to the next transport. Only initiations
//     count: data and keepalives may legitimately stay unanswered, while a
//     working peer answers an initiation at once (the handshake-success
//     criterion, not mere UDP reachability).
//   - While on a fallback, initiations are also sent over the preferred
//     transports, at most every ProbeEvery. The first answer over a
//     preferred transport switches back to it.
//   - A transport that fails to open or to send is skipped at once.
//
// After the last transport it wraps around to the first, so a network that
// blocked everything for a while is retried from the top.
type chainBind struct {
	name  string
	cfg   *transport.Config
	env   transport.Env
	https func(ctx context.Context) (transport.Packet, error) // nil: not available
	// isInit recognises a handshake initiation as sent on the wire (plain
	// WireGuard: type 1, 148 bytes; AmneziaWG: padding S1 + header H1).
	isInit func(p []byte) bool
	// batchInit (AmneziaWG): amneziawg-go sends the I-packets and junk in the
	// same Send call as the initiation, and nothing else in batches (the
	// bind's batch size is 1) – a batch of several datagrams is an
	// initiation, even when header protection hides its type (AWG 3).
	batchInit bool

	mu     sync.Mutex
	peer   netip.AddrPort
	port   uint16
	open   []transport.Packet // by index of cfg.Order, nil = not open
	recv   chan chainPkt
	closed chan struct{}

	cur       atomic.Int32
	waitSince atomic.Int64 // unix nanos of the first unanswered initiation
	lastProbe atomic.Int64
	switches  atomic.Int32
}

type chainPkt struct {
	idx  int
	data []byte
}

// chainOpenTimeout bounds opening one transport (SOCKS5 handshake, HTTPS dial).
var chainOpenTimeout = 10 * time.Second

// transportBind returns the fallback bind when the conf has a [Transport]
// section (ok = false without one).
func transportBind(name, rawConf string, isInit func([]byte) bool) (b *chainBind, ok bool, err error) {
	tc, err := transport.Parse(rawConf)
	if err != nil {
		return nil, false, fmt.Errorf("uplink %s: %w", name, err)
	}
	if tc == nil {
		return nil, false, nil
	}
	b = newChainBind(name, tc, isInit)
	switch {
	case tc.Uses(transport.HTTPS):
		if b.https, err = httpsTransport(rawConf); err != nil {
			return nil, false, fmt.Errorf("uplink %s: %w", name, err)
		}
	case usesObfuscation(rawConf):
		return nil, false, fmt.Errorf("uplink %s: [Obfuscation] and [Transport] together – add https to the [Transport] Order to use the HTTPS wrapper as one of the fallbacks", name)
	}
	slog.Info("transport: uplink with fallback order", "uplink", name, "order", strings.Join(tc.Order, " → "), "switch_after", tc.SwitchAfter)
	return b, true, nil
}

func newChainBind(name string, cfg *transport.Config, isInit func([]byte) bool) *chainBind {
	return &chainBind{
		name:   name,
		cfg:    cfg,
		isInit: isInit,
		env:    markedEnv(),
		open:   make([]transport.Packet, len(cfg.Order)),
		recv:   make(chan chainPkt, 256),
		closed: make(chan struct{}),
	}
}

// markedEnv: sockets with the MPVPN fwmark (they leave outside the tunnels and
// pass the kill switch), names resolved like WireGuard endpoints.
func markedEnv() transport.Env {
	d := &net.Dialer{Control: markSocket, Resolver: endpointResolver, Timeout: 10 * time.Second}
	lc := &net.ListenConfig{Control: markSocket}
	return transport.Env{
		Dial:         d.DialContext,
		ListenPacket: lc.ListenPacket,
		Resolve: func(hp string) (netip.AddrPort, error) {
			ep, err := resolveEndpoint(hp)
			if err != nil {
				return netip.AddrPort{}, err
			}
			return netip.ParseAddrPort(ep)
		},
	}
}

// Transport is the name of the transport in use right now.
func (b *chainBind) Transport() string { return b.cfg.Order[b.cur.Load()] }

// Transports is the configured fallback order.
func (b *chainBind) Transports() []string { return append([]string(nil), b.cfg.Order...) }

// Switches counts the transport changes since start.
func (b *chainBind) Switches() int { return int(b.switches.Load()) }

func (b *chainBind) setCur(i int, reason string) {
	old := int(b.cur.Swap(int32(i)))
	if old == i {
		return
	}
	b.waitSince.Store(0)
	b.switches.Add(1)
	if i < old {
		slog.Info("transport: preferred transport answers again – switching back", "uplink", b.name, "from", b.cfg.Order[old], "to", b.cfg.Order[i])
	} else {
		slog.Warn("transport: switching to fallback", "uplink", b.name, "from", b.cfg.Order[old], "to", b.cfg.Order[i], "reason", reason)
	}
}

func (b *chainBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if port == 0 {
		p, err := freeUDPPort()
		if err != nil {
			b.mu.Unlock()
			return nil, 0, err
		}
		port = uint16(p)
	}
	b.port = port
	closed := make(chan struct{})
	b.closed = closed
	b.mu.Unlock()
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			select {
			case p := <-b.recv:
				b.answered(p.idx)
				sizes[0] = copy(packets[0], p.data)
				eps[0] = chainEndpoint{b.currentPeer()}
				return 1, nil
			case <-closed:
				return 0, net.ErrClosed
			}
		}
	}
	return []conn.ReceiveFunc{fn}, port, nil
}

// answered: a datagram came back over transport idx.
func (b *chainBind) answered(idx int) {
	cur := int(b.cur.Load())
	switch {
	case idx == cur:
		b.waitSince.Store(0)
	case idx < cur:
		b.setCur(idx, "")
	}
}

func (b *chainBind) currentPeer() netip.AddrPort {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peer
}

// get opens transport i when needed.
func (b *chainBind) get(i int) (transport.Packet, error) {
	b.mu.Lock()
	if t := b.open[i]; t != nil {
		b.mu.Unlock()
		return t, nil
	}
	peer, port, closed := b.peer, b.port, b.closed
	b.mu.Unlock()
	select {
	case <-closed:
		return nil, net.ErrClosed
	default:
	}
	if !peer.IsValid() {
		return nil, errors.New("no peer endpoint yet")
	}
	ctx, cancel := context.WithTimeout(context.Background(), chainOpenTimeout)
	defer cancel()
	var t transport.Packet
	var err error
	switch b.cfg.Order[i] {
	case transport.UDP:
		t, err = transport.OpenUDP(b.env, int(port), peer)
	case transport.Shadowsocks:
		t, err = transport.OpenShadowsocks(b.env, b.cfg.Shadowsocks, peer)
	case transport.SOCKS5:
		t, err = transport.OpenSOCKS5(ctx, b.env, b.cfg.SOCKS5, peer)
	case transport.HTTPS:
		if b.https == nil {
			return nil, errors.New("https transport needs an [Obfuscation] section and a build with -tags obfs")
		}
		t, err = b.https(ctx)
	default:
		err = fmt.Errorf("unknown transport %q", b.cfg.Order[i])
	}
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if b.open[i] != nil || b.closed != closed { // raced with another open or a Close
		existing := b.open[i]
		b.mu.Unlock()
		t.Close()
		if existing == nil {
			return nil, net.ErrClosed
		}
		return existing, nil
	}
	b.open[i] = t
	b.mu.Unlock()
	go b.readLoop(i, t, closed)
	return t, nil
}

func (b *chainBind) drop(i int, t transport.Packet) {
	b.mu.Lock()
	if b.open[i] == t {
		b.open[i] = nil
	}
	b.mu.Unlock()
	t.Close()
}

func (b *chainBind) readLoop(i int, t transport.Packet, closed chan struct{}) {
	buf := make([]byte, 65535)
	for {
		n, err := t.Recv(buf)
		if err != nil {
			b.drop(i, t)
			return
		}
		select {
		case b.recv <- chainPkt{idx: i, data: append([]byte(nil), buf[:n]...)}:
		case <-closed:
			return
		default: // queue full: drop, WireGuard retransmits
		}
	}
}

func (b *chainBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	n := len(b.cfg.Order)
	// AmneziaWG sends its junk and I-packets in the same batch as the
	// initiation: look at every datagram, not only the first.
	init := b.batchInit && len(bufs) > 1
	for _, p := range bufs {
		if init {
			break
		}
		if b.isInit != nil && b.isInit(p) {
			init = true
		}
	}
	now := time.Now().UnixNano()
	cur := int(b.cur.Load())
	if init {
		b.waitSince.CompareAndSwap(0, now)
		if w := b.waitSince.Load(); n > 1 && time.Duration(now-w) > b.cfg.SwitchAfter {
			b.setCur((cur+1)%n, "handshake unanswered for "+b.cfg.SwitchAfter.String())
			b.waitSince.Store(now)
			cur = int(b.cur.Load())
		}
		if cur > 0 && time.Duration(now-b.lastProbe.Load()) > b.cfg.ProbeEvery {
			b.lastProbe.Store(now)
			for j := 0; j < cur; j++ {
				if t, err := b.get(j); err == nil {
					for _, p := range bufs {
						_ = t.Send(p)
					}
				}
			}
		}
	}
	var lastErr error
	for tries := 0; tries < n; tries++ {
		t, err := b.get(cur)
		if err == nil {
			for _, p := range bufs {
				if err = t.Send(p); err != nil {
					b.drop(cur, t)
					break
				}
			}
			if err == nil {
				return nil
			}
		}
		lastErr = err
		if n == 1 {
			break
		}
		next := (cur + 1) % n
		b.setCur(next, b.cfg.Order[cur]+": "+err.Error())
		cur = next
	}
	return lastErr
}

func (b *chainBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	b.mu.Lock()
	changed := b.peer != ap
	b.peer = ap
	var old []transport.Packet
	if changed { // the peer moved (rotation, re-resolved name): new sockets
		for i, t := range b.open {
			if t != nil {
				old = append(old, t)
				b.open[i] = nil
			}
		}
	}
	b.mu.Unlock()
	for _, t := range old {
		t.Close()
	}
	return chainEndpoint{ap}, nil
}

func (b *chainBind) BatchSize() int       { return 1 }
func (b *chainBind) SetMark(uint32) error { return nil } // sockets are marked by markedEnv

func (b *chainBind) Close() error {
	b.mu.Lock()
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	open := b.open
	b.open = make([]transport.Packet, len(b.cfg.Order))
	b.mu.Unlock()
	for _, t := range open {
		if t != nil {
			t.Close()
		}
	}
	return nil
}

type chainEndpoint struct{ ap netip.AddrPort }

func (chainEndpoint) ClearSrc()             {}
func (chainEndpoint) SrcToString() string   { return "" }
func (e chainEndpoint) DstToString() string { return e.ap.String() }
func (e chainEndpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e chainEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (chainEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }

// wgInit recognises a plain WireGuard handshake initiation.
func wgInit(p []byte) bool { return len(p) == 148 && p[0] == 1 && p[1] == 0 && p[2] == 0 && p[3] == 0 }

// awgInit recognises an AmneziaWG handshake initiation: S1 random bytes, then
// the 148-byte message whose type field is a value of the H1 range. With
// header protection (AWG 3) the type is encrypted: then only the exact length
// counts; with random trailers as well nothing single can be told apart
// (batchInit still sees the initiation when junk or I-packets go with it).
func awgInit(uapi string) func([]byte) bool {
	s1, lo, hi := 0, uint32(1), uint32(1)
	hpk, trailers := false, false
	for _, line := range strings.Split(uapi, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "s1":
			s1, _ = strconv.Atoi(v)
		case "header_protection_key":
			hpk = strings.Trim(v, "0") != ""
		case "random_trailers":
			trailers, _ = strconv.ParseBool(v)
		case "h1":
			a, z, isRange := strings.Cut(v, "-")
			x, _ := strconv.ParseUint(strings.TrimSpace(a), 10, 32)
			lo, hi = uint32(x), uint32(x)
			if isRange {
				y, _ := strconv.ParseUint(strings.TrimSpace(z), 10, 32)
				hi = uint32(y)
			}
		}
	}
	return func(p []byte) bool {
		if trailers && hpk {
			return false
		}
		if len(p) != s1+148 && !(trailers && len(p) > s1+148) {
			return false
		}
		if hpk {
			return true
		}
		h := uint32(p[s1]) | uint32(p[s1+1])<<8 | uint32(p[s1+2])<<16 | uint32(p[s1+3])<<24
		return h >= lo && h <= hi
	}
}
