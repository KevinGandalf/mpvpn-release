//go:build obfs

package uplink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"golang.zx2c4.com/wireguard/conn"
)

// bindFor returns an obfuscation Bind when the conf carries an [Obfuscation]
// section, else the default UDP bind. The obfuscation Bind tunnels WireGuard
// datagrams through TLS/WebSocket to the server (it looks like HTTPS):
//
//   - Mode = always: only through the wrapper.
//   - Mode = auto: plain UDP first; when a handshake initiation stays without
//     any answer over UDP for obfsAutoAfter, it switches to the wrapper.
//     While on the wrapper, handshake initiations are also tried over UDP
//     (at most every obfsProbeEvery); the first UDP answer switches back.
//
// usesObfuscation reports whether the raw config carries an [Obfuscation]
// section.
func usesObfuscation(rawConf string) bool {
	oc, err := obfuscation.Parse(rawConf)
	return err == nil && oc != nil
}

// httpsTransport is the HTTPS wrapper of the [Obfuscation] section as one
// transport of a [Transport] fallback order.
func httpsTransport(rawConf string) (func(ctx context.Context) (transport.Packet, error), error) {
	oc, err := obfuscation.Parse(rawConf)
	if err != nil {
		return nil, err
	}
	if oc == nil {
		return nil, fmt.Errorf("[Transport] Order lists https, but there is no [Obfuscation] section with URL and token")
	}
	return func(ctx context.Context) (transport.Packet, error) {
		c, err := obfuscation.Dial(ctx, oc, obfDial)
		if err != nil {
			return nil, err
		}
		return httpsPacket{c}, nil
	}, nil
}

type httpsPacket struct{ c *obfuscation.Conn }

func (httpsPacket) Name() string          { return transport.HTTPS }
func (h httpsPacket) Send(p []byte) error { return h.c.WriteDatagram(p) }
func (h httpsPacket) Close() error        { return h.c.Close() }
func (h httpsPacket) Recv(buf []byte) (int, error) {
	p, err := h.c.ReadDatagram()
	if err != nil {
		return 0, err
	}
	return copy(buf, p), nil
}

func bindFor(name, rawConf string) (conn.Bind, error) {
	oc, err := obfuscation.Parse(rawConf)
	if err != nil {
		return nil, err
	}
	if oc == nil {
		return conn.NewDefaultBind(), nil
	}
	slog.Info("obfuscation: uplink can tunnel WireGuard over HTTPS", "uplink", name, "url", oc.URL, "mode", oc.Mode)
	b := &obfsBind{cfg: oc, name: name, recv: make(chan []byte, 256), closed: make(chan struct{})}
	if oc.Mode == "auto" {
		b.udp = conn.NewDefaultBind()
	} else {
		b.viaWrap.Store(true)
	}
	return b, nil
}

// obfsAutoAfter / obfsProbeEvery are variables for tests.
var (
	obfsAutoAfter  = 15 * time.Second
	obfsProbeEvery = 30 * time.Second
)

type obfsBind struct {
	cfg    *obfuscation.ClientConfig
	name   string
	recv   chan []byte
	closed chan struct{}
	once   sync.Once

	mu   sync.Mutex
	conn *obfuscation.Conn

	// auto mode
	udp       conn.Bind     // nil with Mode = always
	udpEP     conn.Endpoint // the configured endpoint (UDP)
	viaWrap   atomic.Bool
	lastUDP   atomic.Int64 // unix nano of the last datagram received over UDP
	waitSince atomic.Int64 // first UDP send without an answer since then
	lastProbe atomic.Int64
}

// Transport is "udp" or "https" (what the uplink uses right now).
func (b *obfsBind) Transport() string {
	if b.viaWrap.Load() {
		return "https"
	}
	return "udp"
}

func (b *obfsBind) toWrapper(reason string) {
	if b.viaWrap.CompareAndSwap(false, true) {
		slog.Warn("obfuscation: no answer over UDP – switching to HTTPS", "uplink", b.name, "reason", reason)
	}
}

func (b *obfsBind) toUDP() {
	b.waitSince.Store(0)
	if b.viaWrap.CompareAndSwap(true, false) {
		slog.Info("obfuscation: UDP answers again – back to direct WireGuard", "uplink", b.name)
	}
}
func obfDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Control: markSocket, Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, addr)
}

func (b *obfsBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	// WireGuard closes and reopens a bind (listen port, fwmark): every Open
	// gets its own "closed" channel.
	b.mu.Lock()
	closed := make(chan struct{})
	b.closed = closed
	b.once = sync.Once{}
	b.mu.Unlock()
	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case p := <-b.recv:
			sizes[0] = copy(packets[0], p)
			eps[0] = obfsEndpoint{}
			return 1, nil
		case <-closed:
			return 0, net.ErrClosed
		}
	}
	if b.udp == nil {
		return []conn.ReceiveFunc{recvFn}, 51820, nil
	}
	fns, p, err := b.udp.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := []conn.ReceiveFunc{recvFn}
	for _, f := range fns {
		f := f
		out = append(out, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := f(packets, sizes, eps)
			if n > 0 {
				b.lastUDP.Store(time.Now().UnixNano())
				b.toUDP()
			}
			return n, err
		})
	}
	return out, p, nil
}

func (b *obfsBind) current(ctx context.Context) (*obfuscation.Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return b.conn, nil
	}
	c, err := obfuscation.Dial(ctx, b.cfg, obfDial)
	if err != nil {
		return nil, err
	}
	b.conn = c
	go b.readLoop(c)
	return c, nil
}

func (b *obfsBind) drop(c *obfuscation.Conn) {
	b.mu.Lock()
	if b.conn == c {
		b.conn = nil
	}
	b.mu.Unlock()
	c.Close()
}

func (b *obfsBind) readLoop(c *obfuscation.Conn) {
	for {
		p, err := c.ReadDatagram()
		if err != nil {
			b.drop(c)
			return
		}
		select {
		case b.recv <- append([]byte(nil), p...):
		default: // queue full (or bind closed): drop, WireGuard retransmits
		}
	}
}

func (b *obfsBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.udp != nil {
		if _, isWrap := ep.(obfsEndpoint); isWrap || ep == nil {
			ep = b.udpEP
		}
		if !b.viaWrap.Load() {
			// Only an unanswered handshake initiation counts: a working peer
			// answers it at once, while data and keepalives may legitimately
			// stay unanswered for a long time.
			now := time.Now().UnixNano()
			if len(bufs) > 0 && len(bufs[0]) > 0 && bufs[0][0] == 1 {
				b.waitSince.CompareAndSwap(0, now)
			}
			if w := b.waitSince.Load(); w != 0 && time.Duration(now-w) > obfsAutoAfter {
				b.toWrapper("no UDP answer for " + obfsAutoAfter.String())
			} else if err := b.udp.Send(bufs, ep); err == nil {
				return nil
			} else {
				b.toWrapper(err.Error())
			}
		} else if ep != nil && len(bufs) > 0 && len(bufs[0]) > 0 && bufs[0][0] == 1 { // handshake initiation: probe UDP
			now := time.Now().UnixNano()
			if time.Duration(now-b.lastProbe.Load()) > obfsProbeEvery {
				b.lastProbe.Store(now)
				_ = b.udp.Send(bufs, ep)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := b.current(ctx)
	if err != nil {
		return err
	}
	for _, buf := range bufs {
		if err := c.WriteDatagram(buf); err != nil {
			b.drop(c)
			return err
		}
	}
	return nil
}

func (b *obfsBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if b.udp == nil {
		return obfsEndpoint{}, nil
	}
	ep, err := b.udp.ParseEndpoint(s)
	if err == nil {
		b.udpEP = ep
	}
	return ep, err
}

// BatchSize: the UDP bind reads several datagrams at once (recvmmsg, GRO) and
// needs that many buffers; the wrapper fills only the first.
func (b *obfsBind) BatchSize() int {
	if b.udp != nil {
		return b.udp.BatchSize()
	}
	return 1
}
func (b *obfsBind) SetMark(m uint32) error {
	if b.udp != nil {
		return b.udp.SetMark(m)
	}
	return nil
}

func (b *obfsBind) Close() error {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	b.once.Do(func() { close(closed) })
	if b.udp != nil {
		_ = b.udp.Close()
	}
	b.mu.Lock()
	c := b.conn
	b.conn = nil
	b.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

// obfsEndpoint is a single fixed peer: all traffic goes through the wrapper, so
// the real address is irrelevant to WireGuard (it never touches UDP here).
type obfsEndpoint struct{}

var obfsAddr = netip.MustParseAddrPort("127.0.0.1:51820")

func (obfsEndpoint) ClearSrc()           {}
func (obfsEndpoint) SrcToString() string { return "" }
func (obfsEndpoint) DstToString() string { return obfsAddr.String() }
func (obfsEndpoint) DstToBytes() []byte  { b, _ := obfsAddr.MarshalBinary(); return b }
func (obfsEndpoint) DstIP() netip.Addr   { return obfsAddr.Addr() }
func (obfsEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
