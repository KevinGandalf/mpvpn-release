package uplink

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/metrics"
)

type Uplink interface {
	Name() string
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Healthy() bool
	Weight() int
	Active() int64
	RTT() time.Duration
	Metrics() *metrics.Counter
	Close() error
}

// Pinger is implemented by userspace WireGuard uplinks.
type Pinger interface {
	Ping(ctx context.Context, dst netip.Addr, echo []byte) ([]byte, error)
}

type FlowKey struct {
	Src     netip.Addr
	Dst     netip.Addr
	DstPort uint16
	Proto   uint8
	Domain  string
}

type countedConn struct {
	net.Conn
	metrics *metrics.Counter
	closed  atomic.Bool
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.metrics.AddIn(n)
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.metrics.AddOut(n)
	return n, err
}

// CloseWrite half-closes the underlying connection when it supports it (TCP),
// so a client's FIN is forwarded through the tunnel instead of tearing the
// flow down.
func (c *countedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *countedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.metrics.DecActive()
	}
	return c.Conn.Close()
}
