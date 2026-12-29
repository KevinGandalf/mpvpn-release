package proxy

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/metrics"
)

// Buffer sizes. TCP reads are a stream, so any size works; UDP reads return one
// datagram and drop what does not fit, so the UDP buffer covers a full
// datagram up to the largest IPv4 MTU MPVPN accepts (9000) with headroom.
const (
	tcpBufSize = 32 * 1024
	udpBufSize = 16 * 1024
)

var (
	tcpBufs = sync.Pool{New: func() any { b := make([]byte, tcpBufSize); return &b }}
	udpBufs = sync.Pool{New: func() any { b := make([]byte, udpBufSize); return &b }}
)

// flow tracks the last time data moved in either direction. A single watchdog
// per flow closes both ends once the flow has been idle in both directions for
// the idle timeout. This replaces per-read/per-write deadlines, which allocate
// a timer on every call and made the heap grow by hundreds of MB under load.
// Closing the connections also unblocks a write stuck on a peer that stopped
// reading, so no separate write deadline is needed.
type flow struct {
	last  atomic.Int64
	limit atomic.Int64 // current idle limit (ns); lowered once half-closed
	once  sync.Once
	a, b  net.Conn
}

// halfCloseIdle bounds a flow whose one direction has finished (FIN seen)
// while the other stays silent. Peers that never send their own FIN would
// otherwise hold the flow, its goroutines, buffers and limiter slot for the
// full idle timeout (5 min by default).
var halfCloseIdleNs atomic.Int64 // tests shorten it

func init() { halfCloseIdleNs.Store(int64(30 * time.Second)) }

func halfCloseIdle() time.Duration { return time.Duration(halfCloseIdleNs.Load()) }

func (f *flow) touch() { f.last.Store(time.Now().UnixNano()) }

func (f *flow) halfClosed() {
	for {
		cur := f.limit.Load()
		hc := int64(halfCloseIdle())
		if cur > 0 && cur <= hc {
			return
		}
		if f.limit.CompareAndSwap(cur, hc) {
			return
		}
	}
}

func (f *flow) abort() {
	f.once.Do(func() {
		_ = f.a.Close()
		_ = f.b.Close()
	})
}

func (f *flow) watch(idle time.Duration, done <-chan struct{}) {
	tick := idle / 4
	if hc := halfCloseIdle(); idle <= 0 || tick > hc/4 {
		tick = hc / 4
	}
	if tick < 50*time.Millisecond {
		tick = 50 * time.Millisecond
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			lim := time.Duration(f.limit.Load())
			if lim > 0 && time.Since(time.Unix(0, f.last.Load())) >= lim {
				f.abort()
				return
			}
		}
	}
}

type closeWriter interface{ CloseWrite() error }

// Splice bidirectionally copies data between two connections (no timeout).
func Splice(a, b net.Conn, m *metrics.Counter) {
	SpliceTCP(a, b, m, 0)
}

// SpliceTCP copies data both ways between client a and upstream b until both
// directions are done. A direction that reaches EOF half-closes its peer
// (CloseWrite) and the other direction keeps flowing, so request/response
// protocols that shut down their write side still get their answer. The flow
// is torn down when it has been idle in both directions for idleTimeout
// (0 = no idle timeout) or on any error. Byte counters are updated as data
// moves: In = upstream→client, Out = client→upstream.
func SpliceTCP(a, b net.Conn, m *metrics.Counter, idleTimeout time.Duration) {
	splice(a, b, m, idleTimeout, true, &tcpBufs)
}

// SpliceUDP is SpliceTCP for datagram flows: no half-close, and idleTimeout
// defaults to 60s because UDP has no close signal.
func SpliceUDP(a, b net.Conn, m *metrics.Counter, idleTimeout time.Duration) {
	if idleTimeout == 0 {
		idleTimeout = 60 * time.Second
	}
	splice(a, b, m, idleTimeout, false, &udpBufs)
}

func splice(a, b net.Conn, m *metrics.Counter, idle time.Duration, halfClose bool, pool *sync.Pool) {
	f := &flow{a: a, b: b}
	// Set the idle limit before any goroutine runs: if the watchdog set it,
	// a flow half-closed before the watchdog was scheduled got its 30 s
	// limit overwritten with the full idle timeout again.
	if idle > 0 {
		f.limit.Store(int64(idle))
	}
	f.touch()
	done := make(chan struct{})
	go f.watch(idle, done)

	var addIn, addOut func(int)
	if m != nil {
		addIn, addOut = m.AddIn, m.AddOut
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); pipe(f, a, b, halfClose, addIn, pool) }()
	go func() { defer wg.Done(); pipe(f, b, a, halfClose, addOut, pool) }()
	wg.Wait()
	close(done)
	f.abort()
}

// pipe copies src → dst. On a clean EOF it half-closes dst (when supported and
// halfClose is set) and returns, leaving the other direction running. Any
// error (including the watchdog closing the flow) aborts the whole flow.
func pipe(f *flow, dst, src net.Conn, halfClose bool, count func(int), pool *sync.Pool) {
	bp := pool.Get().(*[]byte)
	defer pool.Put(bp)
	buf := *bp
	for {
		n, err := src.Read(buf)
		if n > 0 {
			f.touch()
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				f.abort()
				return
			}
			f.touch()
			if count != nil {
				count(n)
			}
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) && halfClose {
			if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
				f.halfClosed()
				return
			}
		}
		f.abort()
		return
	}
}
