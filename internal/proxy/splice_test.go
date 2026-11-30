package proxy

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
)

// relay starts upstream handler h, a client↔upstream SpliceTCP relay, and
// returns the client side of the relay plus a channel closed when it ends.
func relay(t *testing.T, idle time.Duration, m *metrics.Counter, h func(net.Conn)) (net.Conn, <-chan struct{}) {
	t.Helper()
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go func() {
		c, err := up.Accept()
		if err == nil {
			h(c)
		}
	}()
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		in, err := front.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", up.Addr().String())
		if err != nil {
			in.Close()
			return
		}
		SpliceTCP(in, out, m, idle)
	}()
	c, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, done
}

// A download that runs longer than the idle timeout while the client stays
// silent must not be cut off: idleness is measured across both directions.
func TestSpliceOneWayStreamOutlivesIdleTimeout(t *testing.T) {
	c, _ := relay(t, 150*time.Millisecond, nil, func(s net.Conn) {
		defer s.Close()
		for i := 0; i < 10; i++ { // 10 × 50ms = 500ms > 3× idle
			s.Write([]byte("x"))
			time.Sleep(50 * time.Millisecond)
		}
	})
	got, _ := io.ReadAll(c)
	if len(got) != 10 {
		t.Fatalf("got %d of 10 bytes: one-way stream was cut by the idle timeout", len(got))
	}
}

func TestSpliceClosesTrulyIdleFlow(t *testing.T) {
	c, done := relay(t, 100*time.Millisecond, nil, func(s net.Conn) {
		time.Sleep(2 * time.Second)
		s.Close()
	})
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("idle flow not closed")
	}
	_ = c
}

// Client sends a request and half-closes; upstream answers after EOF.
func TestSpliceForwardsHalfClose(t *testing.T) {
	c, _ := relay(t, time.Second, nil, func(s net.Conn) {
		defer s.Close()
		n, _ := io.Copy(io.Discard, s)
		s.Write([]byte{byte(n)})
	})
	c.Write([]byte("hello"))
	c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || len(got) != 1 || got[0] != 5 {
		t.Fatalf("reply after half-close = %v, %v; want [5]", got, err)
	}
}

func TestSpliceCountsWhileRunning(t *testing.T) {
	m := &metrics.Counter{}
	release := make(chan struct{})
	c, _ := relay(t, time.Second, m, func(s net.Conn) {
		defer s.Close()
		s.Write(make([]byte, 1000))
		<-release
	})
	buf := make([]byte, 1000)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, in, _, _ := m.Snapshot(); in != 1000 {
		t.Fatalf("bytes in while flow is open = %d, want 1000", in)
	}
	close(release)
}

// A peer that stops reading must not pin the flow forever: once nothing moves
// in either direction for the idle timeout, the flow is torn down.
func TestSpliceStalledReaderIsClosed(t *testing.T) {
	_, done := relay(t, 200*time.Millisecond, nil, func(s net.Conn) {
		defer s.Close()
		chunk := make([]byte, 64*1024)
		for {
			if _, err := s.Write(chunk); err != nil {
				return
			}
		}
	})
	// the client never reads
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("flow with a stalled reader was not closed")
	}
}

// A peer that never sends its own FIN must not hold a half-closed flow for
// the full idle timeout.
func TestSpliceHalfClosedFlowIsBounded(t *testing.T) {
	old := halfCloseIdleNs.Load()
	halfCloseIdleNs.Store(int64(200 * time.Millisecond))
	defer halfCloseIdleNs.Store(old)

	c, done := relay(t, 10*time.Second, nil, func(up net.Conn) {
		_, _ = io.Copy(io.Discard, up) // reads to EOF, never answers, never closes
		select {}
	})
	_, _ = c.Write([]byte("bye"))
	c.(*net.TCPConn).CloseWrite()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("half-closed flow still open after 3s (limit 200ms, idle 10s)")
	}
}
