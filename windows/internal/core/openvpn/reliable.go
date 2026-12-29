package openvpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// keyState is one TLS session on the control channel (key id 0 after the
// hard reset, 1–7 after renegotiations). It runs OpenVPN's reliability layer:
// every control message carries a packet id, is acknowledged by the peer and
// sent again until it is; received messages are acknowledged and delivered in
// order to the TLS layer.
type keyState struct {
	s     *Session
	keyID byte

	mu       sync.Mutex
	cond     *sync.Cond
	nextID   uint32
	unacked  map[uint32]*outMsg
	expected uint32
	early    map[uint32]*ctrlPacket
	toAck    []uint32
	inbuf    bytes.Buffer
	closed   bool
	err      error
	lastProg time.Time // last time a message was acknowledged or delivered
}

type outMsg struct {
	pkt   *ctrlPacket
	sent  time.Time
	rto   time.Duration
	tries int
}

const (
	sendWindow = 6
	rtoInitial = time.Second
	rtoMax     = 8 * time.Second
)

func newKeyState(s *Session, keyID byte) *keyState {
	ks := &keyState{s: s, keyID: keyID, unacked: map[uint32]*outMsg{}, early: map[uint32]*ctrlPacket{}, lastProg: time.Now()}
	ks.cond = sync.NewCond(&ks.mu)
	return ks
}

// sendMsg queues a reliable message (waits while the send window is full).
func (ks *keyState) sendMsg(op byte, payload []byte) error {
	ks.mu.Lock()
	for len(ks.unacked) >= sendWindow && !ks.closed {
		ks.cond.Wait()
	}
	if ks.closed {
		err := ks.err
		ks.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return err
	}
	p := &ctrlPacket{op: op, keyID: ks.keyID, id: ks.nextID, payload: payload}
	ks.nextID++
	m := &outMsg{pkt: p, sent: time.Now(), rto: rtoInitial, tries: 1}
	ks.unacked[p.id] = m
	acks := ks.takeAcksLocked()
	ks.mu.Unlock()
	return ks.s.sendControl(p, acks)
}

// takeAcksLocked returns up to maxAcksPerPacket pending acknowledgements.
func (ks *keyState) takeAcksLocked() []uint32 {
	n := len(ks.toAck)
	if n > maxAcksPerPacket {
		n = maxAcksPerPacket
	}
	a := append([]uint32(nil), ks.toAck[:n]...)
	ks.toAck = ks.toAck[n:]
	return a
}

// receive handles a control packet for this key id.
func (ks *keyState) receive(p *ctrlPacket) {
	ks.mu.Lock()
	for _, a := range p.acks {
		if _, ok := ks.unacked[a]; ok {
			delete(ks.unacked, a)
			ks.lastProg = time.Now()
		}
	}
	if p.op != opAckV1 {
		ks.toAck = append(ks.toAck, p.id)
		if p.id >= ks.expected && p.id-ks.expected < 64 {
			if _, dup := ks.early[p.id]; !dup {
				ks.early[p.id] = p
			}
		}
		for {
			q, ok := ks.early[ks.expected]
			if !ok {
				break
			}
			delete(ks.early, ks.expected)
			ks.expected++
			ks.lastProg = time.Now()
			if q.op == opControlV1 {
				ks.inbuf.Write(q.payload)
			}
		}
	}
	ks.cond.Broadcast()
	var acks []uint32
	if len(ks.toAck) > 0 {
		acks = ks.takeAcksLocked()
	}
	ks.mu.Unlock()
	if len(acks) > 0 {
		_ = ks.s.sendControl(&ctrlPacket{op: opAckV1, keyID: ks.keyID}, acks)
	}
}

// waitReset waits until the peer's reset arrived and ours was acknowledged.
func (ks *keyState) waitReset(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() {
		ks.mu.Lock()
		ks.cond.Broadcast()
		ks.mu.Unlock()
	})
	defer stop()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for ks.expected == 0 || len(ks.unacked) > 0 {
		if ks.closed {
			if ks.err != nil {
				return ks.err
			}
			return net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("no answer from the server: %w", err)
		}
		ks.cond.Wait()
	}
	return nil
}

// tick retransmits overdue messages and flushes remaining acks. It returns
// an error when the peer stopped acknowledging for too long.
func (ks *keyState) tick(now time.Time, handWindow time.Duration) error {
	ks.mu.Lock()
	var resend []*ctrlPacket
	for _, m := range ks.unacked {
		if now.Sub(m.sent) >= m.rto {
			m.sent = now
			m.tries++
			if m.rto *= 2; m.rto > rtoMax {
				m.rto = rtoMax
			}
			resend = append(resend, m.pkt)
		}
	}
	stalled := len(ks.unacked) > 0 && now.Sub(ks.lastProg) > handWindow
	var acks []uint32
	if len(ks.toAck) > 0 {
		acks = ks.takeAcksLocked()
	}
	ks.mu.Unlock()
	if stalled {
		return errors.New("control channel: peer stopped answering")
	}
	for i, p := range resend {
		var a []uint32
		if i == 0 {
			a, acks = acks, nil
		}
		_ = ks.s.sendControl(p, a)
	}
	if len(acks) > 0 {
		_ = ks.s.sendControl(&ctrlPacket{op: opAckV1, keyID: ks.keyID}, acks)
	}
	return nil
}

func (ks *keyState) close(err error) {
	ks.mu.Lock()
	if !ks.closed {
		ks.closed = true
		ks.err = err
	}
	ks.cond.Broadcast()
	ks.mu.Unlock()
}

// tlsTransport adapts a key state to the net.Conn crypto/tls needs.
type tlsTransport struct {
	ks       *keyState
	deadline time.Time
	dlMu     sync.Mutex
}

func (t *tlsTransport) Read(b []byte) (int, error) {
	ks := t.ks
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for ks.inbuf.Len() == 0 {
		if ks.closed {
			if ks.err != nil {
				return 0, ks.err
			}
			return 0, io.EOF
		}
		t.dlMu.Lock()
		dl := t.deadline
		t.dlMu.Unlock()
		if !dl.IsZero() && time.Now().After(dl) {
			return 0, errTimeout
		}
		ks.cond.Wait()
	}
	return ks.inbuf.Read(b)
}

func (t *tlsTransport) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		c := b
		if len(c) > controlPayloadMax {
			c = c[:controlPayloadMax]
		}
		if err := t.ks.sendMsg(opControlV1, append([]byte(nil), c...)); err != nil {
			return n, err
		}
		n += len(c)
		b = b[len(c):]
	}
	return n, nil
}

func (t *tlsTransport) Close() error                     { t.ks.close(nil); return nil }
func (t *tlsTransport) LocalAddr() net.Addr              { return dummyAddr{} }
func (t *tlsTransport) RemoteAddr() net.Addr             { return dummyAddr{} }
func (t *tlsTransport) SetWriteDeadline(time.Time) error { return nil }
func (t *tlsTransport) SetDeadline(d time.Time) error    { return t.SetReadDeadline(d) }
func (t *tlsTransport) SetReadDeadline(d time.Time) error {
	t.dlMu.Lock()
	t.deadline = d
	t.dlMu.Unlock()
	// wake a reader so it notices the deadline (the session ticker also wakes
	// readers every tick)
	t.ks.mu.Lock()
	t.ks.cond.Broadcast()
	t.ks.mu.Unlock()
	return nil
}

type dummyAddr struct{}

func (dummyAddr) Network() string { return "openvpn" }
func (dummyAddr) String() string  { return "control-channel" }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var errTimeout net.Error = timeoutErr{}
