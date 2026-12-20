package hy2

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const udpIdle = 2 * time.Minute

// udpRelay carries the UDP sessions of one logged-in connection.
type udpRelay struct {
	s     *Server
	c     *quic.Conn
	mu    sync.Mutex
	sess  map[uint32]*udpSession
	maxDG int
	stop  chan struct{}
	once  sync.Once
}

type udpSession struct {
	id   uint32
	pc   *net.UDPConn
	df   defrag
	pkt  uint16
	last time.Time
}

func newUDPRelay(s *Server, c *quic.Conn) *udpRelay {
	return &udpRelay{s: s, c: c, sess: map[uint32]*udpSession{}, maxDG: 1200, stop: make(chan struct{})}
}

func (u *udpRelay) close() {
	u.once.Do(func() {
		close(u.stop)
		u.mu.Lock()
		for id, ss := range u.sess {
			ss.pc.Close()
			delete(u.sess, id)
		}
		u.mu.Unlock()
	})
}

func (u *udpRelay) run() {
	go u.reap()
	for {
		b, err := u.c.ReceiveDatagram(context.Background())
		if err != nil {
			u.close()
			return
		}
		m, err := parseUDP(b)
		if err != nil {
			continue
		}
		u.mu.Lock()
		ss := u.sess[m.Session]
		if ss == nil {
			pc, err := net.ListenUDP("udp4", nil)
			if err != nil {
				u.mu.Unlock()
				continue
			}
			ss = &udpSession{id: m.Session, pc: pc}
			u.sess[m.Session] = ss
			go u.readBack(ss)
		}
		ss.last = time.Now()
		data, ok := ss.df.feed(m)
		u.mu.Unlock()
		if !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ap, err := u.s.resolve(ctx, m.Addr)
		cancel()
		if err != nil {
			continue
		}
		_, _ = ss.pc.WriteToUDPAddrPort(data, ap)
	}
}

// readBack sends what the remote side answers back to the client.
func (u *udpRelay) readBack(ss *udpSession) {
	buf := make([]byte, 65535)
	for {
		n, from, err := ss.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		u.mu.Lock()
		ss.last = time.Now()
		ss.pkt++
		m := udpMsg{Session: ss.id, Packet: ss.pkt, Addr: from.String(), Data: buf[:n]}
		max := u.maxDG
		u.mu.Unlock()
		for range 2 {
			err = nil
			for _, f := range fragment(m, max) {
				if err = u.c.SendDatagram(f.encode()); err != nil {
					break
				}
			}
			var tl *quic.DatagramTooLargeError
			if errors.As(err, &tl) && int(tl.MaxDatagramPayloadSize) < max {
				max = int(tl.MaxDatagramPayloadSize)
				u.mu.Lock()
				u.maxDG = max
				u.mu.Unlock()
				continue
			}
			break
		}
	}
}

func (u *udpRelay) reap() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-u.stop:
			return
		case <-t.C:
			u.mu.Lock()
			for id, ss := range u.sess {
				if time.Since(ss.last) > udpIdle {
					ss.pc.Close()
					delete(u.sess, id)
				}
			}
			u.mu.Unlock()
		}
	}
}
