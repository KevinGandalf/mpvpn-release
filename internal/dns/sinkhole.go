package dns

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/KevinGandalf/mpvpn-Full/internal/hostcfg"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/miekg/dns"
)

// The DNS blocker (docs/dns-sinkhole.md): listed names get 0.0.0.0, on which
// a connection fails at once, instead of a lookup.

// sinkTTL is short: switching the blocker off or adding an exception has to
// work soon.
const sinkTTL = 30

// behindDnsmasq: on OpenWrt dnsmasq asks for all devices of the LAN, so a
// query from the router itself is one of theirs. Which one is not known.
var behindDnsmasq = hostcfg.IsOpenWrt()

// SetSinkhole installs the blocker; call it before queries are served.
func (h *Handler) SetSinkhole(e *sinkhole.Engine) { h.sink = e }

// Sinkhole returns the blocker (nil: none).
func (h *Handler) Sinkhole() *sinkhole.Engine { return h.sink }

// sinkFilter is the blocker as it applies to one client. The zero value
// blocks nothing.
type sinkFilter struct {
	e      *sinkhole.Engine
	p      *sinkhole.Policy
	client netip.Addr
}

func (h *Handler) sinkholeFor(client net.Addr, src netip.Addr) sinkFilter {
	if h.sink == nil {
		return sinkFilter{}
	}
	id := 0
	if e := vlan.Current().Lookup(src); e != nil {
		id = e.ID
	}
	return sinkFilter{h.sink, h.sink.Policy(src, id, !clientIsLAN(client) && !behindDnsmasq), src}
}

// blocks decides about a query. Browsers ask for A and HTTPS records of every
// name; only the A query is counted, so a page view counts once.
func (f sinkFilter) blocks(q *dns.Msg, name string) bool {
	if f.p == nil || name == "" || len(q.Question) == 0 {
		return false
	}
	v := f.p.Check(name)
	if q.Question[0].Qtype == dns.TypeA {
		f.e.Count(name, f.client, v)
	}
	return v.Blocked
}

// blocksAnswer reports whether an answer leads to a listed name through a
// CNAME: trackers hide behind names of the visited site that way.
func (f sinkFilter) blocksAnswer(q *dns.Msg, response []byte, name string) bool {
	if f.p == nil || name == "" {
		return false
	}
	m := new(dns.Msg)
	if m.Unpack(response) != nil || f.p.Check(name).Allowed {
		return false
	}
	for _, rr := range m.Answer {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		if v := f.p.Check(c.Target); v.Blocked {
			if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
				f.e.CountAlias(name, f.client, v)
			}
			return true
		}
	}
	return false
}

// sinkholeReply answers a blocked query: A with 0.0.0.0, every other type
// (HTTPS, TXT, …) with "no such record".
func sinkholeReply(q *dns.Msg) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(q)
	r.RecursionAvailable = true
	if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: sinkTTL}, A: net.IPv4zero}}
	}
	return r
}

func (h *Handler) writeSinkhole(client net.PacketConn, addr net.Addr, q *dns.Msg) {
	if out, err := sinkholeReply(q).Pack(); err == nil {
		_, _ = client.WriteTo(out, addr)
	}
}

// FilterTCP wraps a client's DNS-over-TCP connection to a resolver, so that
// TCP is no way around the blocker or the DoH block: blocked queries are
// answered here and never reach the resolver, and answers that lead to a
// listed name are replaced.
func (h *Handler) FilterTCP(c net.Conn, src netip.Addr) net.Conn {
	doh := h.blockDoH.Load() && clientIsLAN(c.RemoteAddr())
	if !doh && h.sinkholeFor(c.RemoteAddr(), src).p == nil {
		return c
	}
	return &tcpFilter{Conn: c, h: h, doh: doh, src: src}
}

type tcpFilter struct {
	net.Conn
	h    *Handler
	doh  bool
	src  netip.Addr
	rest []byte // of a query that passed, not read yet

	mu  sync.Mutex // Write runs in the other direction's goroutine
	buf []byte     // answer of the resolver that is not complete yet
}

// sink is asked for every message: a pause or a new setting applies to open
// connections too.
func (f *tcpFilter) sink() sinkFilter { return f.h.sinkholeFor(f.RemoteAddr(), f.src) }

// Read returns the client's queries without the blocked ones.
func (f *tcpFilter) Read(p []byte) (int, error) {
	for len(f.rest) == 0 {
		var l [2]byte
		if _, err := io.ReadFull(f.Conn, l[:]); err != nil {
			return 0, eof(err)
		}
		q := make([]byte, 2+int(binary.BigEndian.Uint16(l[:])))
		copy(q, l[:])
		if _, err := io.ReadFull(f.Conn, q[2:]); err != nil {
			return 0, eof(err)
		}
		r := f.block(q[2:])
		if r == nil {
			f.rest = q
			break
		}
		if err := f.reply(r); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.rest)
	f.rest = f.rest[n:]
	return n, nil
}

func eof(err error) error {
	if err == io.ErrUnexpectedEOF {
		return io.EOF
	}
	return err
}

// block returns the answer to a blocked query, nil if it may pass.
func (f *tcpFilter) block(query []byte) []byte {
	q := new(dns.Msg)
	if q.Unpack(query) != nil || len(q.Question) == 0 {
		return nil
	}
	name := strings.TrimSuffix(q.Question[0].Name, ".")
	var r *dns.Msg
	switch {
	case f.doh && blockedDoH(name):
		r = new(dns.Msg)
		r.SetRcode(q, dns.RcodeNameError)
	case f.sink().blocks(q, name):
		r = sinkholeReply(q)
	default:
		return nil
	}
	f.h.Top().Add(name, "blocked")
	return frame(r)
}

// frame packs a message with its length in front (nil: impossible).
func frame(m *dns.Msg) []byte {
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)
}

// reply sends an own answer. Answers of the resolver are written as a whole,
// so it never lands inside one.
func (f *tcpFilter) reply(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.Conn.Write(b)
	return err
}

// Write passes the resolver's answers on, one complete message at a time.
func (f *tcpFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buf = append(f.buf, p...)
	for len(f.buf) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(f.buf))
		if len(f.buf) < n {
			break
		}
		if _, err := f.Conn.Write(f.checked(f.buf[:n])); err != nil {
			return 0, err
		}
		f.buf = f.buf[n:]
	}
	if len(f.buf) == 0 {
		f.buf = nil
	}
	return len(p), nil
}

// checked returns the answer, or a blocked one in its place.
func (f *tcpFilter) checked(b []byte) []byte {
	m := new(dns.Msg)
	sink := f.sink()
	if sink.p == nil || m.Unpack(b[2:]) != nil || len(m.Question) == 0 {
		return b
	}
	name := strings.TrimSuffix(m.Question[0].Name, ".")
	if !sink.blocksAnswer(m, b[2:], name) {
		return b
	}
	f.h.Top().Add(name, "blocked")
	if r := frame(sinkholeReply(m)); r != nil {
		return r
	}
	return b
}

// CloseWrite keeps the half-close of the wrapped connection.
func (f *tcpFilter) CloseWrite() error {
	if c, ok := f.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}
