package engine

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/sinkhole"

	"golang.org/x/net/dns/dnsmessage"
)

// The ad blocker: listed names get 0.0.0.0, on which a connection fails at
// once, instead of a lookup.

// blockTTL is short: switching the blocker off or adding an exception has to
// work soon.
const blockTTL = 30

// dohCanary: Firefox leaves DNS to the system while this name does not exist.
const dohCanary = "use-application-dns.net"

// filter is the blocker as it stands at one query. The zero value blocks
// nothing.
type filter struct {
	e *sinkhole.Engine
	p *sinkhole.Policy
}

func (d *DNS) filter() filter {
	e := d.Blocker.Load()
	return filter{e, e.Policy(netip.Addr{}, 0, true)}
}

func (f filter) on() bool { return f.p != nil }

// query returns the reply to a blocked query, nil if it may pass. Browsers ask
// for A, AAAA and HTTPS records of every name; only the A query is counted.
func (f filter) query(h dnsmessage.Header, q dnsmessage.Question, name string) []byte {
	if f.p == nil || name == "" {
		return nil
	}
	if name == dohCanary {
		return reply(h, q, dnsmessage.RCodeNameError)
	}
	v := f.p.Check(name)
	if q.Type == dnsmessage.TypeA {
		f.e.Count(name, netip.Addr{}, v)
	}
	if !v.Blocked {
		return nil
	}
	return blocked(h, q)
}

// answer returns r, or a blocked reply when r leads to a listed name through a
// CNAME: trackers hide behind names of the visited site that way.
func (f filter) answer(h dnsmessage.Header, q dnsmessage.Question, name string, r []byte) []byte {
	if f.p == nil || r == nil || name == "" || f.p.Check(name).Allowed {
		return r
	}
	var p dnsmessage.Parser
	if _, err := p.Start(r); err != nil || p.SkipAllQuestions() != nil {
		return r
	}
	for {
		a, err := p.AnswerHeader()
		if err != nil {
			return r
		}
		if a.Type != dnsmessage.TypeCNAME {
			if p.SkipAnswer() != nil {
				return r
			}
			continue
		}
		c, err := p.CNAMEResource()
		if err != nil {
			return r
		}
		if v := f.p.Check(c.CNAME.String()); v.Blocked {
			if q.Type == dnsmessage.TypeA {
				f.e.CountAlias(name, netip.Addr{}, v)
			}
			return blocked(h, q)
		}
	}
}

// blocked answers A with 0.0.0.0 and every other type with "no such record".
func blocked(h dnsmessage.Header, q dnsmessage.Question) []byte {
	if q.Type != dnsmessage.TypeA {
		return reply(h, q, dnsmessage.RCodeSuccess)
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired, RecursionAvailable: true},
		Questions: []dnsmessage.Question{q},
		Answers:   []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: blockTTL}, Body: &dnsmessage.AResource{}}},
	}
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}

// filterTCP passes DNS over TCP on, one query after the other, so that TCP is
// no way around the blocker.
func (d *DNS) filterTCP(client, server net.Conn) {
	defer client.Close()
	defer server.Close()
	for {
		client.SetDeadline(time.Now().Add(4 * dnsIdle))
		q, err := readFrame(client)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(q)
		if err != nil || h.Response {
			return
		}
		qs, err := p.Question()
		if err != nil {
			return
		}
		name := strings.TrimSuffix(strings.ToLower(qs.Name.String()), ".")
		f := d.filter()
		r := f.query(h, qs, name)
		if r == nil {
			server.SetDeadline(time.Now().Add(2 * dnsTry))
			if writeFrame(server, q) != nil {
				return
			}
			if r, err = readFrame(server); err != nil {
				return
			}
			r = f.answer(h, qs, name, r)
		}
		if writeFrame(client, r) != nil {
			return
		}
	}
}

func readFrame(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeFrame(c net.Conn, b []byte) error {
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}
