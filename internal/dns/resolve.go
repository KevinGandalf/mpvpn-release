package dns

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/miekg/dns"
)

// ErrNoName: the name does not exist – or MPVPN answers so (DoH block).
var ErrNoName = errors.New("name does not exist or is blocked")

// ErrNoAnswer: no resolver answered (tunnels down, query lost).
var ErrNoAnswer = errors.New("no answer from the DNS server")

// Resolve looks up the IPv4 addresses of name for the client src exactly as
// if the client had asked itself: rules, VLAN uplinks, blocks and cache apply.
func (h *Handler) Resolve(ctx context.Context, src netip.Addr, name string) ([]netip.Addr, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	q.SetEdns0(1232, false)
	pkt, err := q.Pack()
	if err != nil {
		return nil, ErrNoName
	}
	client := &net.UDPAddr{IP: src.AsSlice(), Port: 53}
	flow := uplink.FlowKey{Src: src, Proto: 17, DstPort: 53, Domain: name}
	// one repeat: a single lost datagram must not fail a page
	for try := 0; try < 2; try++ {
		c := &answerConn{got: make(chan []byte, 1)}
		// Dispatch also bounds the number of queries in flight.
		h.Dispatch(nil, c, client, bytes.Clone(pkt), name, flow)
		wait := 6 * time.Second
		if try == 0 {
			wait = 2 * time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
			continue
		case b := <-c.got:
			t.Stop()
			r := new(dns.Msg)
			if err := r.Unpack(b); err != nil && len(r.Answer) == 0 {
				return nil, ErrNoAnswer
			}
			if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
				return nil, ErrNoAnswer
			}
			var out []netip.Addr
			for _, rr := range r.Answer {
				if a, ok := rr.(*dns.A); ok {
					if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
						out = append(out, ip)
					}
				}
			}
			if len(out) == 0 {
				return nil, ErrNoName
			}
			return out, nil
		}
	}
	return nil, ErrNoAnswer
}

// answerConn catches the answer HandleUDP writes to its client.
type answerConn struct{ got chan []byte }

func (c *answerConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case c.got <- append([]byte(nil), p...):
	default:
	}
	return len(p), nil
}
func (c *answerConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (c *answerConn) Close() error                           { return nil }
func (c *answerConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (c *answerConn) SetDeadline(time.Time) error            { return nil }
func (c *answerConn) SetReadDeadline(time.Time) error        { return nil }
func (c *answerConn) SetWriteDeadline(time.Time) error       { return nil }
