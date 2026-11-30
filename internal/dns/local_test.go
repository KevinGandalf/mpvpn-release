package dns

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/miekg/dns"
)

type fakeLocal map[string]netip.Addr

func (f fakeLocal) Lookup(n string) (netip.Addr, bool) {
	n = strings.TrimSuffix(strings.TrimSuffix(n, "."), ".lan")
	a, ok := f[n]
	return a, ok
}
func (f fakeLocal) Domain() string { return "lan" }

type pcRec struct {
	net.PacketConn
	out []byte
}

func (p *pcRec) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.out = append([]byte(nil), b...)
	return len(b), nil
}

// Local names are answered from DHCP and unknown .lan names never leave.
func TestLocalNames(t *testing.T) {
	h := New(config.DNSConfig{CacheSize: 10, CacheTTL: time.Minute}, rules.New(nil), uplink.NewSet(nil), nil)
	h.SetLocalNames(fakeLocal{"nas": netip.MustParseAddr("192.168.50.20")})
	ask := func(name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		b, _ := q.Pack()
		pc := &pcRec{}
		h.HandleUDP(pc, &net.UDPAddr{}, b, name, uplink.FlowKey{})
		r := new(dns.Msg)
		if pc.out == nil || r.Unpack(pc.out) != nil {
			return nil
		}
		return r
	}
	if r := ask("nas.lan"); r == nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.168.50.20" {
		t.Fatalf("nas.lan: %v", r)
	}
	if r := ask("nas"); r == nil || len(r.Answer) != 1 {
		t.Fatalf("bare name: %v", r)
	}
	if r := ask("ghost.lan"); r == nil || r.Rcode != dns.RcodeNameError {
		t.Fatalf("unknown local name must be NXDOMAIN locally: %v", r)
	}
}
