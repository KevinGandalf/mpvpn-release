package ipv6ra

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/clients"
)

// ra builds a router advertisement packet.
func ra(life uint16, flags byte, opts ...[]byte) []byte {
	p := make([]byte, 16)
	p[0], p[5] = typeRA, flags
	binary.BigEndian.PutUint16(p[6:], life)
	for _, o := range opts {
		p = append(p, o...)
	}
	b := make([]byte, ipv6Header, ipv6Header+len(p))
	b[0], b[6], b[7] = 0x60, protoICMPv6, 255
	binary.BigEndian.PutUint16(b[4:], uint16(len(p)))
	src := netip.MustParseAddr("fe80::1").As16()
	copy(b[8:], src[:])
	return append(b, p...)
}

func prefix(s string) []byte {
	p := netip.MustParsePrefix(s)
	o := make([]byte, 32)
	o[0], o[1], o[2], o[3] = 3, 4, byte(p.Bits()), 0xc0
	binary.BigEndian.PutUint32(o[4:], 7200)
	a := p.Addr().As16()
	copy(o[16:], a[:])
	return o
}

func rdnss(s string, life uint32) []byte {
	o := make([]byte, 24)
	o[0], o[1] = 25, 3
	binary.BigEndian.PutUint32(o[4:], life)
	a := netip.MustParseAddr(s).As16()
	copy(o[8:], a[:])
	return o
}

func TestAdvert(t *testing.T) {
	for _, c := range []struct {
		name          string
		pkt           []byte
		internet, dns bool
	}{
		{"internet and DNS", ra(1800, 0, prefix("2001:db8:1::/64"), rdnss("fd00::1", 1200)), true, true},
		{"ULA only", ra(1800, 0, prefix("fd00::/64")), false, false},
		{"ULA with DNS", ra(0, 0, prefix("fd00::/64"), rdnss("fd00::1", 1200)), false, true},
		{"DHCPv6 addresses", ra(1800, 0x80), true, true},
		{"DHCPv6 DNS", ra(0, 0x40), false, true},
		{"going away", ra(0, 0, prefix("2001:db8:1::/64"), rdnss("fd00::1", 0)), false, false},
	} {
		a, ok := parse(c.pkt)
		if !ok || a.internet() != c.internet || a.dns() != c.dns {
			t.Errorf("%s: ok=%v internet=%v dns=%v", c.name, ok, a.internet(), a.dns())
		}
	}
	bad := map[string][]byte{"short": ra(1800, 0)[:50], "option length 0": ra(1800, 0, make([]byte, 8)), "option too long": ra(1800, 0, []byte{3, 4, 64, 0, 0, 0, 0, 0})}
	bad["hop limit"] = ra(1800, 0)
	bad["hop limit"][7] = 64
	bad["global source"] = ra(1800, 0)
	bad["global source"][8] = 0x20
	for n, b := range bad {
		if _, ok := parse(b); ok {
			t.Errorf("%s accepted", n)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(ra(1800, 0, prefix("2001:db8::/64"), rdnss("fd00::1", 9)))
	f.Fuzz(func(t *testing.T, b []byte) { parse(b) })
}

func TestSolicitationChecksum(t *testing.T) {
	b := solicitation()
	sum := uint32(8 + protoICMPv6)
	for i := 8; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if sum != 0xffff {
		t.Fatalf("checksum: %#x", sum)
	}
}

func TestRecord(t *testing.T) {
	w := New(nil)
	now := time.Now()
	n := clients.Network{Name: "LAN", Iface: "eth0"}
	on, _ := parse(ra(1800, 0, prefix("2001:db8:1::/64")))
	off, _ := parse(ra(0, 0))
	w.record(on, n, "aa", now)
	if rs, _ := w.Routers(); len(rs) != 1 || !rs[0].Internet || rs[0].Network != "LAN" {
		t.Fatalf("%+v", rs)
	}
	w.record(off, n, "aa", now)
	if rs, _ := w.Routers(); len(rs) != 0 {
		t.Fatalf("switched off, still listed: %+v", rs)
	}
	w.record(on, n, "aa", now.Add(-time.Hour)) // never repeated
	if rs, _ := w.Routers(); len(rs) != 0 {
		t.Fatalf("expired, still listed: %+v", rs)
	}
	for i := range 3 * maxRouters {
		w.record(on, n, string(rune('a'+i)), now)
	}
	if rs, _ := w.Routers(); len(rs) != maxRouters {
		t.Fatalf("%d routers", len(rs))
	}
}
