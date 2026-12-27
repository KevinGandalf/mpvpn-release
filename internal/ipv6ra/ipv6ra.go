// Package ipv6ra notices routers that hand out IPv6 in the networks MPVPN
// serves. MPVPN tunnels IPv4 only and drops IPv6 – but a device in the same
// network as, say, a FRITZ!Box gets an IPv6 address (and an IPv6 DNS server)
// straight from that router and then goes past the box and its tunnels. The
// box cannot stop that; it can only see it and warn.
//
// It listens for router advertisements (ICMPv6 type 134) on a packet socket.
// That works with IPv6 switched off, or not even in the kernel, and does not
// give the box an IPv6 address. docs/leak-schutz.md.
package ipv6ra

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Router is a router that advertises IPv6.
type Router struct {
	MAC     string `json:"mac"`
	Addr    string `json:"addr"` // link-local address
	Network string `json:"network"`
	Iface   string `json:"iface"`
	VLAN    int    `json:"vlan,omitempty"`
	// Internet: devices can reach the internet over it (default route plus
	// global addresses).
	Internet bool `json:"internet"`
	// DNS: it names itself or others as DNS server – devices then ask that
	// server instead of MPVPN's resolver, even without IPv6 internet access.
	DNS      bool      `json:"dns"`
	Prefixes []string  `json:"prefixes,omitempty"`
	Servers  []string  `json:"servers,omitempty"` // DNS servers (RDNSS)
	Seen     time.Time `json:"seen"`
	expires  time.Time
}

// advert is what a router advertisement says.
type advert struct {
	src            netip.Addr
	router         time.Duration // lifetime as default router, 0 = none
	managed, other bool          // DHCPv6 for addresses / for DNS
	prefixes       []netip.Prefix
	rdnss          []netip.Addr
	rdnssLife      time.Duration
}

var globalUnicast = netip.MustParsePrefix("2000::/3")

const (
	protoICMPv6 = 58
	typeRS      = 133
	typeRA      = 134
	ipv6Header  = 40
)

// parse reads an IPv6 packet; ok is false unless it is a valid router
// advertisement (RFC 4861 6.1.2: hop limit 255, link-local source).
func parse(b []byte) (a advert, ok bool) {
	if len(b) < ipv6Header+16 || b[0]>>4 != 6 || b[6] != protoICMPv6 || b[7] != 255 {
		return a, false
	}
	a.src, _ = netip.AddrFromSlice(b[8:24])
	n := int(binary.BigEndian.Uint16(b[4:]))
	p := b[ipv6Header:]
	if n < 16 || n > len(p) || !a.src.IsLinkLocalUnicast() {
		return a, false
	}
	p = p[:n]
	if p[0] != typeRA || p[1] != 0 {
		return a, false
	}
	a.managed, a.other = p[5]&0x80 != 0, p[5]&0x40 != 0
	a.router = time.Duration(binary.BigEndian.Uint16(p[6:])) * time.Second
	for o := p[16:]; len(o) >= 2; {
		l := int(o[1]) * 8
		if l == 0 || l > len(o) {
			return a, false
		}
		switch {
		case o[0] == 3 && l == 32: // prefix information
			ip, _ := netip.AddrFromSlice(o[16:32])
			if bits := int(o[2]); bits <= 128 && binary.BigEndian.Uint32(o[4:]) > 0 {
				a.prefixes = append(a.prefixes, netip.PrefixFrom(ip, bits).Masked())
			}
		case o[0] == 25 && l >= 24: // recursive DNS servers (RFC 8106)
			life := time.Duration(binary.BigEndian.Uint32(o[4:])) * time.Second
			for i := 8; life > 0 && i+16 <= l; i += 16 {
				ip, _ := netip.AddrFromSlice(o[i : i+16])
				a.rdnss = append(a.rdnss, ip)
			}
			a.rdnssLife = max(a.rdnssLife, life)
		}
		o = o[l:]
	}
	return a, true
}

// internet: a default route and an address that works in the internet.
func (a advert) internet() bool {
	if a.router == 0 {
		return false
	}
	for _, p := range a.prefixes {
		if globalUnicast.Contains(p.Addr()) {
			return true
		}
	}
	return a.managed // the addresses come from DHCPv6
}

func (a advert) dns() bool { return len(a.rdnss) > 0 || a.managed || a.other }

// life is how long the advert counts without a newer one. Routers repeat
// theirs at least every 30 minutes.
func (a advert) life() time.Duration {
	return min(max(a.router, a.rdnssLife, 35*time.Minute), 3*time.Hour)
}

// solicitation is the IPv6 packet that asks all routers to advertise now. Its
// source is the unspecified address, so the answer goes to all devices.
func solicitation() []byte {
	b := make([]byte, ipv6Header+8)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], 8)
	b[6], b[7] = protoICMPv6, 255
	dst := netip.MustParseAddr("ff02::2").As16()
	copy(b[24:], dst[:])
	p := b[ipv6Header:]
	p[0] = typeRS
	sum := uint32(8 + protoICMPv6) // pseudo header: length, next header
	for _, s := range [][]byte{b[8:40], p} {
		for i := 0; i < len(s); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(s[i:]))
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[2:], ^uint16(sum))
	return b
}
