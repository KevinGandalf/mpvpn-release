package wfp

import "net/netip"

// Mode says what the rules shall stop.
type Mode struct {
	// Kill lets nothing out except through the tunnels. The rules stay when
	// the program crashes; only Release or a restart of Windows ends them.
	Kill bool
	// LAN: with Kill, devices in the own network stay reachable.
	LAN bool
	// DNS stops name lookups past the tunnels. Kill always includes it.
	DNS bool
}

// Off is true when no rules are needed.
func (m Mode) Off() bool { return !m.Kill && !m.DNS }

const (
	tcp    = 6
	udp    = 17
	icmpv6 = 58
)

type dirs uint8

const (
	outbound dirs = 1 << iota
	inbound
	both = outbound | inbound
)

// rule is one filter. Different kinds of conditions must all hold; of several
// values of one kind, one is enough (that is how Windows does it, too). For
// ICMP Windows puts the type into the local port and the code into the
// remote port.
type rule struct {
	name   string
	weight uint8 // higher wins
	permit bool
	dirs   dirs
	v4, v6 bool

	app      bool // this program
	loopback bool
	tunnel   bool // our virtual network card
	proto    []uint8
	local    []uint16
	remote   []uint16
	to       []netip.Prefix // address of the other side
}

func prefixes(s ...string) (out []netip.Prefix) {
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

var (
	private4 = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
	lan4     = append(prefixes("224.0.0.0/24", "239.255.0.0/16", "255.255.255.255/32"), private4...)
	lan6     = prefixes("fe80::/10", "fc00::/7", "ff02::/16")
	link6    = prefixes("fe80::/10")
)

func rulesFor(m Mode) []rule {
	if m.Off() {
		return nil
	}
	rs := []rule{
		// The tunnels themselves, and lookups of their servers' names.
		{name: "MPVPN Lite selbst", weight: 15, permit: true, dirs: both, v4: true, v6: true, app: true},
		{name: "Dieser PC mit sich selbst", weight: 14, permit: true, dirs: both, v4: true, v6: true, loopback: true},
		{name: "Durch die Tunnel", weight: 13, permit: true, dirs: both, v4: true, v6: true, tunnel: true},
		// Also DNS over TLS: the router may answer it and ask the provider.
		{name: "DNS am Tunnel vorbei", weight: 12, dirs: outbound, v4: true, v6: true, proto: []uint8{udp, tcp}, remote: []uint16{53, 853}},
	}
	if !m.Kill {
		return rs
	}
	rs = append(rs,
		// Without an address there is no network, and no tunnel either.
		rule{name: "DHCP", weight: 11, permit: true, dirs: both, v4: true, proto: []uint8{udp}, local: []uint16{68}, remote: []uint16{67},
			to: append(prefixes("255.255.255.255/32"), private4...)},
		rule{name: "DHCPv6", weight: 11, permit: true, dirs: both, v6: true, proto: []uint8{udp}, local: []uint16{546}, remote: []uint16{547},
			to: prefixes("fe80::/10", "ff02::1:2/128", "ff05::1:3/128")},
		// Finding neighbours and the router.
		rule{name: "IPv6 Router suchen", weight: 11, permit: true, dirs: outbound, v6: true, proto: []uint8{icmpv6}, local: []uint16{133}, remote: []uint16{0},
			to: prefixes("ff02::2/128")},
		rule{name: "IPv6 Router antwortet", weight: 11, permit: true, dirs: inbound, v6: true, proto: []uint8{icmpv6}, local: []uint16{134, 137}, remote: []uint16{0},
			to: link6},
		rule{name: "IPv6 Nachbarn", weight: 11, permit: true, dirs: both, v6: true, proto: []uint8{icmpv6}, local: []uint16{135, 136}, remote: []uint16{0}},
	)
	if m.LAN {
		rs = append(rs,
			rule{name: "Eigenes Netz", weight: 10, permit: true, dirs: both, v4: true, to: lan4},
			rule{name: "Eigenes Netz", weight: 10, permit: true, dirs: both, v6: true, to: lan6})
	}
	return append(rs, rule{name: "Alles andere sperren", weight: 0, dirs: both, v4: true, v6: true})
}

// maxFilters is the number of filter keys that Release looks for. Do not
// lower it: an older version may have left its rules behind.
const maxFilters = 128
