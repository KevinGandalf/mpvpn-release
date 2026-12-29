package wfp

import (
	"net/netip"
	"slices"
	"testing"
)

type conn struct {
	in, app, loop, tun bool
	proto              uint8
	local, remote      uint16
	to                 string
}

// allowed plays Windows: the matching rule with the highest weight decides.
func allowed(t *testing.T, m Mode, c conn) bool {
	t.Helper()
	to := netip.MustParseAddr(c.to)
	d := outbound
	if c.in {
		d = inbound
	}
	best, verdict := -1, true
	for _, r := range rulesFor(m) {
		switch {
		case r.dirs&d == 0, to.Is4() && !r.v4, to.Is6() && !r.v6,
			r.app && !c.app, r.loopback && !c.loop, r.tunnel && !c.tun,
			len(r.proto) > 0 && !slices.Contains(r.proto, c.proto),
			len(r.local) > 0 && !slices.Contains(r.local, c.local),
			len(r.remote) > 0 && !slices.Contains(r.remote, c.remote),
			len(r.to) > 0 && !slices.ContainsFunc(r.to, func(p netip.Prefix) bool { return p.Contains(to) }):
			continue
		}
		if int(r.weight) == best && r.permit != verdict {
			t.Fatalf("%s: rules of the same weight disagree", r.name)
		}
		if int(r.weight) > best {
			best, verdict = int(r.weight), r.permit
		}
	}
	return verdict
}

func TestRules(t *testing.T) {
	kill, killLAN, dns := Mode{Kill: true}, Mode{Kill: true, LAN: true}, Mode{DNS: true}
	for _, x := range []struct {
		name               string
		c                  conn
		kill, killLAN, dns bool
	}{
		{"website past the tunnels", conn{proto: tcp, local: 50000, remote: 443, to: "1.1.1.1"}, false, false, true},
		{"website past the tunnels, IPv6", conn{proto: tcp, local: 50000, remote: 443, to: "2606:4700::1111"}, false, false, true},
		{"WebRTC past the tunnels", conn{proto: udp, local: 50000, remote: 19302, to: "74.125.250.129"}, false, false, true},
		{"ping past the tunnels", conn{proto: 1, local: 8, to: "1.1.1.1"}, false, false, true},
		{"incoming from the internet", conn{in: true, proto: tcp, local: 3389, remote: 50000, to: "203.0.113.7"}, false, false, true},
		{"website through a tunnel", conn{tun: true, proto: tcp, local: 50000, remote: 443, to: "1.1.1.1"}, true, true, true},
		{"DNS through a tunnel", conn{tun: true, proto: udp, local: 50000, remote: 53, to: "198.18.53.2"}, true, true, true},
		{"the tunnel itself", conn{app: true, proto: udp, local: 50000, remote: 51820, to: "203.0.113.7"}, true, true, true},
		{"tunnel server's name", conn{app: true, proto: udp, local: 50000, remote: 53, to: "192.168.1.1"}, true, true, true},
		{"web interface", conn{loop: true, proto: tcp, local: 50000, remote: 7878, to: "127.0.0.1"}, true, true, true},
		{"DNS at the router", conn{proto: udp, local: 50000, remote: 53, to: "192.168.1.1"}, false, false, false},
		{"DNS over TLS at the router", conn{proto: tcp, local: 50000, remote: 853, to: "192.168.1.1"}, false, false, false},
		{"DNS at the router, IPv6", conn{proto: udp, local: 50000, remote: 53, to: "fe80::1"}, false, false, false},
		{"NAS", conn{proto: tcp, local: 50000, remote: 445, to: "192.168.1.20"}, false, true, true},
		{"NAS connects back", conn{in: true, proto: tcp, local: 445, remote: 50000, to: "192.168.1.20"}, false, true, true},
		{"printer search", conn{proto: udp, local: 50000, remote: 5353, to: "224.0.0.251"}, false, true, true},
		{"DHCP", conn{proto: udp, local: 68, remote: 67, to: "255.255.255.255"}, true, true, true},
		{"DHCP renewal", conn{proto: udp, local: 68, remote: 67, to: "192.168.1.1"}, true, true, true},
		{"DHCP port to the internet", conn{proto: udp, local: 68, remote: 67, to: "203.0.113.7"}, false, false, true},
		{"IPv6 neighbour", conn{proto: icmpv6, local: 135, to: "ff02::1:ff00:1"}, true, true, true},
		{"IPv6 ping", conn{proto: icmpv6, local: 128, to: "2606:4700::1111"}, false, false, true},
	} {
		for _, y := range []struct {
			name string
			m    Mode
			want bool
		}{{"kill", kill, x.kill}, {"kill with LAN", killLAN, x.killLAN}, {"DNS guard", dns, x.dns}} {
			if got := allowed(t, y.m, x.c); got != y.want {
				t.Errorf("%s, %s: allowed %v, want %v", x.name, y.name, got, y.want)
			}
		}
	}
	if rulesFor(Mode{LAN: true}) != nil {
		t.Error("rules although switched off")
	}
	if n := 4 * len(rulesFor(killLAN)); n > maxFilters {
		t.Errorf("up to %d filters, maxFilters is too small", n)
	}
}
