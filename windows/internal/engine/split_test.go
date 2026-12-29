package engine

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/split"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// ownIP is an address of this machine that is not loopback: it plays the
// server on the own line, which no tunnel can reach.
func ownIP(t *testing.T) netip.Addr {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr()
		}
	}
	t.Skip("no network")
	return netip.Addr{}
}

func TestSplit(t *testing.T) {
	pc, e, ps := setup(t, Failover) // a is the first choice
	ip := ownIP(t)
	set := func(rs ...split.Rule) {
		rs, err := split.Normalize(rs)
		if err != nil {
			t.Fatal(err)
		}
		e.Split.Store(split.Compile(rs))
	}

	// through a certain tunnel, by name; the other one takes over
	set(split.Rule{Name: "1", Domains: []string{"cdn.example.com"}, Tunnel: "b"})
	lookup(t, pc, "cdn.example.com.", dnsmessage.TypeA) // web2IP
	lookup(t, pc, "example.com.", dnsmessage.TypeA)     // webIP
	if got, err := get(pc, web2IP); err != nil || got != "b" {
		t.Fatalf("rule: %q %v", got, err)
	}
	if got, err := get(pc, webIP); err != nil || got != "a" {
		t.Fatalf("no rule: %q %v", got, err)
	}
	ps["b"].dev.Close()
	if got, err := get(pc, web2IP); err != nil || got != "a" {
		t.Fatalf("the rule's tunnel failed: %q %v", got, err)
	}

	// past the tunnels
	l, err := net.Listen("tcp4", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "own line")
			c.Close()
		}
	}()
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	local := func() string {
		c, err := gonet.DialTCP(pc, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip.As4()), Port: port}, ipv4.ProtocolNumber)
		if err != nil {
			return ""
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	set(split.Rule{Name: "1", IPs: []string{ip.String()}})
	if got := local(); got != "own line" {
		t.Fatalf("by address: %q", got)
	}
	if n, _, _, _ := e.Direct().Snapshot(); n != 1 {
		t.Fatalf("%d connections counted", n)
	}
	var asked netip.AddrPort
	owner := func(udp bool, a netip.AddrPort) string { asked = a; return `C:\Apps\spiel.exe` }
	e.Owner.Store(&owner)
	set(split.Rule{Name: "1", Programs: []string{"Spiel.exe"}})
	if got := local(); got != "own line" || asked.Addr() != pcIP || asked.Port() == 0 {
		t.Fatalf("by program: %q, asked for %v", got, asked)
	}

	// a rule for the own line never falls back to a tunnel
	l.Close()
	if got := local(); got != "" {
		t.Fatalf("answer %q", got)
	}
}

// Names of a "direct" rule are asked at the own line's resolver, others never.
func TestSplitDNS(t *testing.T) {
	pc, e, _ := setup(t, Failover)
	u, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Skip("port 53:", err)
	}
	defer u.Close()
	seen := make(chan string, 9)
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			m.Unpack(b[:n])
			seen <- m.Questions[0].Name.String()
			m.Response = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}}}
			r, _ := m.Pack()
			u.WriteTo(r, from)
		}
	}()
	uplink.SetPhysicalDNS([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	defer uplink.SetPhysicalDNS(nil)
	rs, _ := split.Normalize([]split.Rule{{Name: "Bank", Domains: []string{"bank.example"}}})
	e.Split.Store(split.Compile(rs))
	ip := func(n string) [4]byte {
		return lookup(t, pc, n, dnsmessage.TypeA).Answers[0].Body.(*dnsmessage.AResource).A
	}
	if ip("www.bank.example.") != [4]byte{192, 0, 2, 9} || ip("example.com.") != webIP.As4() {
		t.Error("wrong resolver")
	}
	if n := len(seen); n != 1 {
		t.Errorf("%d queries at the own line", n)
	}
	if e.DNS.hostOf(netip.MustParseAddr("192.0.2.9")) != "www.bank.example" {
		t.Error("name not remembered")
	}
}
