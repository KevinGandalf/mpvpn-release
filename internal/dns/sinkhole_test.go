package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/miekg/dns"
)

// cnameUp answers A queries with a CNAME to tracker.example and an address.
type cnameUp struct{ fakeUplink }

func (*cnameUp) DialContext(context.Context, string, string) (net.Conn, error) {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		buf := make([]byte, 512)
		n, err := s.Read(buf)
		if err != nil {
			return
		}
		q := new(dns.Msg)
		if q.Unpack(buf[:n]) != nil {
			return
		}
		r := new(dns.Msg)
		r.SetReply(q)
		name := q.Question[0].Name
		if name == "metrics.shop.example." || name == "ok.shop.example." {
			r.Answer = append(r.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "x.tracker.example."})
			name = "x.tracker.example."
		}
		r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)})
		b, _ := r.Pack()
		_, _ = s.Write(b)
	}()
	return c, nil
}

type replies struct {
	net.PacketConn
	got chan []byte
}

func (r replies) WriteTo(b []byte, _ net.Addr) (int, error) {
	r.got <- append([]byte(nil), b...)
	return len(b), nil
}

func TestSinkhole(t *testing.T) {
	h := New(config.DNSConfig{TunnelDNS: "10.0.0.1:53", CacheSize: 64, CacheTTL: time.Minute}, rules.New(nil), uplink.NewSet([]uplink.Uplink{&cnameUp{}}), balancer.NewFailover())
	e := sinkhole.New(t.TempDir(), nil)
	h.SetSinkhole(e)
	e.SetStats(true, true)
	cfg := sinkhole.Config{Enabled: true, Lists: []string{"mine"}, Custom: []sinkhole.Custom{{Name: "mine", Names: []string{"tracker.example"}}},
		Allow: []string{"ok.shop.example"}, Targets: []sinkhole.Target{{Target: "vlan:10"}}}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	e.Configure(cfg)
	vlan.Set(vlan.NewPolicy([]config.VLANConfig{{ID: 10, Address: "10.10.0.1/24"}}, func() string { return "eth0" }))
	defer vlan.Set(nil)
	out := replies{got: make(chan []byte, 1)}
	ask := func(src, name string, typ uint16) *dns.Msg {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion(name+".", typ)
		b, _ := q.Pack()
		ip := netip.MustParseAddr(src)
		h.HandleUDP(out, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 5353)), b, name, uplink.FlowKey{Src: ip, Proto: 17, DstPort: 53})
		select {
		case b := <-out.got:
			m := new(dns.Msg)
			if err := m.Unpack(b); err != nil || m.Id != q.Id {
				t.Fatalf("%s: %v", name, err)
			}
			return m
		default:
			t.Fatalf("%s: no answer", name)
			return nil
		}
	}
	sunk := func(m *dns.Msg) bool {
		a, ok := m.Answer[0].(*dns.A)
		return len(m.Answer) == 1 && ok && a.A.Equal(net.IPv4zero) && m.Rcode == 0
	}
	const lan = "192.0.2.50"
	if !sunk(ask(lan, "www.tracker.example", dns.TypeA)) {
		t.Fatal("listed name answered")
	}
	if m := ask(lan, "www.tracker.example", dns.TypeHTTPS); len(m.Answer) != 0 || m.Rcode != 0 {
		t.Fatalf("HTTPS record: %v", m)
	}
	// hidden behind a CNAME, first from the resolver, then from the cache
	for range 2 {
		if !sunk(ask(lan, "metrics.shop.example", dns.TypeA)) {
			t.Fatal("CNAME to a listed name answered")
		}
	}
	if sunk(ask(lan, "ok.shop.example", dns.TypeA)) || sunk(ask(lan, "www.example", dns.TypeA)) {
		t.Fatal("allowed name blocked")
	}
	// a VLAN with the blocker off, and the box itself; the cache is shared
	for _, src := range []string{"10.10.0.5", "127.0.0.1"} {
		if sunk(ask(src, "www.tracker.example", dns.TypeA)) || sunk(ask(src, "metrics.shop.example", dns.TypeA)) {
			t.Fatalf("%s is filtered", src)
		}
	}
	// on OpenWrt the router's own queries are dnsmasq's, for the LAN
	behindDnsmasq = true
	defer func() { behindDnsmasq = false }()
	if !sunk(ask("127.0.0.1", "www.tracker.example", dns.TypeA)) {
		t.Fatal("query of dnsmasq not filtered")
	}
	r := e.Report(9, netip.Addr{})
	if r.Total != 6 || r.Blocked != 4 || len(r.Clients) != 2 || r.Names[0].Name != "metrics.shop.example" {
		t.Fatalf("%+v", r)
	}
}

type lanConn struct{ net.Conn }

func (lanConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 50), Port: 4000} }

func TestSinkholeTCP(t *testing.T) {
	h := New(config.DNSConfig{CacheSize: 4}, rules.New(nil), uplink.NewSet(nil), nil)
	e := sinkhole.New(t.TempDir(), nil)
	h.SetSinkhole(e)
	client, server := net.Pipe()
	defer client.Close()
	src := netip.MustParseAddr("192.0.2.50")
	if _, wrapped := h.FilterTCP(lanConn{server}, src).(*tcpFilter); wrapped {
		t.Fatal("wrapped although nothing is blocked")
	}
	e.Configure(sinkhole.Config{Enabled: true, Lists: []string{}, Deny: []string{"ads.example"}})
	f := h.FilterTCP(lanConn{server}, src)
	query := func(name string) []byte {
		q := new(dns.Msg)
		q.SetQuestion(name+".", dns.TypeA)
		b, _ := q.Pack()
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	}
	read := func() []byte {
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(client, l[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(client, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	passed := make(chan []byte, 1)
	go func() {
		b := make([]byte, len(query("ok.example")))
		if _, err := io.ReadFull(f, b); err == nil {
			passed <- b
		}
	}()
	if _, err := client.Write(query("www.ads.example")); err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	if m.Unpack(read()) != nil || len(m.Answer) != 1 || !m.Answer[0].(*dns.A).A.Equal(net.IPv4zero) {
		t.Fatalf("blocked name: %v", m)
	}
	if _, err := client.Write(query("ok.example")); err != nil {
		t.Fatal(err)
	}
	if got := <-passed; string(got[2+12:]) != string(query("ok.example")[2+12:]) {
		t.Fatal("other query changed")
	}
	// an own answer never lands inside one of the resolver
	tf := f.(*tcpFilter)
	go func() {
		_, _ = f.Write([]byte{0})
		_, _ = f.Write([]byte{4, 'a', 'b'})
		_ = tf.reply([]byte{0, 1, 'X'})
		_, _ = f.Write([]byte{'c', 'd'})
	}()
	if a, b := read(), read(); string(a) != "X" || string(b) != "abcd" {
		t.Fatalf("%q %q", a, b)
	}
	// the resolver's answer leads to a listed name; a pause applies at once
	ans := new(dns.Msg)
	ans.SetQuestion("shop.example.", dns.TypeA)
	ans.Response = true
	ans.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "shop.example.", Rrtype: dns.TypeCNAME, Class: 1, Ttl: 60}, Target: "x.ads.example."}}
	for _, paused := range []bool{false, true} {
		if paused {
			e.Pause(time.Minute)
		}
		b := frame(ans)
		go func() { _, _ = f.Write(b[:5]); _, _ = f.Write(b[5:]) }()
		m := new(dns.Msg)
		if err := m.Unpack(read()); err != nil || m.Id != ans.Id || len(m.Answer) != 1 {
			t.Fatalf("%v %v", err, m)
		}
		if _, sunk := m.Answer[0].(*dns.A); sunk == paused {
			t.Fatalf("paused %v: %v", paused, m)
		}
	}
}
