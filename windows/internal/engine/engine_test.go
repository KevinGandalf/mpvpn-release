package engine

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// The test plays a PC with two VPN providers: real WireGuard tunnels over
// UDP on this machine. Both providers have the same "internet" behind them
// (a web server and a DNS server) that answers with the provider's name.

var (
	webIP  = netip.MustParseAddr("93.184.216.34")
	web2IP = netip.MustParseAddr("93.184.216.99")
	dnsIP  = netip.MustParseAddr("10.9.0.1")
	pcIP   = netip.MustParseAddr("198.18.53.1")
	pcIP6  = netip.MustParseAddr("fd6d:7076:706e:53::1")
)

func key(t *testing.T) (priv, pub []byte) {
	priv = make([]byte, 32)
	rand.Read(priv)
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

type provider struct {
	name string
	dev  *device.Device
	conf string
}

func newProvider(t *testing.T, name string) *provider {
	sPriv, sPub := key(t)
	cPriv, cPub := key(t)
	dev, n, err := netstack.CreateNetTUN([]netip.Addr{dnsIP, webIP, web2IP}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	d := device.NewDevice(dev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := d.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.8.0.2/32\n", hex.EncodeToString(sPriv), port, hex.EncodeToString(cPub))); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []netip.Addr{webIP, web2IP} {
		l, err := n.ListenTCPAddrPort(netip.AddrPortFrom(ip, 80))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					io.WriteString(c, name)
				}()
			}
		}()
	}
	u, err := n.ListenUDPAddrPort(netip.AddrPortFrom(dnsIP, 53))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			k, from, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:k]) != nil {
				continue
			}
			ip := webIP
			if m.Questions[0].Name.String() == "cdn.example.com." {
				ip = web2IP
			}
			m.Response = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: ip.As4()}}}
			if n := m.Questions[0].Name; n.String() == "alias.example.com." {
				m.Answers = append([]dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("t.ads.example.")}}}, m.Answers...)
			}
			b, _ := m.Pack()
			u.WriteTo(b, from)
		}
	}()
	b64 := base64.StdEncoding.EncodeToString
	p := &provider{name: name, dev: d, conf: fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/32\nDNS = %s\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\n", b64(cPriv), dnsIP, b64(sPub), port)}
	t.Cleanup(d.Close)
	return p
}

func (p *provider) connect(t *testing.T) uplink.Uplink {
	u, err := uplink.NewWGUplink(p.name, p.conf, netip.MustParseAddr("10.8.0.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	uplink.StartHealth(u, webIP.String()+":80", 300*time.Millisecond, time.Second, 2)
	for end := time.Now().Add(10 * time.Second); !u.Healthy(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(p.name, "does not come up")
		}
	}
	return u
}

// newPC is the PC's own network stack, wired to the engine like Windows is
// through the virtual card.
func newPC(t *testing.T, eng *channel.Endpoint) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, 1420, "")
	if e := s.CreateNIC(1, ep); e != nil {
		t.Fatal(e)
	}
	s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(pcIP.As4()).WithPrefix()}, stack.AddressProperties{})
	s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom16(pcIP6.As16()).WithPrefix()}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	wire := func(from, to *channel.Endpoint) {
		for {
			p := from.ReadContext(ctx)
			if p == nil {
				return
			}
			b := p.ToView().AsSlice()
			q := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
			p.DecRef()
			proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
			if b[0]>>4 == 6 {
				proto = ipv6.ProtocolNumber
			}
			to.InjectInbound(proto, q)
			q.DecRef()
		}
	}
	go wire(ep, eng)
	go wire(eng, ep)
	t.Cleanup(func() { cancel(); s.Close() })
	return s
}

func get(s *stack.Stack, ip netip.Addr) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
	if ip.Is6() {
		proto = ipv6.ProtocolNumber
	}
	c, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: 80}, proto)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	return string(b), err
}

func lookup(t *testing.T, s *stack.Stack, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	// any server: the engine answers port 53 itself
	c, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 18, 53, 2}), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	c.Write(b)
	c.SetReadDeadline(time.Now().Add(9 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if m.ID != 77 {
		t.Fatalf("id %d", m.ID)
	}
	return m
}

func setup(t *testing.T, strategy string) (*stack.Stack, *Engine, map[string]*provider) {
	a, b := newProvider(t, "a"), newProvider(t, "b")
	ep := channel.New(1024, 1420, "")
	e, err := New(ep, uplink.NewSet([]uplink.Uplink{a.connect(t), b.connect(t)}), strategy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return newPC(t, ep), e, map[string]*provider{"a": a, "b": b}
}

func TestConnectionsMoveToTheOtherTunnel(t *testing.T) {
	pc, _, ps := setup(t, Failover)
	if got, err := get(pc, webIP); err != nil || got != "a" {
		t.Fatalf("first: %q %v", got, err)
	}
	ps["a"].dev.Close()
	// The very next connection may hit the dead tunnel; it must still work.
	if got, err := get(pc, webIP); err != nil || got != "b" {
		t.Fatalf("after the failure: %q %v", got, err)
	}
	if m := lookup(t, pc, "example.org.", dnsmessage.TypeA); len(m.Answers) != 1 {
		t.Fatalf("DNS after the failure: %+v", m)
	}
}

func TestNothingLeavesWithoutTunnel(t *testing.T) {
	pc, _, ps := setup(t, Sites)
	ps["a"].dev.Close()
	ps["b"].dev.Close()
	if got, err := get(pc, webIP); err == nil {
		t.Fatalf("answer %q without a tunnel", got)
	}
}

func TestSiteKeepsItsTunnel(t *testing.T) {
	pc, e, _ := setup(t, Sites)
	for _, n := range []string{"www.example.com.", "cdn.example.com."} {
		if m := lookup(t, pc, n, dnsmessage.TypeA); len(m.Answers) != 1 {
			t.Fatalf("%s: %+v", n, m)
		}
	}
	first, err := get(pc, webIP)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		for _, ip := range []netip.Addr{webIP, web2IP} {
			if got, err := get(pc, ip); err != nil || got != first {
				t.Fatalf("%s: %q %v, want %q", ip, got, err, first)
			}
		}
	}
	// many sites use both tunnels
	used := map[string]int{}
	for i := range 200 {
		used[e.pick(netip.AddrFrom4([4]byte{9, 9, 1, byte(i)}), nil).Name()]++
	}
	if used["a"] < 50 || used["b"] < 50 {
		t.Fatalf("spread %v", used)
	}
}

func TestIPv6IsRefusedAtOnce(t *testing.T) {
	pc, _, _ := setup(t, Sites)
	start := time.Now()
	if got, err := get(pc, netip.MustParseAddr("2606:4700:4700::1111")); err == nil {
		t.Fatalf("IPv6 answered: %q", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %s: programs would hang before they use IPv4", d)
	}
	if m := lookup(t, pc, "example.com.", dnsmessage.TypeAAAA); len(m.Answers) != 0 || m.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("AAAA: %+v", m)
	}
}

func TestLeakProbe(t *testing.T) {
	pc, e, _ := setup(t, Sites)
	e.DNS.ExpectProbe("tok")
	for _, n := range []string{"a", "b", "b"} {
		if m := lookup(t, pc, n+".tok."+ProbeDomain+".", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("probe answered: %+v", m)
		}
	}
	if n, err := e.DNS.TakeProbe("tok"); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := e.DNS.TakeProbe("tok"); err == nil {
		t.Fatal("a probe counts once")
	}
}

func TestLocalNames(t *testing.T) {
	d := newDNS(nil)
	s := "t-online.de"
	d.LocalSuffix.Store(&s)
	for n, want := range map[string]bool{
		"nas": true, "fritz.box": true, "drucker.fritz.box": true, "1.178.168.192.in-addr.arpa": true,
		"1.0.20.172.in-addr.arpa": true, "1.0.40.172.in-addr.arpa": false,
		"example.com": false, "www.t-online.de": false, "notfritz.box": false,
	} {
		if d.isLocal(n) != want {
			t.Errorf("%s: local = %v", n, !want)
		}
	}
	s2 := "heim.example"
	d.LocalSuffix.Store(&s2)
	if !d.isLocal("nas.heim.example") {
		t.Error("own suffix")
	}
}
