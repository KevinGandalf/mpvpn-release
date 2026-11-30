package uplink

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// socksServer is a small SOCKS5 server (CONNECT, UDP ASSOCIATE, optional
// login) living in a userspace network stack – like Mullvad's proxy on
// 10.64.0.1:1080 inside the relay.
func socksServer(t *testing.T, n *netstack.Net, ip string, port int, user, pass string, udp bool) {
	t.Helper()
	ln, err := n.ListenTCP(&net.TCPAddr{IP: net.ParseIP(ip), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go socksServe(n, ip, c, user, pass, udp)
		}
	}()
}

func socksServe(n *netstack.Net, ip string, c net.Conn, user, pass string, udp bool) {
	defer c.Close()
	r := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	io.ReadFull(r, methods)
	if user != "" {
		c.Write([]byte{5, 2})
		v := make([]byte, 2)
		io.ReadFull(r, v)
		u := make([]byte, v[1])
		io.ReadFull(r, u)
		pl := make([]byte, 1)
		io.ReadFull(r, pl)
		p := make([]byte, pl[0])
		io.ReadFull(r, p)
		if string(u) != user || string(p) != pass {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	} else {
		c.Write([]byte{5, 0})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		a := make([]byte, 4)
		io.ReadFull(r, a)
		host = net.IP(a).String()
	case 3:
		l := make([]byte, 1)
		io.ReadFull(r, l)
		d := make([]byte, l[0])
		io.ReadFull(r, d)
		host = string(d)
	}
	pb := make([]byte, 2)
	io.ReadFull(r, pb)
	port := binary.BigEndian.Uint16(pb)
	switch req[1] {
	case 1: // CONNECT
		out, err := n.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer out.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(out, r)
		io.Copy(c, out)
	case 3: // UDP ASSOCIATE
		if !udp {
			c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		pc, err := n.ListenUDP(&net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			return
		}
		defer pc.Close()
		la := pc.LocalAddr().(*net.UDPAddr)
		rep := []byte{5, 0, 0, 1}
		rep = append(rep, la.IP.To4()...)
		rep = binary.BigEndian.AppendUint16(rep, uint16(la.Port))
		c.Write(rep)
		go func() {
			buf := make([]byte, 65535)
			var client net.Addr
			for {
				k, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if client == nil || from.String() == client.String() {
					client = from
					dst, payload, err := transport.SplitSocksAddr(buf[3:k])
					if err != nil {
						continue
					}
					pc.WriteTo(append([]byte(nil), payload...), net.UDPAddrFromAddrPort(dst))
					continue
				}
				ap := from.(*net.UDPAddr).AddrPort()
				pkt := transport.AppendSocksAddr([]byte{0, 0, 0}, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
				pc.WriteTo(append(pkt, buf[:k]...), client)
			}
		}()
		io.Copy(io.Discard, r) // the association lives as long as this connection
	}
}

// udpEcho answers every datagram with "echo:"+payload.
func udpEcho(t *testing.T, n *netstack.Net, ip string, port int) {
	pc, err := n.ListenUDP(&net.UDPAddr{IP: net.ParseIP(ip), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte("echo:"), buf[:k]...), from)
		}
	}()
}

// TestProxyUplinkVia: a SOCKS5 uplink reaches a proxy inside a WireGuard
// tunnel (Mullvad's setup) – TCP via CONNECT, UDP via UDP ASSOCIATE, and a
// proxy without UDP falls back to the Via tunnel for UDP.
func TestProxyUplinkVia(t *testing.T) {
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)
	srv := "[Interface]\nPrivateKey = " + bPriv + "\nAddress = 10.9.8.2/32\nListenPort = 40301\n[Peer]\nPublicKey = " + aPub + "\nAllowedIPs = 10.9.8.1/32\n"
	server, err := NewWGUplink("relay", srv, netip.MustParseAddr("10.9.8.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	sn := server.net.Load()
	socksServer(t, sn, "10.9.8.2", 1080, "", "", true)         // like 10.64.0.1:1080
	socksServer(t, sn, "10.9.8.2", 1081, "alice", "pw", false) // with login, TCP only
	tcpHello(t, server, "10.9.8.2", 18097, "hello via socks")
	udpEcho(t, sn, "10.9.8.2", 5300)

	cli := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.8.1/32\nListenPort = 40302\n[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.8.2/32\nEndpoint = 127.0.0.1:40301\nPersistentKeepalive = 1\n"
	wg, err := NewWGUplink("mullvad-fra", cli, netip.MustParseAddr("10.9.8.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	dialHello(t, wg, "10.9.8.2:18097", "hello via socks", 15*time.Second) // tunnel up
	set := NewSet([]Uplink{wg})
	old := Lookup
	Lookup = set.Get
	defer func() { Lookup = old }()

	up, err := New("mullvad-socks", "[SOCKS5]\nServer = 10.9.8.2:1080\nVia = mullvad-fra\n", netip.Addr{}, 0, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	p := up.(*ProxyUplink)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, "tcp", "10.9.8.2:18097")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	c.Close()
	if string(b) != "hello via socks" {
		t.Fatalf("TCP through the proxy: %q", b)
	}
	// the health check goes through the proxy
	if !probeOnce(p, "10.9.8.2:18097", 5*time.Second, 3, nil) || !p.Healthy() {
		t.Fatal("health probe through the proxy failed")
	}
	// UDP ASSOCIATE
	uc, err := p.DialContext(ctx, "udp", "10.9.8.2:5300")
	if err != nil {
		t.Fatal(err)
	}
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	uc.Write([]byte("ping"))
	buf := make([]byte, 100)
	k, err := uc.Read(buf)
	uc.Close()
	if err != nil || string(buf[:k]) != "echo:ping" || p.Status()["udp"] != "proxy" {
		t.Fatalf("UDP through the proxy: %v %q %v", err, buf[:k], p.Status())
	}

	// a proxy with login and without UDP: TCP works, UDP goes through Via
	up2, err := New("mullvad-socks2", "[SOCKS5]\nServer = 10.9.8.2:1081\nVia = mullvad-fra\nUser = alice\nPassword = pw\n", netip.Addr{}, 0, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer up2.Close()
	p2 := up2.(*ProxyUplink)
	c, err = p2.DialContext(ctx, "tcp", "10.9.8.2:18097")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	uc, err = p2.DialContext(ctx, "udp", "10.9.8.2:5300")
	if err != nil {
		t.Fatal(err)
	}
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	uc.Write([]byte("x"))
	k, err = uc.Read(buf)
	uc.Close()
	if err != nil || string(buf[:k]) != "echo:x" || !strings.HasPrefix(p2.Status()["udp"].(string), "via ") {
		t.Fatalf("UDP fallback through Via: %v %q %v", err, buf[:k], p2.Status())
	}
	// wrong password
	up3, _ := New("bad", "[SOCKS5]\nServer = 10.9.8.2:1081\nVia = mullvad-fra\nUser = alice\nPassword = nope\n", netip.Addr{}, 0, 1, false)
	defer up3.Close()
	if _, err := up3.DialContext(ctx, "tcp", "10.9.8.2:18097"); err == nil {
		t.Fatal("wrong proxy password accepted")
	}
	// Via not running / a proxy as Via
	set.Replace([]Uplink{wg, p})
	up4, _ := New("chain", "[SOCKS5]\nServer = 10.9.8.2:1080\nVia = mullvad-socks\n", netip.Addr{}, 0, 1, false)
	if _, err := up4.DialContext(ctx, "tcp", "10.9.8.2:18097"); err == nil || !strings.Contains(err.Error(), "proxy itself") {
		t.Fatalf("proxy chained over a proxy: %v", err)
	}
	up5, _ := New("nowhere", "[SOCKS5]\nServer = 10.9.8.2:1080\nVia = gone\n", netip.Addr{}, 0, 1, false)
	if _, err := up5.DialContext(ctx, "tcp", "10.9.8.2:18097"); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("missing Via: %v", err)
	}
}

func TestParseProxy(t *testing.T) {
	for _, bad := range []string{"[SOCKS5]\n", "[SOCKS5]\nServer = nohost\n", "[SOCKS5]\nServer = a:1\nFoo = 1\n", "[SOCKS5]\nServer = a:1\nUDP = via\n", "[SOCKS5]\nServer = a:1\n[Peer]\n"} {
		if _, err := ParseProxy(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	c, err := ParseProxy("[SOCKS5]\nServer = socks5://se-sto-wg-socks5-001.relays.mullvad.net:1080\nVia = mullvad-fra\n")
	if err != nil || c.Server != "se-sto-wg-socks5-001.relays.mullvad.net:1080" || c.UDP != "auto" {
		t.Fatalf("%v %+v", err, c)
	}
	if !IsProxy("[SOCKS5]\nServer = a:1\n") || IsProxy("[Interface]\n") {
		t.Fatal("IsProxy")
	}
}

// licensedForTest unlocks the obfuscation gate (SOCKS5 uplinks, [Transport])
// for one test; go test runs with license enforcement on.
// TestProLicenseGates: without a license New refuses SOCKS5 uplinks and
// WireGuard uplinks with a [Transport] fallback (both Pro, feature
// "obfuscation"); plain WireGuard still starts.
