package hy2

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func attackServer(t *testing.T) (*Server, *client) {
	t.Helper()
	s, err := Start(Options{Listen: "127.0.0.1:0", CacheDir: t.TempDir(), Auth: func(p string) (string, bool) { return "dev", p == "right" }, allowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dialClient(t, s.Addr().String())
}

// Without a login nothing but the website: no TCP streams, no datagrams.
func TestNoTunnelWithoutLogin(t *testing.T) {
	s, c := attackServer(t)
	echo, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer echo.Close()
	for _, pw := range []string{"", "wrong", "right "} {
		if r := c.do(t, "POST", "hysteria", "/auth", pw); r.StatusCode == statusAuthOK && pw != "right " {
			t.Fatalf("login with %q", pw)
		}
	}
	_ = c.qc.SendDatagram(udpMsg{Session: 1, FragN: 1, Addr: echo.LocalAddr().String(), Data: []byte("x")}.encode())
	_ = echo.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, _, err := echo.ReadFrom(make([]byte, 10)); err == nil {
		t.Fatalf("a datagram of %d bytes went out without a login", n)
	}
	if len(s.Devices()) != 0 {
		t.Fatal("device listed without a login")
	}
}

// A device must not use up the file descriptors the VPN needs.
func TestUDPSessionsAreLimited(t *testing.T) {
	s, c := attackServer(t)
	if r := c.do(t, "POST", "hysteria", "/auth", "right"); r.StatusCode != statusAuthOK {
		t.Fatal(r.StatusCode)
	}
	sink, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer sink.Close()
	if str, err := c.qc.OpenStream(); err == nil { // the relay starts with the first stream
		str.Write([]byte{0x44, 0x01, 0})
	}
	time.Sleep(100 * time.Millisecond)
	before := openFDs(t)
	for i := range 3000 {
		_ = c.qc.SendDatagram(udpMsg{Session: uint32(i), FragN: 1, Addr: sink.LocalAddr().String(), Data: []byte("x")}.encode())
		if i%50 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := openFDs(t) - before; n > maxUDPSessions+10 {
		t.Fatalf("%d sockets open for one device", n)
	} else if n < 100 {
		t.Fatalf("only %d sockets: the test did not reach the limit", n)
	}
	_ = s
}

// The box's own public address leads to its own services.
func TestOwnAddressRefused(t *testing.T) {
	old := ownAddr
	defer func() { ownAddr = old }()
	ownAddr = func(a netip.Addr) bool { return a == netip.MustParseAddr("203.0.113.5") }
	s := &Server{}
	if s.allowed(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("the box's own address is reachable")
	}
	if !s.allowed(netip.MustParseAddr("203.0.113.6")) {
		t.Fatal("a foreign address is refused")
	}
}
