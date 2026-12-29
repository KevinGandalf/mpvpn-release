package winsys

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestOwner(t *testing.T) {
	me, _ := os.Executable()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := Owner(false, netip.MustParseAddrPort(c.LocalAddr().String())); !strings.EqualFold(got, me) {
		t.Errorf("TCP: %q, want %q", got, me)
	}
	if got := Owner(false, netip.MustParseAddrPort(l.Addr().String())); got != me && got != "" {
		t.Errorf("listener: %q", got)
	}
	u, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	port := uint16(u.LocalAddr().(*net.UDPAddr).Port)
	if got := Owner(true, netip.AddrPortFrom(netip.MustParseAddr("198.18.53.1"), port)); !strings.EqualFold(got, me) {
		t.Errorf("UDP: %q, want %q", got, me)
	}
	if ps := Programs(); len(ps) == 0 {
		t.Error("no programs")
	} else {
		t.Log(ps)
	}
	FlushDNS()
}
