package stack

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
)

func TestAddrFromTCPIP(t *testing.T) {
	v4 := tcpip.AddrFrom4([4]byte{10, 1, 2, 3})
	a := addrFromTCPIP(v4)
	if !a.Is4() || a.String() != "10.1.2.3" {
		t.Fatalf("v4 %v", a)
	}
	v6 := tcpip.AddrFrom16([16]byte{0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	b := addrFromTCPIP(v6)
	if !b.Is6() {
		t.Fatalf("v6 %v", b)
	}
}
