package dns

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestHostIndexRememberLookup(t *testing.T) {
	h := NewHostIndex(16)
	ip := netip.MustParseAddr("1.2.3.4")
	h.Remember("api.netflix.com", []netip.Addr{ip}, time.Minute)
	if got := h.Lookup(ip); got != "api.netflix.com" {
		t.Fatalf("got %q", got)
	}
}

func TestHostIndexExpiry(t *testing.T) {
	h := NewHostIndex(16)
	ip := netip.MustParseAddr("8.8.8.8")
	h.Remember("example.com", []netip.Addr{ip}, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if got := h.Lookup(ip); got != "" {
		t.Fatalf("expired entry still present: %q", got)
	}
}

// A hostile zone returning many A records per answer must not grow the index
// past its size (it used to reach ~99k entries with maxSize 100).
func TestHostIndexStaysBounded(t *testing.T) {
	h := NewHostIndex(100)
	for r := 0; r < 1000; r++ {
		ips := make([]netip.Addr, 100)
		for i := range ips {
			ips[i] = netip.AddrFrom4([4]byte{10, byte(r >> 8), byte(r), byte(i)})
		}
		h.Remember(fmt.Sprintf("r%d.evil.test", r), ips, time.Hour)
	}
	if n := h.Size(); n > 100 {
		t.Fatalf("index grew to %d entries (max 100)", n)
	}
	last := netip.AddrFrom4([4]byte{10, byte(999 >> 8), byte(999 & 0xff), 0})
	if got := h.Lookup(last); got != "r999.evil.test" {
		t.Fatalf("most recent entry lost: %q", got)
	}
}
