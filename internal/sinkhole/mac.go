package sinkhole

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// macTable finds the MAC address of a client in the kernel's neighbour table.
// A device that just asked us is in it.
type macTable struct {
	read func() map[netip.Addr]string

	mu sync.Mutex
	at time.Time
	m  map[netip.Addr]string
}

func (t *macTable) lookup(ip netip.Addr) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	mac, ok := t.m[ip]
	if age := time.Since(t.at); age > 10*time.Second || !ok && age > time.Second {
		t.m, t.at = t.read(), time.Now()
		mac = t.m[ip]
	}
	return mac
}

func readARP() map[netip.Addr]string {
	out := map[netip.Addr]string{}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 || fs[3] == "00:00:00:00:00:00" {
			continue
		}
		if a, err := netip.ParseAddr(fs[0]); err == nil {
			out[a] = strings.ToLower(fs[3])
		}
	}
	return out
}
