package uplink

import (
	"fmt"
	"net/netip"
	"testing"
)

// Every kind of WireGuard tunnel must follow the physical network card.
func TestSocketsAreTied(t *testing.T) {
	const conf = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.0.2/32\n%s[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 127.0.0.1:9\nAllowedIPs = 0.0.0.0/0\n"
	for name, extra := range map[string]string{"WireGuard": "", "AmneziaWG": "Jc = 3\nJmin = 40\nJmax = 70\nS1 = 20\nS2 = 30\nH1 = 11\nH2 = 12\nH3 = 13\nH4 = 14\n"} {
		c := fmt.Sprintf(conf, extra)
		u, err := NewWGUplink(name, c, netip.MustParseAddr("10.8.0.2"), 1420, 1, false)
		if err != nil {
			t.Fatal(name, err)
		}
		if u.amnezia != (extra != "") {
			t.Errorf("%s: amnezia = %v", name, u.amnezia)
		}
		phys.Lock()
		n := len(phys.binds)
		phys.Unlock()
		if n != 1 {
			t.Errorf("%s: %d tied sockets, want 1", name, n)
		}
		u.Close()
	}
}
