package uplink

import (
	"net/netip"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

// A PSK agreed with a post-quantum KEM counts as post-quantum, also with
// "require post-quantum"; one of unknown origin does not.
func TestPSKKEMStatus(t *testing.T) {
	const k = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	conf := "[Interface]\nPrivateKey = " + k + "\nAddress = 172.18.0.9/32\n[Peer]\nPublicKey = " + k + "\nEndpoint = 127.0.0.1:9\nAllowedIPs = 0.0.0.0/0\n"
	for _, c := range []struct {
		psk     string
		require bool
		pq      bool
	}{
		{wgquick.PQMark + "ML-KEM-1024\nPresharedKey = " + k + "\n", true, true},
		{wgquick.PQMark + "ML-KEM-1024\nPresharedKey = " + k + "\n", false, true},
		{"PresharedKey = " + k + "\n", false, false},
	} {
		u, err := NewWGUplink("t", conf+c.psk, netip.MustParseAddr("172.18.0.9"), 1420, 1, c.require)
		if err != nil {
			t.Fatal(err)
		}
		st := u.Status()
		pq, _ := st["pq"].(bool)
		psk, _ := st["psk"].(bool)
		if pq != c.pq || psk == c.pq || (c.pq && (st["group"] != "ML-KEM-1024" || !u.pqReady())) {
			t.Errorf("%+v: %v", c, st)
		}
		_ = u.Close()
	}
}
