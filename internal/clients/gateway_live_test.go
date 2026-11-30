package clients

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// TestGatewayLive runs the real probe; set up by tests/gateway-netns.sh
// (MPVPN_GW_LIVE="offlink target=want ...", run as root inside the box netns).
func TestGatewayLive(t *testing.T) {
	spec := strings.Fields(os.Getenv("MPVPN_GW_LIVE"))
	if len(spec) < 2 {
		t.Skip("MPVPN_GW_LIVE not set")
	}
	off := netip.MustParseAddr(spec[0])
	want := map[netip.Addr]string{}
	var ts []netip.Addr
	for _, kv := range spec[1:] {
		k, v, _ := strings.Cut(kv, "=")
		a := netip.MustParseAddr(k)
		want[a], ts = v, append(ts, a)
	}
	got := gatewayProbe(context.Background(), ts, off)
	for a, w := range want {
		if got[a] != w {
			t.Errorf("%s: %q, want %q", a, got[a], w)
		}
	}
}
