package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// The proxy resolves like the device itself: same VLAN pool, same blocks.
func TestResolveAsClient(t *testing.T) {
	mull, nord := &namedUp{name: "mullvad"}, &namedUp{name: "nord"}
	h := New(config.DNSConfig{TunnelDNS: "10.0.0.1:53", CacheSize: 64, CacheTTL: time.Minute}, rules.New(nil),
		uplink.NewSet([]uplink.Uplink{mull, nord}), balancer.NewFailover())
	h.SetBlockDoH(true)
	vlan.Set(vlan.NewPolicy([]config.VLANConfig{{ID: 10, Address: "10.10.0.1/24", Uplinks: []string{"nord"}}}, func() string { return "eth0" }))
	defer vlan.Set(nil)
	src := netip.MustParseAddr("10.10.0.5")
	_, _ = h.Resolve(context.Background(), src, "www.example.org")
	if nord.dials.Load() == 0 || mull.dials.Load() != 0 {
		t.Errorf("left the VLAN's pool: nord=%d mullvad=%d", nord.dials.Load(), mull.dials.Load())
	}
	before := nord.dials.Load()
	if _, err := h.Resolve(context.Background(), src, "dns.google"); !errors.Is(err, ErrNoName) || nord.dials.Load() != before {
		t.Errorf("DoH name not blocked: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Resolve(ctx, src, "slow.example"); err == nil {
		t.Error("no error for a cancelled lookup")
	}
}
