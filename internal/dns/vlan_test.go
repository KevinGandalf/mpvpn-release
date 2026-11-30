package dns

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/miekg/dns"
)

type namedUp struct {
	fakeUplink
	name  string
	dials atomic.Int32
}

func (n *namedUp) Name() string { return n.name }
func (n *namedUp) DialContext(ctx context.Context, nw, a string) (net.Conn, error) {
	n.dials.Add(1)
	return n.fakeUplink.DialContext(ctx, nw, a)
}

// A VLAN client's queries go only through the VLAN's uplinks, even when a
// rule names another uplink, and are cached apart from the LAN's.
func TestVLANQueriesStayInPool(t *testing.T) {
	mull := &namedUp{name: "mullvad"}
	nord := &namedUp{name: "nord"}
	ups := uplink.NewSet([]uplink.Uplink{mull, nord})
	h := New(config.DNSConfig{TunnelDNS: "10.0.0.1:53", CacheSize: 64, CacheTTL: time.Minute},
		rules.New([]config.RuleConfig{{Match: config.MatchConfig{Domain: "pinned.example"}, Uplink: "mullvad"}}), ups, balancer.NewFailover())
	vlan.Set(vlan.NewPolicy([]config.VLANConfig{
		{ID: 10, Address: "10.10.0.1/24", Uplinks: []string{"nord"}},
		{ID: 40, Address: "10.40.0.1/24", Uplinks: []string{"gone"}},
	}, func() string { return "eth0" }))
	defer vlan.Set(nil)

	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ask := func(src, name string) bool {
		q := new(dns.Msg)
		q.SetQuestion(name+".", dns.TypeA)
		b, _ := q.Pack()
		h.HandleUDP(client, client.LocalAddr(), b, name, uplink.FlowKey{Src: netip.MustParseAddr(src), Proto: 17, DstPort: 53})
		_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 512)
		_, _, err := client.ReadFrom(buf)
		return err == nil
	}
	if !ask("10.10.0.5", "pinned.example") || nord.dials.Load() != 1 || mull.dials.Load() != 0 {
		t.Fatalf("VLAN query: nord=%d mullvad=%d", nord.dials.Load(), mull.dials.Load())
	}
	if !ask("10.10.0.5", "www.example.org") || nord.dials.Load() != 2 || mull.dials.Load() != 0 {
		t.Fatalf("VLAN query 2: nord=%d mullvad=%d", nord.dials.Load(), mull.dials.Load())
	}
	// the LAN follows the rule …
	if !ask("192.168.1.9", "pinned.example") || mull.dials.Load() != 1 {
		t.Fatalf("LAN rule: mullvad=%d", mull.dials.Load())
	}
	// … and does not get the VLAN's cached answer (separate cache), nor the
	// VLAN the LAN's
	if !ask("192.168.1.9", "www.example.org") || mull.dials.Load() != 2 {
		t.Fatalf("LAN shared the VLAN cache: mullvad=%d", mull.dials.Load())
	}
	if !ask("10.10.0.7", "www.example.org") || nord.dials.Load() != 2 {
		t.Fatalf("VLAN cache not used: nord=%d", nord.dials.Load())
	}
	// a VLAN whose uplinks are all gone gets no answer, nothing is sent
	before := nord.dials.Load() + mull.dials.Load()
	if ask("10.40.0.5", "leak.example") || nord.dials.Load()+mull.dials.Load() != before {
		t.Fatal("query of a VLAN without uplinks left through another uplink")
	}
}
