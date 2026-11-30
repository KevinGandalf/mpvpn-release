package stack

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// VLAN 10 goes only through nord-*, VLAN 20 only through mullvad (with
// fallback), VLAN 30 only out of the WAN; the untagged LAN uses everything.
func TestPickVLANPool(t *testing.T) {
	nordDE := &fakeUp{name: "nord-de", healthy: true}
	nordFR := &fakeUp{name: "nord-fr", healthy: true}
	mull := &fakeUp{name: "mullvad", healthy: true}
	ivpn := &fakeUp{name: "ivpn", healthy: true}
	direct := &fakeUp{name: uplink.DirectName, healthy: true}
	ing := &Ingress{
		uplinks:  uplink.NewSet([]uplink.Uplink{nordDE, nordFR, mull, ivpn}),
		balancer: balancer.NewStrategy("wrr"),
		rules: rules.New([]config.RuleConfig{
			{Match: config.MatchConfig{Domain: "bank.example"}, Uplink: "ivpn"},
			{Match: config.MatchConfig{Domain: "wan.example"}, Uplink: uplink.DirectName},
		}),
		direct: direct,
	}
	vlan.Set(vlan.NewPolicy([]config.VLANConfig{
		{ID: 10, Address: "10.10.0.1/24", Uplinks: []string{"nord-de", "nord-fr"}},
		{ID: 20, Address: "10.20.0.1/24", Uplinks: []string{"mullvad"}, Fallback: true},
		{ID: 30, Address: "10.30.0.1/24", Uplinks: []string{uplink.DirectName}},
	}, func() string { return "eth0" }))
	defer vlan.Set(nil)

	var mu sync.Mutex
	seen := map[string]string{}
	SetFlowObserver(func(src netip.Addr, up string) { mu.Lock(); seen[src.String()] = up; mu.Unlock() })
	defer SetFlowObserver(nil)

	pick := func(src, domain string) string {
		u := ing.pick(uplink.FlowKey{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr("93.184.216.34"), DstPort: 443, Proto: 6, Domain: domain})
		if u == nil {
			return "<drop>"
		}
		return u.Name()
	}
	for n := 0; n < 20; n++ {
		if got := pick("10.10.0.5", ""); got != "nord-de" && got != "nord-fr" {
			t.Fatalf("VLAN 10 left through %s", got)
		}
		if got := pick("10.20.0.5", ""); got != "mullvad" {
			t.Fatalf("VLAN 20 left through %s", got)
		}
	}
	// a rule to an uplink outside the pool is ignored for the VLAN …
	if got := pick("10.10.0.5", "bank.example"); got == "ivpn" {
		t.Fatal("rule took VLAN 10 out of its pool")
	}
	// … and applies to the LAN
	if got := pick("192.168.1.5", "bank.example"); got != "ivpn" {
		t.Fatalf("LAN rule: %s", got)
	}
	if got := pick("10.10.0.5", "wan.example"); got == uplink.DirectName {
		t.Fatal("direct rule took VLAN 10 out of the tunnels")
	}
	if got := pick("10.30.0.5", ""); got != uplink.DirectName {
		t.Fatalf("WAN-only VLAN: %s", got)
	}
	// pool down: VLAN 10 is dropped, VLAN 20 falls back
	nordDE.healthy, nordFR.healthy, mull.healthy = false, false, false
	ing.uplinks.Replace([]uplink.Uplink{mull, ivpn})
	if got := pick("10.10.0.5", ""); got != "<drop>" {
		t.Fatalf("VLAN 10 without its uplinks went through %s", got)
	}
	if got := pick("10.20.0.5", ""); got != "ivpn" {
		t.Fatalf("VLAN 20 fallback: %s", got)
	}
	if ing.hasOther(uplink.FlowKey{Src: netip.MustParseAddr("10.10.0.5")}, map[string]bool{}) {
		t.Fatal("hasOther offers uplinks outside the VLAN's pool")
	}
	if u := ing.pickExcluding(uplink.FlowKey{Src: netip.MustParseAddr("10.10.0.5")}, map[string]bool{}); u != nil {
		t.Fatalf("failover left the pool: %s", u.Name())
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["10.20.0.5"] != "ivpn" || seen["192.168.1.5"] != "ivpn" {
		t.Fatalf("observer: %v", seen)
	}
}
