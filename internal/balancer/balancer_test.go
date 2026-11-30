package balancer

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// mockUplink implements the Uplink interface for testing.
type mockUplink struct {
	name    string
	healthy bool
	weight  int
	active  int64
	rtt     time.Duration
	m       *metrics.Counter
}

func newMock(name string, healthy bool, weight int, active int64, rtt time.Duration) *mockUplink {
	return &mockUplink{name: name, healthy: healthy, weight: weight, active: active, rtt: rtt, m: &metrics.Counter{}}
}

func (m *mockUplink) Name() string                                                 { return m.name }
func (m *mockUplink) Healthy() bool                                                { return m.healthy }
func (m *mockUplink) Weight() int                                                  { return m.weight }
func (m *mockUplink) Active() int64                                                { return m.active }
func (m *mockUplink) RTT() time.Duration                                           { return m.rtt }
func (m *mockUplink) Metrics() *metrics.Counter                                    { return m.m }
func (m *mockUplink) DialContext(_ context.Context, _, _ string) (net.Conn, error) { return nil, nil }
func (m *mockUplink) Close() error                                                 { return nil }

func TestHealthy(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 1, 0, 0),
		newMock("b", false, 1, 0, 0),
		newMock("c", true, 1, 0, 0),
	}
	healthy := Healthy(ups)
	if len(healthy) != 2 {
		t.Errorf("Healthy() = %d, want 2", len(healthy))
	}
}

func TestFindByName(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("wg-de", true, 1, 0, 0),
		newMock("wg-nl", false, 1, 0, 0),
		newMock("wg-us", true, 1, 0, 0),
	}

	if u := FindByName(ups, "wg-de"); u == nil || u.Name() != "wg-de" {
		t.Error("FindByName(wg-de) failed")
	}
	if u := FindByName(ups, "wg-nl"); u != nil {
		t.Error("FindByName(wg-nl) should return nil (unhealthy)")
	}
	if u := FindByName(ups, "nonexist"); u != nil {
		t.Error("FindByName(nonexist) should return nil")
	}
}

func TestStickyConsistency(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 1, 0, 0),
		newMock("b", true, 1, 0, 0),
		newMock("c", true, 1, 0, 0),
	}
	s := NewSticky()
	flow := uplink.FlowKey{Src: netip.MustParseAddr("192.168.1.1")}

	first := s.Pick(ups, flow)
	for i := 0; i < 100; i++ {
		if got := s.Pick(ups, flow); got.Name() != first.Name() {
			t.Fatalf("Sticky not consistent: got %s, want %s", got.Name(), first.Name())
		}
	}
}

func TestStickyDifferentSources(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 1, 0, 0),
		newMock("b", true, 1, 0, 0),
		newMock("c", true, 1, 0, 0),
	}
	s := NewSticky()

	// Different sources should potentially map to different uplinks
	results := make(map[string]bool)
	for i := 0; i < 256; i++ {
		flow := uplink.FlowKey{Src: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}
		u := s.Pick(ups, flow)
		results[u.Name()] = true
	}
	// With 256 IPs and 3 uplinks, all should be used
	if len(results) < 2 {
		t.Errorf("Sticky only used %d uplinks for 256 sources", len(results))
	}
}

func TestFailoverOrder(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", false, 1, 0, 0),
		newMock("b", true, 1, 0, 0),
		newMock("c", true, 1, 0, 0),
	}
	f := NewFailover()
	flow := uplink.FlowKey{}

	u := f.Pick(ups, flow)
	if u == nil || u.Name() != "b" {
		t.Errorf("Failover got %v, want b (first healthy)", u)
	}
}

func TestFailoverAllDown(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", false, 1, 0, 0),
		newMock("b", false, 1, 0, 0),
	}
	f := NewFailover()
	if u := f.Pick(ups, uplink.FlowKey{}); u != nil {
		t.Errorf("Failover all down got %v, want nil", u)
	}
}

func TestLeastConnPick(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 1, 100, 0),
		newMock("b", true, 1, 5, 0),
		newMock("c", true, 1, 50, 0),
	}
	lc := NewLeastConn()
	u := lc.Pick(ups, uplink.FlowKey{})
	if u == nil || u.Name() != "b" {
		t.Errorf("LeastConn got %v, want b (least active)", u)
	}
}

func TestLowestRTTPick(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 1, 0, 50*time.Millisecond),
		newMock("b", true, 1, 0, 10*time.Millisecond),
		newMock("c", true, 1, 0, 30*time.Millisecond),
	}
	lr := NewLowestRTT()
	u := lr.Pick(ups, uplink.FlowKey{})
	if u == nil || u.Name() != "b" {
		t.Errorf("LowestRTT got %v, want b (10ms)", u)
	}
}

func TestWRRDistribution(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 3, 0, 0),
		newMock("b", true, 1, 0, 0),
	}
	w := NewWRR()

	counts := map[string]int{}
	for i := 0; i < 100; i++ {
		u := w.Pick(ups, uplink.FlowKey{})
		if u == nil {
			t.Fatal("WRR returned nil")
		}
		counts[u.Name()]++
	}

	// With weights 3:1, "a" should get ~75% of picks
	if counts["a"] < 60 || counts["a"] > 90 {
		t.Errorf("WRR distribution unexpected: a=%d, b=%d", counts["a"], counts["b"])
	}
}

func TestBandwidthPicksLeastLoaded(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 100, 0, 0),
		newMock("b", true, 100, 0, 0),
	}
	bw := NewBandwidth()

	// First call should return something (no sample yet)
	u := bw.Pick(ups, uplink.FlowKey{})
	if u == nil {
		t.Fatal("Bandwidth returned nil")
	}
}

func TestLowestRTTSkipsUnknown(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("cold", true, 1, 0, 0),
		newMock("hot", true, 1, 0, 10*time.Millisecond),
	}
	u := NewLowestRTT().Pick(ups, uplink.FlowKey{})
	if u == nil || u.Name() != "hot" {
		t.Fatalf("got %v, want hot (skip RTT=0)", u)
	}
}

func TestStickyHonorsWeight(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 9, 0, 0),
		newMock("b", true, 1, 0, 0),
	}
	s := NewSticky()
	counts := map[string]int{}
	for i := 0; i < 256; i++ {
		flow := uplink.FlowKey{Src: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}
		counts[s.Pick(ups, flow).Name()]++
	}
	if counts["a"] < counts["b"] {
		t.Fatalf("weight 9 should attract more sources than 1: %+v", counts)
	}
}

func TestStickyStableAcrossInstances(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("a", true, 1, 0, 0),
		newMock("b", true, 1, 0, 0),
		newMock("c", true, 1, 0, 0),
	}
	flow := uplink.FlowKey{Src: netip.MustParseAddr("192.168.1.50")}
	a := NewSticky().Pick(ups, flow).Name()
	b := NewSticky().Pick(ups, flow).Name()
	if a != b {
		t.Fatalf("sticky not stable across restarts: %s vs %s", a, b)
	}
}

func TestWRRSurvivesMembershipChange(t *testing.T) {
	w := NewWRR()
	full := []uplink.Uplink{
		newMock("a", true, 1, 0, 0),
		newMock("b", true, 1, 0, 0),
		newMock("c", true, 1, 0, 0),
	}
	for i := 0; i < 5; i++ {
		_ = w.Pick(full, uplink.FlowKey{})
	}
	reduced := []uplink.Uplink{full[0], full[1]}
	for i := 0; i < 20; i++ {
		u := w.Pick(reduced, uplink.FlowKey{})
		if u == nil {
			t.Fatal("nil after membership change")
		}
		if u.Name() == "c" {
			t.Fatal("picked removed uplink")
		}
	}
}

func TestBandwidthTieBreaksOnActive(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("busy", true, 1, 10, 0),
		newMock("idle", true, 1, 0, 0),
	}
	u := NewBandwidth().Pick(ups, uplink.FlowKey{})
	if u == nil || u.Name() != "idle" {
		t.Fatalf("got %v, want idle", u)
	}
}

func TestEmptyUplinks(t *testing.T) {
	strategies := []Strategy{
		NewSticky(),
		NewWRR(),
		NewLeastConn(),
		NewLowestRTT(),
		NewFailover(),
		NewBandwidth(),
	}

	for _, s := range strategies {
		if u := s.Pick(nil, uplink.FlowKey{}); u != nil {
			t.Errorf("%T returned non-nil for empty uplinks", s)
		}
		if u := s.Pick([]uplink.Uplink{}, uplink.FlowKey{}); u != nil {
			t.Errorf("%T returned non-nil for empty uplinks", s)
		}
	}
}

// When one uplink fails, only its own sources may move; everyone else keeps
// their uplink (and public IP). On recovery the original mapping returns.
func TestStickyMovesOnlyAffectedSourcesOnFailure(t *testing.T) {
	a, b, c := newMock("a", true, 100, 0, 0), newMock("b", true, 100, 0, 0), newMock("c", true, 50, 0, 0)
	ups := []uplink.Uplink{a, b, c}
	s := NewSticky()
	before := map[int]string{}
	for i := 0; i < 2000; i++ {
		flow := uplink.FlowKey{Src: netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})}
		before[i] = s.Pick(ups, flow).Name()
	}
	b.healthy = false
	moved := 0
	for i := 0; i < 2000; i++ {
		flow := uplink.FlowKey{Src: netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})}
		got := s.Pick(ups, flow).Name()
		if before[i] != "b" && got != before[i] {
			t.Fatalf("source %d moved %s -> %s although its uplink stayed up", i, before[i], got)
		}
		if before[i] == "b" {
			moved++
		}
	}
	if moved == 0 {
		t.Fatal("no source was on b; test is not exercising failover")
	}
	b.healthy = true
	for i := 0; i < 2000; i++ {
		flow := uplink.FlowKey{Src: netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})}
		if got := s.Pick(ups, flow).Name(); got != before[i] {
			t.Fatalf("after recovery source %d is on %s, was %s", i, got, before[i])
		}
	}
}

func TestStickyWeightShare(t *testing.T) {
	ups := []uplink.Uplink{newMock("a", true, 3, 0, 0), newMock("b", true, 1, 0, 0)}
	s := NewSticky()
	counts := map[string]int{}
	for i := 0; i < 4000; i++ {
		flow := uplink.FlowKey{Src: netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 7})}
		counts[s.Pick(ups, flow).Name()]++
	}
	share := float64(counts["a"]) / 4000
	if share < 0.70 || share > 0.80 {
		t.Fatalf("weight 3:1 should give ~75%% to a, got %.1f%% (%v)", share*100, counts)
	}
}

func TestLeastConnHonorsWeight(t *testing.T) {
	ups := []uplink.Uplink{
		newMock("small", true, 1, 1, 0), // load (1+1)/1  = 2
		newMock("big", true, 10, 5, 0),  // load (5+1)/10 = 0.6
	}
	if u := NewLeastConn().Pick(ups, uplink.FlowKey{}); u == nil || u.Name() != "big" {
		t.Fatalf("got %v, want big (more capacity per weight)", u)
	}
}
