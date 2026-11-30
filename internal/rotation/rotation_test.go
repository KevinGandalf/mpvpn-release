package rotation

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

type fakeBE struct {
	mu      sync.Mutex
	ups     []Uplink
	applied int
}

func (f *fakeBE) Uplinks() ([]Uplink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ups), nil
}
func (f *fakeBE) Update(name string, en bool, conf string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.ups {
		if f.ups[i].Name == name {
			f.ups[i].Enabled, f.ups[i].Conf = en, conf
		}
	}
	return nil
}
func (f *fakeBE) Apply() { f.mu.Lock(); f.applied++; f.mu.Unlock() }
func (f *fakeBE) enabled() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, u := range f.ups {
		if u.Enabled {
			out = append(out, u.Name)
		}
	}
	return out
}

const wg = "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.64.0.2/32\n\n[Peer]\nPublicKey = AAAA\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.1.1.1:51820\n"

func newBE() *fakeBE {
	return &fakeBE{ups: []Uplink{{Name: "a", Enabled: true, Conf: wg}, {Name: "b", Enabled: true, Conf: wg}, {Name: "c", Enabled: false, Conf: wg},
		{Name: "d", Enabled: false, Conf: wg}, {Name: "outside", Enabled: true, Conf: wg}}}
}

func TestSequentialRotation(t *testing.T) {
	be := newBE()
	r := New(be)
	r.Configure(Config{Enabled: true, Pool: []string{"a", "b", "c", "d"}, Active: 2, Order: "sequential"})
	ev, err := r.RotateNow("manual")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ev.Active, ",") != "c,d" || strings.Join(be.enabled(), ",") != "c,d,outside" {
		t.Fatalf("first rotation: %v, enabled %v", ev.Active, be.enabled())
	}
	ev, _ = r.RotateNow("manual")
	if strings.Join(ev.Active, ",") != "a,b" {
		t.Fatalf("second rotation: %v", ev.Active)
	}
	if be.applied != 2 {
		t.Fatalf("applied %d", be.applied)
	}
	st := r.State()
	if len(st.History) != 2 || st.History[0].Reason != "manual" || strings.Join(st.Pool, ",") != "a,b,c,d" {
		t.Fatalf("state %+v", st)
	}
}

func TestRandomRotationChangesSet(t *testing.T) {
	be := newBE()
	r := New(be)
	r.Configure(Config{Enabled: true, Pool: []string{"a", "b", "c", "d"}, Active: 2})
	for i := 0; i < 10; i++ {
		before := be.enabled()
		ev, err := r.RotateNow("manual")
		if err != nil {
			t.Fatal(err)
		}
		if len(ev.Active) != 2 {
			t.Fatalf("active %v", ev.Active)
		}
		after := be.enabled()
		if slices.Equal(before, after) {
			t.Fatalf("random rotation kept the same set %v", after)
		}
		if !slices.Contains(after, "outside") {
			t.Fatal("uplink outside the pool touched")
		}
	}
}

func TestOff(t *testing.T) {
	be := newBE()
	r2 := New(be)
	r2.Configure(Config{Enabled: false, Active: 1})
	if _, err := r2.RotateNow("manual"); err == nil {
		t.Fatal("rotated while off")
	}
	if be.applied != 0 {
		t.Fatal("applied without a rotation")
	}
}

func TestEndpointRotation(t *testing.T) {
	conf := SetPeers(wg, []Peer{{"AAAA", "1.1.1.1:51820"}, {"BBBB", "2.2.2.2:51820"}, {"CCCC", "3.3.3.3:51820"}}, 0)
	peers, cur := Peers(conf)
	if len(peers) != 3 || cur != 0 {
		t.Fatalf("peers %v cur %d", peers, cur)
	}
	be := &fakeBE{ups: []Uplink{{Name: "a", Enabled: true, Conf: conf}}}
	r := New(be)
	r.Configure(Config{Enabled: true, Active: 1, Order: "sequential", Endpoints: true})
	ev, err := r.RotateNow("manual")
	if err != nil {
		t.Fatal(err)
	}
	got := be.ups[0].Conf
	if ev.Endpoints["a"] != "2.2.2.2:51820" || !strings.Contains(got, "PublicKey = BBBB\n") || !strings.Contains(got, "Endpoint = 2.2.2.2:51820") || !strings.Contains(got, "Current = 1") {
		t.Fatalf("endpoint rotation: %v\n%s", ev.Endpoints, got)
	}
	if _, err := wgquick.Parse(got); err != nil {
		t.Fatalf("rotated profile no longer parses: %v", err)
	}
	if strings.Count(got, "[Peer]") != 1 || strings.Count(got, "[Rotation]") != 1 || !strings.Contains(got, "AllowedIPs = 0.0.0.0/0") {
		t.Fatalf("conf broken:\n%s", got)
	}
	_, _ = r.RotateNow("manual")
	_, _ = r.RotateNow("manual")
	if !strings.Contains(be.ups[0].Conf, "Endpoint = 1.1.1.1:51820") {
		t.Fatalf("sequential wrap:\n%s", be.ups[0].Conf)
	}
	if SetPeers(be.ups[0].Conf, nil, -1) != stripSection(be.ups[0].Conf, "rotation") {
		t.Fatal("remove section")
	}
}

func TestAutoRotation(t *testing.T) {
	be := newBE()
	r := New(be)
	stop := make(chan struct{})
	defer close(stop)
	r.Start(stop)
	r.Configure(Config{Enabled: true, Auto: true, Interval: time.Minute, Pool: []string{"a", "b", "c", "d"}, Active: 2, Order: "sequential"})
	r.mu.Lock()
	r.next = time.Now().Add(50 * time.Millisecond)
	r.mu.Unlock()
	r.wake <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st := r.State(); len(st.History) > 0 {
			if st.History[0].Reason != "auto" || st.Next.Before(time.Now()) {
				t.Fatalf("auto: %+v", st)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("auto rotation did not happen")
}

func TestParsePeerLines(t *testing.T) {
	pk := strings.Repeat("A", 43) + "="
	ps, err := ParsePeerLines("# servers\n" + pk + ", 1.2.3.4:51820\n\n " + pk + " ,de-fra.example:443 \n")
	if err != nil || len(ps) != 2 || ps[1].Endpoint != "de-fra.example:443" {
		t.Fatalf("%v %v", ps, err)
	}
	for _, bad := range []string{"x, 1.2.3.4:1", pk + " 1.2.3.4:1", pk + ", nohost"} {
		if _, err := ParsePeerLines(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestProviderGroups(t *testing.T) {
	be := &fakeBE{ups: []Uplink{{Name: "ivpn-fra", Enabled: true, Conf: wg}, {Name: "ivpn-ams", Enabled: true, Conf: wg},
		{Name: "mullvad-fra", Enabled: false, Conf: wg}, {Name: "surfshark-ber", Enabled: false, Conf: wg}, {Name: "surfshark-ovpn-ber", Enabled: false, Conf: wg, OpenVPN: true}}}
	if ProviderOf("surfshark-ovpn-ber", nil) != "surfshark" || ProviderOf("x", map[string]string{"x": "Own"}) != "own" {
		t.Fatal("ProviderOf")
	}
	r := New(be)
	r.Configure(Config{Enabled: true, Unit: "provider", Active: 1, Order: "sequential"})
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		ev, err := r.RotateNow("manual")
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(be.enabled(), ",")
		seen[got] = true
		switch got {
		case "ivpn-fra,ivpn-ams", "mullvad-fra", "surfshark-ber,surfshark-ovpn-ber":
		default:
			t.Fatalf("provider rotation switched a group only partly: %s (%v)", got, ev.Active)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("not every provider got its turn: %v", seen)
	}
	st := r.State()
	if st.Groups["surfshark-ovpn-ber"] != "surfshark" || st.Unit != "provider" {
		t.Fatalf("state %+v", st)
	}
}

func TestAllActiveOnlyServers(t *testing.T) {
	conf := SetPeers(wg, []Peer{{"AAAA", "1.1.1.1:51820"}, {"BBBB", "2.2.2.2:51820"}}, 0)
	be := &fakeBE{ups: []Uplink{{Name: "a", Enabled: false, Conf: conf}, {Name: "b", Enabled: true, Conf: wg}}}
	r := New(be)
	r.Configure(Config{Enabled: true, Active: 0, Order: "sequential", Endpoints: true})
	ev, err := r.RotateNow("manual")
	if err != nil || strings.Join(be.enabled(), ",") != "a,b" || ev.Endpoints["a"] != "2.2.2.2:51820" {
		t.Fatalf("all active: %v %v %v", be.enabled(), ev, err)
	}
	// without alternative servers there is nothing to rotate
	be2 := &fakeBE{ups: []Uplink{{Name: "a", Enabled: true, Conf: wg}}}
	r2 := New(be2)
	r2.Configure(Config{Enabled: true, Active: 0, Endpoints: true})
	if _, err := r2.RotateNow("manual"); err == nil || !strings.Contains(err.Error(), "nothing to rotate") {
		t.Fatalf("want nothing-to-rotate, got %v", err)
	}
}
