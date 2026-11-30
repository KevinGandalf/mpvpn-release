package vlan

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

type up struct {
	n  string
	ok bool
}

func (u up) Name() string  { return u.n }
func (u up) Healthy() bool { return u.ok }

func names(us []up) []string {
	var out []string
	for _, u := range us {
		out = append(out, u.n)
	}
	return out
}

func testPolicy() *Policy {
	return NewPolicy([]config.VLANConfig{
		{ID: 10, Name: "IoT", Address: "10.10.0.1/24", Uplinks: []string{"nord-de", "nord-fr"}},
		{ID: 20, Address: "10.20.0.1/24", Uplinks: []string{"mullvad"}, Fallback: true, Admin: true},
		{ID: 30, Address: "10.30.0.1/24"},
	}, func() string { return "eth0" })
}

func TestCandidates(t *testing.T) {
	p := testPolicy()
	all := []up{{"nord-de", true}, {"nord-fr", true}, {"mullvad", true}, {"ivpn", true}}
	a := netip.MustParseAddr
	cases := []struct {
		src  string
		ups  []up
		want []string
	}{
		{"10.10.0.50", all, []string{"nord-de", "nord-fr"}},
		{"10.20.0.7", all, []string{"mullvad"}},
		{"10.30.0.7", all, []string{"nord-de", "nord-fr", "mullvad", "ivpn"}},   // VLAN without pool
		{"192.168.1.5", all, []string{"nord-de", "nord-fr", "mullvad", "ivpn"}}, // untagged LAN
		// pool down, no fallback: the pool stays (balancer finds nothing healthy → drop)
		{"10.10.0.50", []up{{"nord-de", false}, {"mullvad", true}}, []string{"nord-de"}},
		// pool missing entirely, no fallback: empty → drop
		{"10.10.0.50", []up{{"mullvad", true}}, nil},
		// pool down with fallback: everything
		{"10.20.0.7", []up{{"mullvad", false}, {"ivpn", true}}, []string{"mullvad", "ivpn"}},
	}
	for _, c := range cases {
		got, _ := Candidates(p, a(c.src), c.ups)
		if !reflect.DeepEqual(names(got), c.want) {
			t.Errorf("%s: got %v, want %v", c.src, names(got), c.want)
		}
	}
	if e := p.Lookup(a("10.10.0.99")); e == nil || e.Name != "IoT" || e.Iface != "eth0.10" || e.Allows("mullvad") || !e.Allows("nord-fr") {
		t.Fatalf("lookup: %+v", e)
	}
	var nilP *Policy
	if got, e := Candidates(nilP, a("10.10.0.5"), all); e != nil || len(got) != 4 {
		t.Fatal("nil policy must not restrict")
	}
}

func TestAdmin(t *testing.T) {
	p := testPolicy()
	if got := p.AdminIfaces(); !reflect.DeepEqual(got, []string{"eth0.20"}) {
		t.Fatalf("admin ifaces %v", got)
	}
	for src, want := range map[string]bool{"10.20.0.9": true, "10.10.0.9": false, "192.168.1.2": false, "127.0.0.1": true} {
		if got := p.AdminAllowed(netip.MustParseAddr(src)); got != want {
			t.Errorf("AdminAllowed(%s) = %v", src, got)
		}
	}
	if !NewPolicy(nil, nil).AdminAllowed(netip.MustParseAddr("192.168.1.2")) {
		t.Fatal("without admin VLANs everyone local may reach the admin UI")
	}
}

// fake host: interfaces with addresses, /proc/net/vlan/config, ip commands
type fakeHost struct {
	t     *testing.T
	ifs   map[string][]netip.Prefix
	vlans map[string]Link
	cmds  []string
}

func (h *fakeHost) install(t *testing.T) {
	dir := t.TempDir()
	vlanConfigFile = filepath.Join(dir, "config")
	h.write()
	run = func(args ...string) ([]byte, error) {
		h.cmds = append(h.cmds, strings.Join(args, " "))
		switch {
		case args[0] == "link" && args[1] == "add":
			// link add link P name N type vlan id I
			id, _ := strconv.Atoi(args[9])
			h.vlans[args[5]] = Link{Name: args[5], Parent: args[3], ID: id}
			h.ifs[args[5]] = nil
		case args[0] == "link" && args[1] == "del":
			delete(h.vlans, args[2])
			delete(h.ifs, args[2])
		case args[0] == "addr" && args[1] == "add":
			h.ifs[args[4]] = append(h.ifs[args[4]], netip.MustParsePrefix(args[2]))
		case args[0] == "addr" && args[1] == "del":
			var keep []netip.Prefix
			for _, p := range h.ifs[args[4]] {
				if p.String() != args[2] {
					keep = append(keep, p)
				}
			}
			h.ifs[args[4]] = keep
		}
		h.write()
		return nil, nil
	}
	ifaceAddrs = func(n string) ([]netip.Prefix, bool) { a, ok := h.ifs[n]; return a, ok }
	ifaceUp = func(n string) bool { _, ok := h.ifs[n]; return ok }
}

func (h *fakeHost) write() {
	var b strings.Builder
	b.WriteString("VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n")
	for _, l := range h.vlans {
		b.WriteString(l.Name + "  | " + itoa(l.ID) + "  | " + l.Parent + "\n")
	}
	_ = os.WriteFile(vlanConfigFile, []byte(b.String()), 0o600)
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestManagerApply(t *testing.T) {
	h := &fakeHost{t: t, ifs: map[string][]netip.Prefix{"eth0": {netip.MustParsePrefix("192.168.1.2/24")}}, vlans: map[string]Link{}}
	// a VLAN the admin made by hand: must never be touched
	h.vlans["eth0.99"] = Link{Name: "eth0.99", Parent: "eth0", ID: 99}
	h.ifs["eth0.99"] = nil
	h.install(t)
	m := NewManager(t.TempDir())
	p := testPolicy()
	if err := m.Apply(Links(p)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"eth0.10", "eth0.20", "eth0.30"} {
		if _, ok := h.vlans[n]; !ok {
			t.Fatalf("%s not created: %v", n, h.cmds)
		}
	}
	if got := h.ifs["eth0.20"]; len(got) != 1 || got[0].String() != "10.20.0.1/24" {
		t.Fatalf("address of eth0.20: %v", got)
	}
	// second apply: nothing to do except link up
	h.cmds = nil
	if err := m.Apply(Links(p)); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.cmds {
		if !strings.HasPrefix(c, "link set") {
			t.Fatalf("idempotent apply ran %q", c)
		}
	}
	// change: VLAN 30 removed, 10 gets a new address
	p2 := NewPolicy([]config.VLANConfig{
		{ID: 10, Address: "10.10.5.1/24"},
		{ID: 20, Address: "10.20.0.1/24"},
	}, func() string { return "eth0" })
	if err := m.Apply(Links(p2)); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.vlans["eth0.30"]; ok {
		t.Fatal("eth0.30 not removed")
	}
	if _, ok := h.vlans["eth0.99"]; !ok {
		t.Fatal("foreign VLAN eth0.99 was removed")
	}
	if got := h.ifs["eth0.10"]; len(got) != 1 || got[0].String() != "10.10.5.1/24" {
		t.Fatalf("eth0.10 address not replaced: %v", got)
	}
	// a foreign interface with the same name but another tag is reported, not replaced
	h.vlans["eth0.40"] = Link{Name: "eth0.40", Parent: "eth0", ID: 41}
	h.ifs["eth0.40"] = nil
	h.write()
	err := m.Apply(Links(NewPolicy([]config.VLANConfig{{ID: 40, Address: "10.40.0.1/24"}}, func() string { return "eth0" })))
	if err == nil || !strings.Contains(err.Error(), "not created by MPVPN") || h.vlans["eth0.40"].ID != 41 {
		t.Fatalf("foreign eth0.40: %v", err)
	}
	if st := m.Status()["eth0.40"]; st.Error == "" {
		t.Fatal("status must carry the error")
	}
	// missing parent
	err = m.Apply(Links(NewPolicy([]config.VLANConfig{{ID: 50, Parent: "eth9", Address: "10.50.0.1/24"}}, nil)))
	if err == nil || !strings.Contains(err.Error(), "eth9 does not exist") {
		t.Fatalf("missing parent: %v", err)
	}
	// everything removed: only MPVPN's own interfaces go
	if err := m.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.vlans["eth0.10"]; ok {
		t.Fatal("eth0.10 left behind")
	}
	if _, ok := h.vlans["eth0.99"]; !ok {
		t.Fatal("foreign eth0.99 removed")
	}
}
