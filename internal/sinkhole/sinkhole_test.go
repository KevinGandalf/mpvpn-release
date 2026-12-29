package sinkhole

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseNames(t *testing.T) {
	got, err := ParseNames("# comment\nAds.Example.com, *.track.example\n||banner.example^\n0.0.0.0 a.example b.example # x\nbücher.example\nads.example.com\n")
	want := []string{"ads.example.com", "track.example", "banner.example", "a.example", "b.example", "xn--bcher-kva.example"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"http://x.example/", "a..b", "192.0.2.1", "<b>"} {
		if _, err := ParseNames(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReadList(t *testing.T) {
	var got []string
	err := readList(strings.NewReader("! title\n[Adblock Plus]\n||a.example^\n||b.example^$third-party\n127.0.0.1 localhost c.example\nd.example\ncom\n"), func(n string, exact bool) error {
		got = append(got, fmt.Sprint(n, exact))
		return nil
	})
	if err != nil || !slices.Equal(got, []string{"a.examplefalse", "c.exampletrue", "d.examplefalse"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "<!DOCTYPE html>\n<html><body>\n<p>404 not found</p>\n"} {
		if readList(strings.NewReader(bad), func(string, bool) error { return nil }) == nil {
			t.Errorf("%q taken for a list", bad)
		}
	}
}

func newTest(t *testing.T, c Config) *Engine {
	t.Helper()
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	e := New(t.TempDir(), nil)
	e.macs.read = func() map[netip.Addr]string {
		return map[netip.Addr]string{netip.MustParseAddr("192.168.1.9"): "02:00:00:00:00:09"}
	}
	e.Configure(c)
	return e
}

func TestPrecedence(t *testing.T) {
	e := newTest(t, Config{Enabled: true, Lists: []string{"mine"}, Custom: []Custom{{Name: "mine", Names: []string{"ads.example\nshop.example"}}},
		Allow: []string{"good.ads.example", "shop.example"}, Deny: []string{"bad.good.ads.example"}})
	p := e.Policy(netip.Addr{}, 0, false)
	for name, want := range map[string]bool{"ads.example": true, "X.Ads.Example.": true, "good.ads.example": false, "a.good.ads.example": false,
		"bad.good.ads.example": true, "shop.example": false, "notads.example": false, "example": false} {
		if v := p.Check(name); v.Blocked != want {
			t.Errorf("%s: %+v", name, v)
		}
	}
	if v := p.Check("ads.example"); v.List != "mine" || v.Rule != "ads.example" {
		t.Errorf("%+v", v)
	}
	if e.Policy(netip.Addr{}, 0, true) != nil {
		t.Error("the box itself is filtered")
	}
	e.Pause(time.Minute)
	if e.Policy(netip.Addr{}, 0, false) != nil || e.Paused().IsZero() {
		t.Error("not paused")
	}
	e.Pause(0)
	if e.Policy(netip.Addr{}, 0, false) == nil {
		t.Error("not resumed")
	}
	if (*Engine)(nil).Policy(netip.Addr{}, 0, false).Check("x.example").Blocked {
		t.Error("nil engine blocks")
	}
}

// The most specific entry applies: MAC, address, smallest subnet, VLAN,
// general selection.
func TestTargets(t *testing.T) {
	own := func(n string) Custom { return Custom{Name: n, Names: []string{n + ".example"}} }
	e := newTest(t, Config{Enabled: true, Lists: []string{"general"},
		Custom: []Custom{own("general"), own("mac"), own("ip"), own("small"), own("big"), own("vlan")},
		Targets: []Target{
			{Target: "02-00-00-00-00-09", Enabled: true, Lists: []string{"mac"}},
			{Target: "192.168.1.9", Enabled: true, Lists: []string{"ip"}},
			{Target: "192.168.1.8", Enabled: true, Lists: []string{"ip"}},
			{Target: "192.168.1.7", Enabled: false},
			{Target: "192.168.0.5/16", Enabled: true, Lists: []string{"big"}},
			{Target: "192.168.1.0/28", Enabled: true, Lists: []string{"small"}},
			{Target: "vlan:20", Enabled: true, Lists: []string{"vlan"}},
			{Target: "vlan:30", Enabled: true, Allow: []string{"general.example"}},
		}})
	for _, c := range []struct {
		ip   string
		vlan int
		want string
	}{{"192.168.1.9", 20, "mac"}, {"192.168.1.8", 0, "ip"}, {"192.168.1.7", 0, ""}, {"192.168.1.3", 20, "small"}, {"192.168.9.9", 0, "big"},
		{"10.20.0.5", 20, "vlan"}, {"10.30.0.5", 30, ""}, {"10.0.0.5", 0, "general"}, {"::ffff:10.0.0.5", 0, "general"}} {
		p, got := e.Policy(netip.MustParseAddr(c.ip), c.vlan, false), ""
		for _, l := range []string{"general", "mac", "ip", "small", "big", "vlan"} {
			if p.Check(l + ".example").Blocked {
				got += l
			}
		}
		if got != c.want {
			t.Errorf("%s vlan %d: %q, want %q", c.ip, c.vlan, got, c.want)
		}
	}
}

func TestNormalizeErrors(t *testing.T) {
	for name, c := range map[string]Config{
		"unknown list":  {Lists: []string{"nope"}},
		"http":          {Custom: []Custom{{Name: "a", URL: "http://x.example/l"}}},
		"empty list":    {Custom: []Custom{{Name: "a", Names: []string{"# nothing"}}}},
		"taken":         {Custom: []Custom{{Name: "hagezi-pro", URL: "https://x.example/l"}}},
		"bad target":    {Targets: []Target{{Target: "vlan:9999"}}},
		"same target":   {Targets: []Target{{Target: "10.0.0.1/24"}, {Target: "10.0.0.0/24"}}},
		"target's list": {Targets: []Target{{Target: "10.0.0.1", Enabled: true, Lists: []string{"nope"}}}},
		"interval":      {Interval: time.Minute},
	} {
		if c.Normalize() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// nopDial only says that downloads are possible; the tests replace the client.
func nopDial(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timeout: " + what)
}

// Download, cache, ETag, and: a failed or broken download keeps the names.
func TestDownload(t *testing.T) {
	var mode, hits, notMod atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case 1:
			fmt.Fprint(w, "<html>\n<body>\nsorry\n</body>\n</html>")
			return
		case 2:
			w.WriteHeader(500)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			notMod.Add(1)
			w.WriteHeader(304)
			return
		}
		fmt.Fprint(w, "ads.example\n")
	}))
	defer srv.Close()
	dir := t.TempDir()
	start := func(delay time.Duration) (*Engine, context.CancelFunc) {
		e := New(dir, nopDial)
		e.client = srv.Client()
		e.Configure(Config{Enabled: true, Lists: []string{srv.URL + "/list"}})
		ctx, cancel := context.WithCancel(context.Background())
		go e.Run(ctx, delay)
		return e, cancel
	}
	blocked := func(e *Engine) bool { return e.Policy(netip.Addr{}, 0, false).Check("www.ads.example").Blocked }
	e, cancel := start(0)
	wait(t, "first download", func() bool { return blocked(e) })
	if st := e.Status(); st.Lists[0].Entries != 1 || st.Lists[0].FetchedAt == "" {
		t.Fatalf("%+v", st)
	}
	e.Refresh()
	wait(t, "unchanged list", func() bool { return notMod.Load() == 1 })
	for m := int32(1); m <= 2; m++ {
		mode.Store(m)
		e.mu.Lock()
		for _, l := range e.lists {
			l.ETag, l.err = "", ""
		}
		e.mu.Unlock()
		e.Refresh()
		wait(t, "error reported", func() bool { return e.Status().Lists[0].Error != "" })
		if !blocked(e) {
			t.Fatal("failed download removed the names")
		}
	}
	cancel()
	// restart without internet: the cached list works, nothing is asked
	n := hits.Load()
	e, cancel = start(time.Hour)
	defer cancel()
	wait(t, "cache", func() bool { return blocked(e) })
	if hits.Load() != n {
		t.Fatal("downloaded before the delay")
	}
	// a list that is no longer selected leaves the disk
	e.Configure(Config{Enabled: true, Lists: []string{srv.URL + "/other"}})
	wait(t, "cleanup", func() bool {
		f, _ := filepath.Glob(filepath.Join(dir, "*"))
		return len(f) == 0
	})
	if blocked(e) {
		t.Fatal("old list still in use")
	}
}

func TestCacheUnwritable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ads.example\n") }))
	defer srv.Close()
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e := New(filepath.Join(f, "sub"), nopDial)
	e.client = srv.Client()
	e.Configure(Config{Enabled: true, Lists: []string{srv.URL}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, 0)
	wait(t, "list without a disk", func() bool { return e.Policy(netip.Addr{}, 0, false).Check("ads.example").Blocked })
}

func TestStats(t *testing.T) {
	e := New(t.TempDir(), nil)
	now := time.Date(2026, 12, 29, 10, 10, 0, 0, time.UTC)
	e.stats.now = func() time.Time { return now }
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	hit := Verdict{Blocked: true, List: "L"}
	e.Count("x.example", a, hit)
	if r := e.Report(9, netip.Addr{}); r.On || r.Total != 0 {
		t.Fatal("counts while off")
	}
	e.SetStats(true, true)
	e.Count("x.example", a, hit)
	e.Count("ok.example", a, Verdict{})
	e.CountAlias("ok.example", a, hit)
	now = now.Add(time.Hour)
	e.Count("X.example.", b, hit)
	r := e.Report(9, netip.Addr{})
	if r.Total != 3 || r.Blocked != 3 || len(r.Slots) != slots || r.Slots[slots-1].Blocked != 1 || r.Slots[slots-3].Blocked != 2 {
		t.Fatalf("%+v", r)
	}
	if r.Names[0].Name != "x.example" || r.Names[0].Count != 2 || r.Clients[0].IP != a || r.Clients[0].Blocked != 2 || r.Clients[0].Total != 2 || r.Recent[0].Client != b {
		t.Fatalf("%+v", r)
	}
	if r = e.Report(9, b); len(r.Names) != 1 || r.Names[0].Count != 1 || len(r.Recent) != 1 {
		t.Fatalf("one device: %+v", r)
	}
	for i := range 3 * statRecent {
		e.Count(fmt.Sprintf("n%d.example", i), netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), hit)
	}
	if r = e.Report(1, netip.Addr{}); r.Recent[0].Name != fmt.Sprintf("n%d.example", 3*statRecent-1) || len(e.stats.names) > statNames || len(e.stats.clients) > statClients || len(e.stats.recent) != statRecent {
		t.Fatal("bounds")
	}
	// without the device history no address is kept, old ones are gone
	e.SetStats(true, false)
	e.Count("x.example", a, hit)
	if r = e.Report(9, netip.Addr{}); r.Blocked != 1 || len(r.Clients) != 0 || r.Recent[0].Client.IsValid() {
		t.Fatalf("%+v", r)
	}
}

func BenchmarkCheck(b *testing.B) {
	names := make([]string, 0, 250000)
	for i := range cap(names) {
		names = append(names, fmt.Sprintf("n%d.example.com", i))
	}
	p := &Policy{lists: []loaded{{"x", hashAll(names)}}}
	for b.Loop() {
		p.Check("a.b.www.example.org")
	}
}
