package clients

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestVendorAndRandomMAC(t *testing.T) {
	if v := Vendor("b8:27:eb:12:34:56"); v != "Raspberry Pi Foundation" {
		t.Fatalf("vendor %q", v)
	}
	if !RandomMAC("da:a1:19:00:00:01") || RandomMAC("b8:27:eb:12:34:56") || RandomMAC("03:00:00:00:00:00") {
		t.Fatal("locally administered bit")
	}
	if Vendor("da:a1:19:00:00:01") != "" {
		t.Fatal("a random MAC has no vendor")
	}
	if RandomMAC("52:54:00:12:34:56") || Vendor("52:54:00:12:34:56") != "QEMU/KVM (virtual machine)" {
		t.Fatal("KVM prefix is a virtual machine, not a private address")
	}
	// MA-S block inside an MA-L "IEEE Registration Authority" prefix
	if v := Vendor("8c:1f:64:af:a0:01"); v == "" || strings.Contains(v, "IEEE") {
		t.Fatalf("MA-S vendor %q", v)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		host, vendor string
		svcs         []string
		random       bool
		want         string
	}{
		{"", "", []string{"_ipp._tcp"}, false, KindPrinter},
		{"", "", []string{"_googlecast._tcp"}, false, KindTV},
		{"Annas-iPhone", "", nil, true, KindPhone},
		{"DESKTOP-4FJ2K", "Intel Corporate", nil, false, KindComputer},
		{"", "Espressif", nil, false, KindIoT},
		{"", "Synology", nil, false, KindNAS},
		{"", "Sony Interactive Entertainment", nil, false, KindConsole},
		{"fritz-box", "AVM Audiovisuelles Marketing und Computersysteme", nil, false, KindNetwork},
		{"", "", nil, true, KindPhone},
		{"MacBook-Air-von-Anna", "", []string{"_airplay._tcp", "_companion-link._tcp"}, true, KindComputer}, // Macs offer companion-link too
		{"MacBook-Air-von-Anna", "", []string{"_airplay._tcp", "_raop._tcp"}, true, KindComputer},           // the name beats AirPlay
		{"", "", []string{"_airplay._tcp"}, false, KindTV},
		{"", "", []string{"_companion-link._tcp"}, true, KindPhone},
		{"", Vendor("52:54:00:12:34:56"), nil, RandomMAC("52:54:00:12:34:56"), KindServer},
		{"", "Springfield Widgets", nil, false, KindUnknown}, // "ring" inside a word is no Ring camera
		{"", "FRITZ!", nil, false, KindNetwork},
		{"", "", nil, false, KindUnknown},
	}
	for _, c := range cases {
		if got := Classify(c.host, c.vendor, c.svcs, c.random); got != c.want {
			t.Errorf("%q/%q/%v: %s, want %s", c.host, c.vendor, c.svcs, got, c.want)
		}
	}
}

func TestParseNeigh(t *testing.T) {
	out := []byte(`192.168.1.1 dev eth0 lladdr 3c:a6:2f:00:00:01 router REACHABLE
10.10.0.23 dev eth0.10 lladdr b8:27:eb:12:34:56 STALE
10.10.0.99 dev eth0.10  FAILED
fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff STALE
`)
	ns := parseNeigh(out)
	if len(ns) != 3 || ns[0].State != "REACHABLE" || ns[1].Iface != "eth0.10" || ns[1].MAC != "b8:27:eb:12:34:56" || ns[2].MAC != "" {
		t.Fatalf("%+v", ns)
	}
}

func TestHosts(t *testing.T) {
	h := hosts(netip.MustParsePrefix("10.10.0.1/24"), netip.MustParseAddr("10.10.0.1"))
	if len(h) != 253 || h[0].String() != "10.10.0.2" || h[len(h)-1].String() != "10.10.0.254" {
		t.Fatalf("%d %v %v", len(h), h[0], h[len(h)-1])
	}
	if hosts(netip.MustParsePrefix("10.0.0.0/16"), netip.Addr{}) != nil {
		t.Fatal("a /16 must not be swept")
	}
}

func TestNBStat(t *testing.T) {
	q := nbstatQuery()
	if len(q) != 12+34+4 || q[12] != 0x20 || q[13] != 'C' || q[14] != 'K' { // '*' = 0x2a → "CK"
		t.Fatalf("query % x", q)
	}
	// response: header, name, type/class/ttl/len, 2 names (group first)
	r := append([]byte{0x4d, 0x50, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0}, q[12:12+34]...)
	r = append(r, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 37, 2)
	ent := func(name string, suffix byte, flags uint16) []byte {
		b := make([]byte, 18)
		copy(b, []byte(name + "               ")[:15])
		b[15] = suffix
		binary.BigEndian.PutUint16(b[16:], flags)
		return b
	}
	r = append(r, ent("WORKGROUP", 0x00, 0x8400)...)
	r = append(r, ent("BUERO-PC", 0x00, 0x0400)...)
	if n := parseNBStat(r); n != "BUERO-PC" {
		t.Fatalf("name %q", n)
	}
	if parseNBStat(r[:30]) != "" {
		t.Fatal("short packet")
	}
}

func TestMergeMDNS(t *testing.T) {
	m := new(dns.Msg)
	m.Response = true
	rev, _ := dns.ReverseAddr("10.10.0.23")
	m.Answer = []dns.RR{
		&dns.PTR{Hdr: dns.RR_Header{Name: rev, Rrtype: dns.TypePTR, Class: dns.ClassINET}, Ptr: "Wohnzimmer-TV.local."},
		&dns.PTR{Hdr: dns.RR_Header{Name: "_services._dns-sd._udp.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET}, Ptr: "_googlecast._tcp.local."},
	}
	b, _ := m.Pack()
	var info NameInfo
	mergeMDNS(&info, b)
	if info.MDNS != "Wohnzimmer-TV.local" || len(info.Services) != 1 || info.Services[0] != "_googlecast._tcp" {
		t.Fatalf("%+v", info)
	}
}

func testTracker(neigh *[]Neighbour, leases *[]Lease) *Tracker {
	nets := []Network{
		{Name: "LAN", Iface: "eth0", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Self: netip.MustParseAddr("192.168.1.2")},
		{Name: "IoT", Iface: "eth0.10", VLAN: 10, Prefix: netip.MustParsePrefix("10.10.0.0/24"), Self: netip.MustParseAddr("10.10.0.1")},
	}
	readNeighbours = func() []Neighbour { return *neigh }
	probeNetworks = func(context.Context, []Network, bool, []netip.Addr) map[netip.Addr]NameInfo {
		return map[netip.Addr]NameInfo{netip.MustParseAddr("10.10.0.23"): {MDNS: "kamera-flur.local.", Services: []string{"_hap._tcp"}}}
	}
	return New(func() []Network { return nets }, func() []Lease { return *leases })
}

func TestTrackerHistory(t *testing.T) {
	clock := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	defer func() { now = time.Now; readNeighbours = ipNeigh; probeNetworks = probe }()
	neigh := []Neighbour{
		{IP: netip.MustParseAddr("192.168.1.50"), MAC: "f0:d5:bf:00:00:01", Iface: "eth0", State: "REACHABLE"},
		{IP: netip.MustParseAddr("10.10.0.23"), MAC: "18:b4:30:00:00:02", Iface: "eth0.10", State: "REACHABLE"},
		{IP: netip.MustParseAddr("10.10.0.1"), MAC: "02:00:00:00:00:01", Iface: "eth0.10", State: "PERMANENT"}, // the box itself
		{IP: netip.MustParseAddr("8.8.8.8"), MAC: "00:00:00:00:00:09", Iface: "eth1", State: "REACHABLE"},      // not a served network
	}
	leases := []Lease{{MAC: "F0:D5:BF:00:00:01", IP: "192.168.1.50", Hostname: "DESKTOP-PC01"}}
	tr := testTracker(&neigh, &leases)
	tr.Configure(Options{Discovery: true, Scan: true, Log: true})
	tr.Refresh(context.Background(), true)
	tr.Observe(netip.MustParseAddr("192.168.1.50"), "nord-de")
	tr.Observe(netip.MustParseAddr("192.168.1.50"), "nord-de")
	tr.Observe(netip.MustParseAddr("192.168.1.50"), "mullvad")
	tr.Observe(netip.MustParseAddr("192.168.1.2"), "nord-de") // the box: ignored
	st := tr.Status()
	if len(st.Clients) != 2 {
		t.Fatalf("clients: %+v", st.Clients)
	}
	pc, cam := st.Clients[1], st.Clients[0] // sorted by address: 10.10.0.23 first
	if pc.Hostname != "DESKTOP-PC01" || pc.Kind != KindComputer || pc.Vendor == "" || pc.Network != "LAN" || !pc.Online || pc.Flows != 3 || pc.Uplinks["nord-de"] != 2 || pc.FirstSeen == nil {
		t.Fatalf("pc: %+v", pc)
	}
	if cam.Hostname != "kamera-flur" || cam.Kind != KindIoT || cam.VLAN != 10 || cam.Network != "IoT" {
		t.Fatalf("camera: %+v", cam)
	}
	// the camera goes away: kept as offline in the history
	neigh = neigh[:1]
	clock = clock.Add(20 * time.Minute)
	tr.Refresh(context.Background(), false)
	st = tr.Status()
	if len(st.Clients) != 2 || st.Clients[0].Online {
		t.Fatalf("offline camera: %+v", st.Clients)
	}
	// history off: offline devices and counters are gone, no timestamps
	tr.Configure(Options{Discovery: true, Scan: false, Log: false})
	tr.Observe(netip.MustParseAddr("192.168.1.50"), "nord-de")
	st = tr.Status()
	if len(st.Clients) != 1 || st.Clients[0].Flows != 0 || st.Clients[0].Uplinks != nil || st.Clients[0].FirstSeen != nil || st.Clients[0].LastSeen != nil {
		t.Fatalf("without history: %+v", st.Clients)
	}
	// discovery off: nothing at all
	tr.Configure(Options{})
	tr.Refresh(context.Background(), true)
	if st = tr.Status(); len(st.Clients) != 0 || st.Options.Discovery {
		t.Fatalf("discovery off: %+v", st)
	}
}

func TestTrackerTrafficOnlyThenMAC(t *testing.T) {
	clock := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	defer func() { now = time.Now; readNeighbours = ipNeigh; probeNetworks = probe }()
	var neigh []Neighbour
	var leases []Lease
	tr := testTracker(&neigh, &leases)
	tr.Configure(Options{Discovery: true, Log: true})
	tr.Observe(netip.MustParseAddr("10.10.0.77"), "nord-fr")
	if st := tr.Status(); len(st.Clients) != 1 || st.Clients[0].Key != "ip:10.10.0.77" {
		t.Fatalf("%+v", st.Clients)
	}
	neigh = []Neighbour{{IP: netip.MustParseAddr("10.10.0.77"), MAC: "b8:27:eb:00:00:77", Iface: "eth0.10", State: "STALE"}}
	tr.Refresh(context.Background(), false)
	st := tr.Status()
	if len(st.Clients) != 1 || st.Clients[0].Key != "b8:27:eb:00:00:77" || st.Clients[0].Flows != 1 || !st.Clients[0].Online || st.Clients[0].Kind != KindComputer {
		t.Fatalf("merged: %+v", st.Clients)
	}
}

// The UI reads options.discovery/scan/log – the JSON keys are part of the API.
func TestStatusJSON(t *testing.T) {
	var neigh []Neighbour
	var leases []Lease
	tr := testTracker(&neigh, &leases)
	defer func() { readNeighbours = ipNeigh; probeNetworks = probe }()
	tr.Configure(Options{Discovery: true, Scan: true, Log: false})
	b, _ := json.Marshal(tr.Status())
	for _, want := range []string{`"options":{"discovery":true,"scan":true,"log":false,"notify":false}`, `"new":[]`, `"clients":[]`, `"networks":[`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %s in %s", want, b)
		}
	}
}

func TestGateway(t *testing.T) {
	clock := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	oldGW := gatewayProbe
	defer func() { now = time.Now; readNeighbours = ipNeigh; probeNetworks = probe; gatewayProbe = oldGW }()
	neigh := []Neighbour{
		{IP: netip.MustParseAddr("192.168.1.1"), MAC: "00:7a:a4:00:00:01", Iface: "eth0", State: "REACHABLE"},  // the router
		{IP: netip.MustParseAddr("192.168.1.50"), MAC: "f0:d5:bf:00:00:01", Iface: "eth0", State: "REACHABLE"}, // answers via MPVPN
		{IP: netip.MustParseAddr("192.168.1.60"), MAC: "f0:d5:bf:00:00:02", Iface: "eth0", State: "REACHABLE"}, // via the router
		{IP: netip.MustParseAddr("192.168.1.70"), MAC: "f0:d5:bf:00:00:03", Iface: "eth0", State: "REACHABLE"}, // no ping, but traffic
		{IP: netip.MustParseAddr("192.168.1.80"), MAC: "f0:d5:bf:00:00:04", Iface: "eth0", State: "REACHABLE"}, // silent
	}
	var leases []Lease
	tr := testTracker(&neigh, &leases)
	nets := tr.networks()
	nets[0].Router = netip.MustParseAddr("192.168.1.1")
	tr.networks = func() []Network { return nets }
	var gotOff netip.Addr
	gatewayProbe = func(_ context.Context, ts []netip.Addr, off netip.Addr) map[netip.Addr]string {
		gotOff = off
		return map[netip.Addr]string{netip.MustParseAddr("192.168.1.50"): GatewayMPVPN, netip.MustParseAddr("192.168.1.60"): GatewayRouter, netip.MustParseAddr("192.168.1.1"): GatewayRouter}
	}
	tr.SetOffLink(netip.MustParseAddr("10.99.0.1"))
	tr.Configure(Options{Discovery: true, Scan: true, Log: false})
	tr.Refresh(context.Background(), true)
	tr.Observe(netip.MustParseAddr("192.168.1.70"), "nord-de") // even without history
	tr.Refresh(context.Background(), false)
	if gotOff.String() != "10.99.0.1" {
		t.Fatalf("probe source %v", gotOff)
	}
	want := map[string]string{"192.168.1.1": "(router)", "192.168.1.50": "mpvpn/ping", "192.168.1.60": "router/ping", "192.168.1.70": "mpvpn/traffic", "192.168.1.80": "/"}
	for _, c := range tr.Status().Clients {
		got := c.Gateway + "/" + c.GatewayBy
		if c.IsRouter {
			got = "(router)"
		}
		if got != want[c.IP] {
			t.Errorf("%s: %s, want %s", c.IP, got, want[c.IP])
		}
		if c.Flows != 0 {
			t.Errorf("%s: counters without history", c.IP)
		}
	}
	// a probe result goes stale
	clock = clock.Add(gwFreshness + time.Minute)
	gatewayProbe = func(context.Context, []netip.Addr, netip.Addr) map[netip.Addr]string { return nil }
	tr.Refresh(context.Background(), false)
	for _, c := range tr.Status().Clients {
		if c.IP == "192.168.1.60" && c.Gateway != "" {
			t.Fatal("stale probe result kept")
		}
	}
}

func TestChecksum(t *testing.T) {
	// RFC 1071 example header
	h := []byte{0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7}
	if c := checksum(h); c != 0xb861 {
		t.Fatalf("checksum %#x", c)
	}
}

// New-device notification: switched on without a list it learns what is
// there, then reports each unknown MAC once until it is marked known.
func TestNotifyNewDevices(t *testing.T) {
	clock := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	defer func() { now = time.Now; readNeighbours = ipNeigh; probeNetworks = probe }()
	neigh := []Neighbour{{IP: netip.MustParseAddr("192.168.1.50"), MAC: "F0:D5:BF:00:00:01", Iface: "eth0", State: "REACHABLE"}}
	var leases []Lease
	tr := testTracker(&neigh, &leases)
	var learned []string
	var got []Alert
	tr.OnLearn(func(l []string) { learned = l })
	tr.OnNewDevice(func(a Alert) { got = append(got, a) })

	// notify needs the history
	tr.Configure(Options{Discovery: true, Notify: true})
	if tr.Options().Notify {
		t.Fatal("notify without history")
	}
	tr.Configure(Options{Discovery: true, Log: true, Notify: true})
	tr.Refresh(context.Background(), false)
	if len(learned) != 1 || learned[0] != "f0:d5:bf:00:00:01" || len(got) != 0 {
		t.Fatalf("learn: %v %v", learned, got)
	}

	// a new device: reported once
	neigh = append(neigh, Neighbour{IP: netip.MustParseAddr("10.10.0.23"), MAC: "18:b4:30:00:00:02", Iface: "eth0.10", State: "REACHABLE"})
	tr.Refresh(context.Background(), false)
	tr.Refresh(context.Background(), false)
	if len(got) != 1 || got[0].MAC != "18:b4:30:00:00:02" || got[0].Network != "IoT" || got[0].VLAN != 10 {
		t.Fatalf("alerts: %+v", got)
	}
	st := tr.Status()
	if len(st.New) != 1 || st.Known != 1 {
		t.Fatalf("status: %+v", st)
	}
	for _, c := range st.Clients {
		if c.Unknown != (c.MAC == "18:b4:30:00:00:02") {
			t.Fatalf("unknown flag: %+v", c)
		}
	}

	// marked known: gone, not reported again
	if k := tr.SetDeviceKnown("18:B4:30:00:00:02", true); len(k) != 2 {
		t.Fatalf("known %v", k)
	}
	tr.Refresh(context.Background(), false)
	if st := tr.Status(); len(st.New) != 0 || len(got) != 1 {
		t.Fatalf("after ack: %+v %v", st.New, got)
	}

	// a configured list is not re-learned when switched off and on
	tr.Configure(Options{Discovery: true, Log: true})
	tr.SetKnown([]string{"f0:d5:bf:00:00:01"})
	learned = nil
	tr.Configure(Options{Discovery: true, Log: true, Notify: true})
	tr.Refresh(context.Background(), false)
	if learned != nil || len(got) != 2 {
		t.Fatalf("relearned %v / alerts %v", learned, got)
	}
	if k := tr.AcknowledgeAll(); len(k) != 2 || len(tr.Status().New) != 0 {
		t.Fatalf("ack all: %v", k)
	}
}

func TestNotifierPost(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case got <- r.Header.Get("Title") + "|" + string(b):
		default:
		}
	}))
	defer srv.Close()
	n := NewNotifier()
	a := Alert{MAC: "18:b4:30:00:00:02", IP: "10.10.0.23", Vendor: "Nest Labs", Network: "IoT", VLAN: 10}
	if n.Send(a) {
		t.Fatal("sent without URL")
	}
	n.SetURL(srv.URL)
	if !n.Send(a) {
		t.Fatal("not sent")
	}
	select {
	case s := <-got:
		if !strings.Contains(s, "neues Gerät") || !strings.Contains(s, "10.10.0.23") || !strings.Contains(s, "IoT (VLAN 10)") {
			t.Fatalf("message %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
	}
	for i := 1; i < notifyPerHour; i++ {
		n.Send(a)
	}
	if n.Send(a) {
		t.Fatal("hourly cap")
	}
}
