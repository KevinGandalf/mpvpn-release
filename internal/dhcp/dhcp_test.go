package dhcp

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

type memStore struct{ m map[string]Lease }

func (s *memStore) LoadLeases() ([]Lease, error) {
	var out []Lease
	for _, l := range s.m {
		out = append(out, l)
	}
	return out, nil
}
func (s *memStore) SaveLease(l Lease) error    { s.m[l.MAC] = l; return nil }
func (s *memStore) DeleteLease(m string) error { delete(s.m, m); return nil }

var lan = Network{Self: netip.MustParseAddr("192.168.50.1"), Prefix: netip.MustParsePrefix("192.168.50.0/24")}

func newSrv(t *testing.T, st *memStore, statics ...Static) *Server {
	t.Helper()
	s := New(st)
	if err := s.Apply(Config{Enabled: true, RangeStart: "192.168.50.100", RangeEnd: "192.168.50.102", LeaseTime: "1h", NTP: []string{"192.168.50.1"}, MTU: 1400,
		Routes: []string{"10.20.0.0/16 via 192.168.50.254"}}, lan, statics); err != nil {
		t.Fatal(err)
	}
	return s
}

func msg(t *testing.T, mac string, typ dhcpv4.MessageType, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	t.Helper()
	hw, _ := net.ParseMAC(mac)
	m, err := dhcpv4.New(append([]dhcpv4.Modifier{dhcpv4.WithHwAddr(hw), dhcpv4.WithMessageType(typ)}, mods...)...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func dora(t *testing.T, s *Server, mac, host string) *dhcpv4.DHCPv4 {
	t.Helper()
	off := s.handle(msg(t, mac, dhcpv4.MessageTypeDiscover))
	if off == nil || off.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("no offer for %s", mac)
	}
	ack := s.handle(msg(t, mac, dhcpv4.MessageTypeRequest, dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(off.YourIPAddr)),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(lan.Self.AsSlice())), dhcpv4.WithOption(dhcpv4.OptHostName(host))))
	if ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("no ack for %s: %v", mac, ack)
	}
	return ack
}

// The whole point: clients get MPVPN as gateway and DNS.
func TestOfferAckGivesMPVPNAsGatewayAndDNS(t *testing.T) {
	st := &memStore{m: map[string]Lease{}}
	s := newSrv(t, st)
	ack := dora(t, s, "52:54:00:aa:00:01", "Family NAS")
	if !ack.YourIPAddr.Equal(net.ParseIP("192.168.50.100")) {
		t.Fatalf("ip %v", ack.YourIPAddr)
	}
	if r := ack.Router(); len(r) != 1 || !r[0].Equal(lan.Self.AsSlice()) {
		t.Fatalf("router %v", r)
	}
	if d := ack.DNS(); len(d) != 1 || !d[0].Equal(lan.Self.AsSlice()) {
		t.Fatalf("dns %v", d)
	}
	if ack.IPAddressLeaseTime(0) != time.Hour || ack.DomainName() != "lan" || len(ack.NTPServers()) != 1 {
		t.Fatal("lease time / domain / ntp missing")
	}
	if len(ack.ClasslessStaticRoute()) != 2 {
		t.Fatalf("routes %v (needs the default route too)", ack.ClasslessStaticRoute())
	}
	if st.m["52:54:00:aa:00:01"].Hostname != "family-nas" {
		t.Fatalf("lease not stored / hostname not cleaned: %+v", st.m)
	}
	if ip, ok := s.Lookup("family-nas.lan"); !ok || ip.String() != "192.168.50.100" {
		t.Fatal("host name not resolvable")
	}
	// same client again: same address, and a request without a name keeps it
	if ack2 := dora(t, s, "52:54:00:aa:00:01", ""); !ack2.YourIPAddr.Equal(ack.YourIPAddr) {
		t.Fatal("client got a new address")
	}
	if st.m["52:54:00:aa:00:01"].Hostname != "family-nas" {
		t.Fatal("renewal without a host name dropped the name")
	}
}

func TestStaticAndPoolExhaustion(t *testing.T) {
	s := newSrv(t, &memStore{m: map[string]Lease{}}, Static{MAC: "52-54-00-AA-00-09", IP: "192.168.50.20", Hostname: "printer"})
	if ack := dora(t, s, "52:54:00:aa:00:09", ""); !ack.YourIPAddr.Equal(net.ParseIP("192.168.50.20")) || ack.HostName() != "printer" {
		t.Fatalf("static not used: %v %q", ack.YourIPAddr, ack.HostName())
	}
	for i, mac := range []string{"52:54:00:aa:00:01", "52:54:00:aa:00:02", "52:54:00:aa:00:03"} {
		if ack := dora(t, s, mac, ""); !ack.YourIPAddr.Equal(net.IPv4(192, 168, 50, byte(100+i))) {
			t.Fatalf("%s got %v", mac, ack.YourIPAddr)
		}
	}
	if off := s.handle(msg(t, "52:54:00:aa:00:04", dhcpv4.MessageTypeDiscover)); off != nil {
		t.Fatal("offered although the pool is full")
	}
	// release frees an address
	s.handle(msg(t, "52:54:00:aa:00:02", dhcpv4.MessageTypeRelease))
	if ack := dora(t, s, "52:54:00:aa:00:04", ""); !ack.YourIPAddr.Equal(net.ParseIP("192.168.50.101")) {
		t.Fatalf("released address not reused: %v", ack.YourIPAddr)
	}
}

// An address that answers (a device with a manual IP) is skipped.
func TestConflictCheck(t *testing.T) {
	s := newSrv(t, &memStore{m: map[string]Lease{}})
	s.SetConflictCheck(func(ip netip.Addr) bool { return ip.String() == "192.168.50.100" })
	if ack := dora(t, s, "52:54:00:aa:00:01", ""); !ack.YourIPAddr.Equal(net.ParseIP("192.168.50.101")) {
		t.Fatalf("got %v, want the address after the one in use", ack.YourIPAddr)
	}
}

func TestRequestForWrongAddressIsNaked(t *testing.T) {
	s := newSrv(t, &memStore{m: map[string]Lease{}})
	dora(t, s, "52:54:00:aa:00:01", "")
	r := s.handle(msg(t, "52:54:00:aa:00:02", dhcpv4.MessageTypeRequest, dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("192.168.50.100"))),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(lan.Self.AsSlice()))))
	if r == nil || r.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("taken address requested by another client: %v", r)
	}
	// a client that chose another server's offer gets no answer
	if r := s.handle(msg(t, "52:54:00:aa:00:03", dhcpv4.MessageTypeRequest, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("192.168.50.254"))))); r != nil {
		t.Fatal("answered a request for another server")
	}
}

func TestLeasesSurviveRestart(t *testing.T) {
	st := &memStore{m: map[string]Lease{}}
	dora(t, newSrv(t, st), "52:54:00:aa:00:01", "laptop")
	s2 := newSrv(t, st)
	if ack := dora(t, s2, "52:54:00:aa:00:05", ""); ack.YourIPAddr.Equal(net.ParseIP("192.168.50.100")) {
		t.Fatal("address of a stored lease handed to another client")
	}
}

func TestDisabledIsSilent(t *testing.T) {
	s := New(nil)
	s.Apply(Config{Enabled: false, RangeStart: "192.168.50.100", RangeEnd: "192.168.50.110"}, lan, nil)
	if s.handle(msg(t, "52:54:00:aa:00:01", dhcpv4.MessageTypeDiscover)) != nil {
		t.Fatal("disabled server answered")
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []Config{
		{RangeStart: "192.168.60.10", RangeEnd: "192.168.60.20"}, // other network
		{RangeStart: "192.168.50.20", RangeEnd: "192.168.50.10"}, // reversed
		{RangeStart: "192.168.50.1", RangeEnd: "192.168.50.10"},  // contains self
		{RangeStart: "192.168.50.10", RangeEnd: "192.168.50.20", LeaseTime: "5s"},
		{RangeStart: "192.168.50.10", RangeEnd: "192.168.50.20", Routes: []string{"10.0.0.0/8"}},
	} {
		if Validate(c, lan) == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if _, err := NormMAC("zz"); err == nil {
		t.Error("bad MAC accepted")
	}
}

func TestScopedStore(t *testing.T) {
	base := &MemStore{}
	lan := ScopedStore{Store: base}
	v10 := ScopedStore{Store: base, Scope: "vlan10"}
	_ = lan.SaveLease(Lease{MAC: "aa:aa:aa:aa:aa:aa", IP: "192.168.1.50"})
	_ = v10.SaveLease(Lease{MAC: "aa:aa:aa:aa:aa:aa", IP: "10.10.0.50"})
	_ = v10.SaveLease(Lease{MAC: "bb:bb:bb:bb:bb:bb", IP: "10.10.0.51"})
	l, _ := lan.LoadLeases()
	v, _ := v10.LoadLeases()
	if len(l) != 1 || l[0].IP != "192.168.1.50" || len(v) != 2 {
		t.Fatalf("lan %v vlan %v", l, v)
	}
	for _, x := range v {
		if strings.Contains(x.MAC, "|") {
			t.Fatalf("scope leaked into the MAC: %s", x.MAC)
		}
	}
	_ = v10.DeleteLease("aa:aa:aa:aa:aa:aa")
	l, _ = lan.LoadLeases()
	v, _ = v10.LoadLeases()
	if len(l) != 1 || len(v) != 1 {
		t.Fatalf("delete hit the wrong scope: lan %v vlan %v", l, v)
	}
}

func TestWPAD(t *testing.T) {
	s := newSrv(t, &memStore{m: map[string]Lease{}})
	inform := func(codes ...dhcpv4.OptionCode) string {
		// over the wire format, as from a real device
		req, err := dhcpv4.FromBytes(msg(t, "aa:bb:cc:00:00:01", dhcpv4.MessageTypeInform, dhcpv4.WithRequestedOptions(codes...)).ToBytes())
		if err != nil {
			t.Fatal(err)
		}
		r := s.handle(req)
		if r == nil {
			t.Fatal("no answer")
		}
		return string(r.Options.Get(dhcpv4.GenericOptionCode(252)))
	}
	if got := inform(optionWPAD); got != "" {
		t.Errorf("announced while off: %q", got)
	}
	s.SetWPAD(3128)
	if got := inform(dhcpv4.OptionRouter, optionWPAD); got != "http://192.168.50.1:3128/wpad.dat" {
		t.Errorf("option 252 = %q", got)
	}
	if got := inform(dhcpv4.OptionRouter); got != "" {
		t.Errorf("sent to a device that did not ask: %q", got)
	}
	s.SetWPAD(0)
	if got := inform(optionWPAD); got != "" {
		t.Errorf("still announced: %q", got)
	}
}

// A device that calls itself "wpad" must not become the proxy of the others.
func TestReservedNames(t *testing.T) {
	s := newSrv(t, &memStore{m: map[string]Lease{}})
	dora(t, s, "52:54:00:aa:00:01", "wpad")
	dora(t, s, "52:54:00:aa:00:02", "laptop")
	if a, ok := s.Lookup("wpad.lan"); ok {
		t.Errorf("wpad.lan = %v", a)
	}
	if _, ok := s.Lookup("laptop.lan"); !ok {
		t.Error("laptop.lan missing")
	}
	s = newSrv(t, &memStore{m: map[string]Lease{}}, Static{MAC: "52:54:00:aa:00:03", IP: "192.168.50.7", Hostname: "wpad"})
	if _, ok := s.Lookup("wpad"); !ok {
		t.Error("a static assignment may use the name")
	}
}
