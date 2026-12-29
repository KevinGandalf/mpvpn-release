// Package dhcp is MPVPN's DHCPv4 server. Devices that get their address from
// it use MPVPN as gateway and DNS automatically – no client needs to be set up
// by hand.
//
// Functions: address range with lease time, static assignments (MAC → IP and
// host name), leases kept across restarts, a check that an address is really
// free before it is handed out (ARP table + ping), detection of other DHCP
// servers in the same network (the most common mistake: two servers), local
// host names for MPVPN's DNS (nas.lan), and the usual options (domain, NTP,
// MTU, classless static routes).
package dhcp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// Config is the server configuration (stored as JSON by the admin UI).
type Config struct {
	Enabled    bool     `json:"enabled"`
	Interface  string   `json:"interface"`
	RangeStart string   `json:"range_start"`
	RangeEnd   string   `json:"range_end"`
	LeaseTime  string   `json:"lease_time"` // Go duration, default 12h
	Router     string   `json:"router"`     // default: this host's address
	DNS        []string `json:"dns"`        // default: this host's address
	Domain     string   `json:"domain"`     // default: lan
	NTP        []string `json:"ntp"`
	MTU        int      `json:"mtu"`
	Routes     []string `json:"routes"` // "10.20.0.0/16 via 192.168.178.1" (option 121)
}

// Static is a fixed assignment.
type Static struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// Lease is an address handed out.
type Lease struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname"`
	Expires  time.Time `json:"expires"`
	Static   bool      `json:"static"`
}

// Store keeps leases and static assignments across restarts.
type Store interface {
	LoadLeases() ([]Lease, error)
	SaveLease(Lease) error
	DeleteLease(mac string) error
}

// Network is this host's side of the LAN the server answers on.
type Network struct {
	Self   netip.Addr   // this host (server identifier, default router/DNS)
	Prefix netip.Prefix // LAN prefix
}

// settings are the parsed, checked Config.
type settings struct {
	start, end netip.Addr
	lease      time.Duration
	router     netip.Addr
	dns        []netip.Addr
	domain     string
	ntp        []netip.Addr
	mtu        int
	routes     []*dhcpv4.Route
}

var validHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const offerHold = 60 * time.Second // an offered address stays reserved
const declineHold = 10 * time.Minute

// Validate checks c against the network (range inside the LAN, etc.).
func Validate(c Config, n Network) error {
	_, err := parse(c, n)
	return err
}

func parse(c Config, n Network) (*settings, error) {
	s := &settings{domain: "lan", lease: 12 * time.Hour}
	ip4 := func(field, v string) (netip.Addr, error) {
		a, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil || !a.Is4() {
			return netip.Addr{}, fmt.Errorf("%s: %q is not an IPv4 address", field, v)
		}
		return a, nil
	}
	var err error
	if s.start, err = ip4("range_start", c.RangeStart); err != nil {
		return nil, err
	}
	if s.end, err = ip4("range_end", c.RangeEnd); err != nil {
		return nil, err
	}
	if n.Prefix.IsValid() && (!n.Prefix.Contains(s.start) || !n.Prefix.Contains(s.end)) {
		return nil, fmt.Errorf("range %s-%s is not inside the network %s", s.start, s.end, n.Prefix)
	}
	if s.end.Less(s.start) {
		return nil, errors.New("range_end must not be lower than range_start")
	}
	if n.Self.IsValid() && !n.Self.Less(s.start) && !s.end.Less(n.Self) {
		return nil, fmt.Errorf("the range contains this host's own address %s", n.Self)
	}
	if v := strings.TrimSpace(c.LeaseTime); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 2*time.Minute || d > 30*24*time.Hour {
			return nil, errors.New("lease_time: between 2m and 720h, e.g. 12h")
		}
		s.lease = d
	}
	s.router = n.Self
	if v := strings.TrimSpace(c.Router); v != "" {
		if s.router, err = ip4("router", v); err != nil {
			return nil, err
		}
	}
	for _, v := range c.DNS {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		a, err := ip4("dns", v)
		if err != nil {
			return nil, err
		}
		s.dns = append(s.dns, a)
	}
	if len(s.dns) == 0 && n.Self.IsValid() {
		s.dns = []netip.Addr{n.Self}
	}
	for _, v := range c.NTP {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		a, err := ip4("ntp", v)
		if err != nil {
			return nil, err
		}
		s.ntp = append(s.ntp, a)
	}
	if d := strings.Trim(strings.ToLower(strings.TrimSpace(c.Domain)), "."); d != "" {
		if !validHost.MatchString(strings.ReplaceAll(d, ".", "-")) {
			return nil, fmt.Errorf("domain %q: letters, digits, - and .", c.Domain)
		}
		s.domain = d
	}
	if c.MTU != 0 && (c.MTU < 576 || c.MTU > 9000) {
		return nil, errors.New("mtu: 0 or 576-9000")
	}
	s.mtu = c.MTU
	for _, r := range c.Routes {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		dst, via, ok := strings.Cut(r, " via ")
		p, err1 := netip.ParsePrefix(strings.TrimSpace(dst))
		gw, err2 := netip.ParseAddr(strings.TrimSpace(via))
		if !ok || err1 != nil || err2 != nil || !p.Addr().Is4() || !gw.Is4() {
			return nil, fmt.Errorf("route %q: want \"10.20.0.0/16 via 192.168.1.1\"", r)
		}
		s.routes = append(s.routes, &dhcpv4.Route{
			Dest:   &net.IPNet{IP: p.Masked().Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), 32)},
			Router: gw.AsSlice(),
		})
	}
	return s, nil
}

// Server hands out addresses. handle() is the protocol; serve.go the network.
type Server struct {
	mu      sync.Mutex
	cfg     Config
	set     *settings
	net     Network
	store   Store
	statics map[string]Static // by MAC
	leases  map[string]*Lease // by MAC (dynamic and static)
	offers  map[string]offer  // by MAC
	bad     map[netip.Addr]time.Time
	now     func() time.Time
	inUse   func(netip.Addr) bool // conflict check (ARP/ping); nil = none
	onLease func()                // leases changed (DNS names, UI)
	wpad    int                   // port of the proxy's PAC file on this host, 0 = none
}

type offer struct {
	ip  netip.Addr
	exp time.Time
}

// New creates a server; Apply loads configuration and static assignments.
func New(st Store) *Server {
	s := &Server{store: st, statics: map[string]Static{}, leases: map[string]*Lease{}, offers: map[string]offer{},
		bad: map[netip.Addr]time.Time{}, now: time.Now}
	if st != nil {
		if ls, err := st.LoadLeases(); err == nil {
			for i := range ls {
				l := ls[i]
				s.leases[strings.ToLower(l.MAC)] = &l
			}
		}
	}
	return s
}

// SetConflictCheck sets the function that reports an address in use.
func (s *Server) SetConflictCheck(f func(netip.Addr) bool) { s.mu.Lock(); s.inUse = f; s.mu.Unlock() }

// OnChange is called after leases changed.
func (s *Server) OnChange(f func()) { s.mu.Lock(); s.onLease = f; s.mu.Unlock() }

// optionWPAD is the address of the proxy configuration file (PAC). It was
// never standardised, but Windows, macOS and iOS ask for it.
const optionWPAD = dhcpv4.GenericOptionCode(252)

// asksWPAD compares the numbers: a parsed request has its own code type.
func asksWPAD(req *dhcpv4.DHCPv4) bool {
	for _, c := range req.ParameterRequestList() {
		if c.Code() == optionWPAD.Code() {
			return true
		}
	}
	return false
}

// SetWPAD announces the PAC file of the proxy on this host's port to devices
// that ask for it (0 = no announcement).
func (s *Server) SetWPAD(port int) { s.mu.Lock(); s.wpad = port; s.mu.Unlock() }

// WPADURL is the announced address ("" = none).
func (s *Server) WPADURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wpad == 0 || !s.net.Self.IsValid() {
		return ""
	}
	return fmt.Sprintf("http://%s:%d/wpad.dat", s.net.Self, s.wpad)
}

// Apply installs a new configuration and the static assignments.
func (s *Server) Apply(c Config, n Network, statics []Static) error {
	set, err := parse(c, n)
	if err != nil {
		return err
	}
	m := map[string]Static{}
	ips := map[string]string{}
	for _, st := range statics {
		mac, err := NormMAC(st.MAC)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(st.IP)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("static %s: %q is not an IPv4 address", mac, st.IP)
		}
		if n.Prefix.IsValid() && !n.Prefix.Contains(ip) {
			return fmt.Errorf("static %s: %s is not in %s", mac, ip, n.Prefix)
		}
		if other, dup := ips[ip.String()]; dup {
			return fmt.Errorf("static %s and %s have the same address %s", other, mac, ip)
		}
		ips[ip.String()] = mac
		st.MAC, st.IP, st.Hostname = mac, ip.String(), CleanHostname(st.Hostname)
		m[mac] = st
	}
	s.mu.Lock()
	s.cfg, s.set, s.net, s.statics = c, set, n, m
	s.mu.Unlock()
	return nil
}

// NormMAC returns aa:bb:cc:dd:ee:ff or an error.
func NormMAC(v string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(v))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("%q is not a MAC address (aa:bb:cc:dd:ee:ff)", v)
	}
	return hw.String(), nil
}

// CleanHostname keeps a DNS-safe label of a client's host name.
func CleanHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i >= 0 {
		h = h[:i]
	}
	var b strings.Builder
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		case r == '_' || r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = out[:63]
	}
	return out
}

func (s *Server) taken(ip netip.Addr, mac string, now time.Time) bool {
	for m, st := range s.statics {
		if st.IP == ip.String() && m != mac {
			return true
		}
	}
	for m, l := range s.leases {
		if l.IP == ip.String() && m != mac && l.Expires.After(now) {
			return true
		}
	}
	for m, o := range s.offers {
		if o.ip == ip && m != mac && o.exp.After(now) {
			return true
		}
	}
	if t, ok := s.bad[ip]; ok && t.After(now) {
		return true
	}
	return ip == s.net.Self || ip == s.set.router
}

func (s *Server) inRange(ip netip.Addr) bool {
	return !ip.Less(s.set.start) && !s.set.end.Less(ip)
}

// pick chooses the address for mac: static, current lease, requested, free.
func (s *Server) pick(mac string, requested netip.Addr, now time.Time, check func(netip.Addr) bool) (netip.Addr, bool) {
	if st, ok := s.statics[mac]; ok {
		return netip.MustParseAddr(st.IP), true
	}
	if l, ok := s.leases[mac]; ok {
		if ip, err := netip.ParseAddr(l.IP); err == nil && s.inRange(ip) && !s.taken(ip, mac, now) {
			return ip, true
		}
	}
	if o, ok := s.offers[mac]; ok && o.exp.After(now) {
		return o.ip, true
	}
	free := func(ip netip.Addr) bool {
		if !s.inRange(ip) || s.taken(ip, mac, now) {
			return false
		}
		if check != nil && check(ip) {
			s.bad[ip] = now.Add(declineHold) // someone uses it without a lease
			return false
		}
		return true
	}
	if requested.IsValid() && free(requested) {
		return requested, true
	}
	// expired leases' addresses go back to the pool, but last
	n := 0
	for ip := s.set.start; !s.set.end.Less(ip) && n < 4096; ip = ip.Next() {
		n++
		if s.everLeased(ip) {
			continue
		}
		if free(ip) {
			return ip, true
		}
	}
	n = 0
	for ip := s.set.start; !s.set.end.Less(ip) && n < 4096; ip = ip.Next() {
		n++
		if free(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func (s *Server) everLeased(ip netip.Addr) bool {
	for _, l := range s.leases {
		if l.IP == ip.String() {
			return true
		}
	}
	return false
}

// handle answers one request; nil means no answer.
func (s *Server) handle(req *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	if req.OpCode != dhcpv4.OpcodeBootRequest || len(req.ClientHWAddr) != 6 {
		return nil
	}
	s.mu.Lock()
	if s.set == nil || !s.cfg.Enabled {
		s.mu.Unlock()
		return nil
	}
	check := s.inUse
	s.mu.Unlock()

	mac := req.ClientHWAddr.String()
	now := s.now()
	reqIP := func() netip.Addr {
		if ip := req.RequestedIPAddress(); ip != nil {
			if a, ok := netip.AddrFromSlice(ip.To4()); ok {
				return a
			}
		}
		if a, ok := netip.AddrFromSlice(req.ClientIPAddr.To4()); ok && !a.IsUnspecified() {
			return a
		}
		return netip.Addr{}
	}()

	switch req.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		s.mu.Lock()
		ip, ok := s.pick(mac, reqIP, now, nil)
		s.mu.Unlock()
		if ok && check != nil && !s.isStatic(mac) && !s.hasLease(mac, ip) && check(ip) {
			// conflict check outside the lock (it waits for a ping)
			s.mu.Lock()
			s.bad[ip] = now.Add(declineHold)
			ip, ok = s.pick(mac, netip.Addr{}, now, check)
			s.mu.Unlock()
		}
		if !ok {
			return nil // pool exhausted: stay silent, another server may answer
		}
		s.mu.Lock()
		s.offers[mac] = offer{ip: ip, exp: now.Add(offerHold)}
		s.mu.Unlock()
		return s.reply(req, dhcpv4.MessageTypeOffer, ip)

	case dhcpv4.MessageTypeRequest:
		if sid := req.ServerIdentifier(); sid != nil && !sid.Equal(s.net.Self.AsSlice()) {
			s.mu.Lock()
			delete(s.offers, mac) // the client took another server's offer
			s.mu.Unlock()
			return nil
		}
		s.mu.Lock()
		want, ok := s.pick(mac, reqIP, now, nil)
		if !ok || (reqIP.IsValid() && reqIP != want) {
			s.mu.Unlock()
			if !reqIP.IsValid() || !s.net.Prefix.Contains(reqIP) || req.ServerIdentifier() != nil || s.isStatic(mac) || ok {
				return s.nak(req, "address not available")
			}
			return nil // INIT-REBOOT for an address we do not know about: stay silent
		}
		l := &Lease{MAC: mac, IP: want.String(), Hostname: CleanHostname(req.HostName()), Expires: now.Add(s.set.lease)}
		if old, ok := s.leases[mac]; ok && l.Hostname == "" {
			l.Hostname = old.Hostname // renewals often leave the name out
		}
		if st, ok := s.statics[mac]; ok {
			l.Static = true
			if st.Hostname != "" {
				l.Hostname = st.Hostname
			}
		}
		s.leases[mac] = l
		delete(s.offers, mac)
		st, cb := s.store, s.onLease
		s.mu.Unlock()
		if st != nil {
			_ = st.SaveLease(*l)
		}
		if cb != nil {
			go cb()
		}
		return s.reply(req, dhcpv4.MessageTypeAck, want)

	case dhcpv4.MessageTypeRelease:
		s.mu.Lock()
		_, had := s.leases[mac]
		delete(s.leases, mac)
		delete(s.offers, mac)
		st, cb := s.store, s.onLease
		s.mu.Unlock()
		if had && st != nil {
			_ = st.DeleteLease(mac)
		}
		if had && cb != nil {
			go cb()
		}
		return nil

	case dhcpv4.MessageTypeDecline:
		if reqIP.IsValid() {
			s.mu.Lock()
			s.bad[reqIP] = now.Add(declineHold)
			delete(s.offers, mac)
			if l, ok := s.leases[mac]; ok && l.IP == reqIP.String() && !l.Static {
				delete(s.leases, mac)
			}
			s.mu.Unlock()
		}
		return nil

	case dhcpv4.MessageTypeInform:
		r := s.reply(req, dhcpv4.MessageTypeAck, netip.Addr{})
		if r != nil {
			r.Options.Del(dhcpv4.OptionIPAddressLeaseTime)
		}
		return r
	}
	return nil
}

func (s *Server) isStatic(mac string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.statics[mac]
	return ok
}

func (s *Server) hasLease(mac string, ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[mac]
	return ok && l.IP == ip.String()
}

func (s *Server) reply(req *dhcpv4.DHCPv4, t dhcpv4.MessageType, ip netip.Addr) *dhcpv4.DHCPv4 {
	s.mu.Lock()
	set, n := s.set, s.net
	host := ""
	if st, ok := s.statics[req.ClientHWAddr.String()]; ok {
		host = st.Hostname
	}
	s.mu.Unlock()
	mods := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(t),
		dhcpv4.WithServerIP(n.Self.AsSlice()),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(n.Self.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(n.Prefix.Bits(), 32))),
		dhcpv4.WithOption(dhcpv4.OptBroadcastAddress(broadcast(n.Prefix).AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptDomainName(set.domain)),
	}
	if ip.IsValid() {
		mods = append(mods, dhcpv4.WithYourIP(ip.AsSlice()),
			dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(set.lease)),
			dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(set.lease/2)),
			dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(set.lease*7/8)))
	}
	if set.router.IsValid() {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptRouter(set.router.AsSlice())))
	}
	if len(set.dns) > 0 {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDNS(ips(set.dns)...)))
	}
	if len(set.ntp) > 0 {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptNTPServers(ips(set.ntp)...)))
	}
	if set.mtu > 0 {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionInterfaceMTU, []byte{byte(set.mtu >> 8), byte(set.mtu)})))
	}
	if len(set.routes) > 0 {
		// RFC 3442: with option 121 clients ignore option 3, so the default
		// route has to be in it as well
		rs := append([]*dhcpv4.Route{}, set.routes...)
		if set.router.IsValid() {
			rs = append(rs, &dhcpv4.Route{Dest: &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, Router: set.router.AsSlice()})
		}
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptClasslessStaticRoute(rs...)))
	}
	if host != "" {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptHostName(host)))
	}
	if u := s.WPADURL(); u != "" && asksWPAD(req) {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(optionWPAD, []byte(u))))
	}
	r, err := dhcpv4.NewReplyFromRequest(req, mods...)
	if err != nil {
		return nil
	}
	return r
}

func (s *Server) nak(req *dhcpv4.DHCPv4, why string) *dhcpv4.DHCPv4 {
	r, err := dhcpv4.NewReplyFromRequest(req,
		dhcpv4.WithMessageType(dhcpv4.MessageTypeNak),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(s.net.Self.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptMessage(why)))
	if err != nil {
		return nil
	}
	return r
}

func ips(a []netip.Addr) []net.IP {
	out := make([]net.IP, 0, len(a))
	for _, x := range a {
		out = append(out, x.AsSlice())
	}
	return out
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Leases returns current leases (expired ones dropped) and the static
// assignments without a lease, sorted by address.
func (s *Server) Leases() []Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []Lease
	seen := map[string]bool{}
	for mac, l := range s.leases {
		if l.Expires.Before(now) && !l.Static {
			continue
		}
		c := *l
		_, c.Static = s.statics[mac]
		out = append(out, c)
		seen[mac] = true
	}
	for mac, st := range s.statics {
		if !seen[mac] {
			out = append(out, Lease{MAC: mac, IP: st.IP, Hostname: st.Hostname, Static: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		return a.Less(b)
	})
	return out
}

// Release drops a lease (from the admin UI).
func (s *Server) Release(mac string) {
	s.mu.Lock()
	delete(s.leases, strings.ToLower(mac))
	st, cb := s.store, s.onLease
	s.mu.Unlock()
	if st != nil {
		_ = st.DeleteLease(strings.ToLower(mac))
	}
	if cb != nil {
		go cb()
	}
}

// Lookup resolves a local host name ("nas" or "nas.lan") to its address.
func (s *Server) Lookup(name string) (netip.Addr, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set == nil || !s.cfg.Enabled {
		return netip.Addr{}, false
	}
	if strings.HasSuffix(name, "."+s.set.domain) {
		name = strings.TrimSuffix(name, "."+s.set.domain)
	} else if strings.Contains(name, ".") {
		return netip.Addr{}, false
	}
	if name == "" {
		return netip.Addr{}, false
	}
	now := s.now()
	for _, st := range s.statics {
		if st.Hostname == name {
			a, err := netip.ParseAddr(st.IP)
			return a, err == nil
		}
	}
	// Browsers look for "wpad" to find their proxy: a device must not take
	// that name just by calling itself so (a static assignment may).
	if name == "wpad" || name == "isatap" {
		return netip.Addr{}, false
	}
	for _, l := range s.leases {
		if l.Hostname == name && (l.Static || l.Expires.After(now)) {
			a, err := netip.ParseAddr(l.IP)
			return a, err == nil
		}
	}
	return netip.Addr{}, false
}

// Domain is the local domain (default "lan").
func (s *Server) Domain() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set == nil {
		return "lan"
	}
	return s.set.domain
}
