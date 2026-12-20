// Package clients finds the devices in the LAN and the VLANs for the
// Netzwerk page: neighbour table, DHCP leases, an optional active scan,
// mDNS and NetBIOS names, the manufacturer from the MAC prefix and which
// uplinks a device's connections took. Everything stays in RAM; with the
// history off (or logging.no_log) only devices present right now are kept
// and nothing per device is recorded. docs/vlan.md.
package clients

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Network is a local network the box serves (the LAN or a VLAN).
type Network struct {
	Name    string       `json:"name"`
	Iface   string       `json:"iface"`
	VLAN    int          `json:"vlan,omitempty"`
	Prefix  netip.Prefix `json:"prefix"`
	Self    netip.Addr   `json:"self"`
	Uplinks []string     `json:"uplinks,omitempty"`
	Admin   bool         `json:"admin,omitempty"`
	Isolate bool         `json:"isolate,omitempty"`
	// Router is the other gateway of this network (the host's default
	// gateway on it), the second hub of the gateway view.
	Router netip.Addr `json:"router,omitzero"`
	Up     bool       `json:"up"`
	Error  string     `json:"error,omitempty"`
}

// Lease is a DHCP lease or static assignment of one of MPVPN's servers.
type Lease struct {
	MAC, IP, Hostname string
	Static            bool
}

// Options switch the parts on and off.
type Options struct {
	Discovery bool `json:"discovery"` // anything at all
	Scan      bool `json:"scan"`      // active probing of every address
	Log       bool `json:"log"`       // history: first/last seen, offline devices, uplinks used
	Notify    bool `json:"notify"`    // report devices whose MAC is not known (needs Log)
}

// Alert is a device that appeared with a MAC address not in the known list.
type Alert struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname,omitempty"`
	Vendor   string    `json:"vendor,omitempty"`
	Network  string    `json:"network,omitempty"`
	VLAN     int       `json:"vlan,omitempty"`
	At       time.Time `json:"at"`
}

// Client is one device.
type Client struct {
	Key       string   `json:"key"`
	MAC       string   `json:"mac,omitempty"`
	IP        string   `json:"ip"`
	Iface     string   `json:"iface,omitempty"`
	Network   string   `json:"network,omitempty"`
	VLAN      int      `json:"vlan,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Vendor    string   `json:"vendor,omitempty"`
	Kind      string   `json:"kind"`
	RandomMAC bool     `json:"random_mac,omitempty"`
	Services  []string `json:"services,omitempty"`
	Sources   []string `json:"sources"`
	Static    bool     `json:"static,omitempty"`
	Online    bool     `json:"online"`
	// Unknown: new-device notification is on and the MAC is not known.
	Unknown bool `json:"unknown,omitempty"`
	// Gateway the device uses: "mpvpn", "router" or "" (unknown – it does
	// not answer pings and sent nothing through the tunnels). GatewayBy is
	// how it was found: "traffic" or "ping". IsRouter: the device is the
	// network's router.
	Gateway   string         `json:"gateway,omitempty"`
	GatewayBy string         `json:"gateway_by,omitempty"`
	IsRouter  bool           `json:"is_router,omitempty"`
	FirstSeen *time.Time     `json:"first_seen,omitempty"`
	LastSeen  *time.Time     `json:"last_seen,omitempty"`
	Flows     int            `json:"flows,omitempty"`
	Uplinks   map[string]int `json:"uplinks,omitempty"`

	first, last time.Time
	names       map[string]string // source → name
	sources     map[string]bool
	reachable   time.Time // last time the neighbour table confirmed it
	traffic     time.Time // last connection through the tunnels
	gwProbe     string    // last gateway probe result
	gwProbeAt   time.Time
}

// Status is what the Netzwerk page shows.
type Status struct {
	Options  Options    `json:"options"`
	Networks []Network  `json:"networks"`
	Clients  []Client   `json:"clients"`
	LastScan *time.Time `json:"last_scan,omitempty"`
	Scanning bool       `json:"scanning"`
	// New lists the devices reported as new and not yet marked known.
	New []Alert `json:"new"`
	// Known is the number of known MAC addresses.
	Known int `json:"known"`
}

// Neighbour is an entry of the host's neighbour (ARP) table.
type Neighbour struct {
	IP    netip.Addr
	MAC   string
	Iface string
	State string // REACHABLE, STALE, DELAY, PROBE, PERMANENT
}

// Hooks (replaced in tests).
var (
	readNeighbours = ipNeigh
	probeNetworks  = probe
	now            = time.Now
)

const (
	refreshEvery = 30 * time.Second
	scanEvery    = 5 * time.Minute
	namesEvery   = 30 * time.Minute
	onlineFor    = 10 * time.Minute // STALE neighbours count as online this long
	forgetAfter  = 30 * 24 * time.Hour
	maxClients   = 4096
	maxAlerts    = 256
)

// Tracker collects the clients.
type Tracker struct {
	mu        sync.Mutex
	opt       Options
	networks  func() []Network
	leases    func() []Lease
	clients   map[string]*Client // key: MAC, or "ip:<addr>" until the MAC is known
	byIP      map[netip.Addr]string
	lastScan  time.Time
	lastNames time.Time
	scanning  bool
	wake      chan struct{}
	offlink   netip.Addr // MPVPN's tunnel address (source of the gateway probe)

	known   map[string]bool   // MAC addresses expected in the networks
	learn   bool              // next refresh: take the devices present as known
	alerts  map[string]*Alert // MAC → reported, not yet acknowledged
	onNew   func(Alert)       // called (without the lock) per new device
	onLearn func([]string)    // called with the known list after learning
}

// OnNewDevice sets the function told about every new unknown device.
func (t *Tracker) OnNewDevice(f func(Alert)) { t.mu.Lock(); t.onNew = f; t.mu.Unlock() }

// OnLearn sets the function that stores the known list after the tracker
// learned the devices present when the notification was switched on.
func (t *Tracker) OnLearn(f func([]string)) { t.mu.Lock(); t.onLearn = f; t.mu.Unlock() }

// SetKnown replaces the list of known MAC addresses. Alerts for devices
// that are known now are dropped.
func (t *Tracker) SetKnown(macs []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.known = map[string]bool{}
	for _, m := range macs {
		t.known[strings.ToLower(m)] = true
	}
	for m := range t.alerts {
		if t.known[m] {
			delete(t.alerts, m)
		}
	}
	if len(t.known) > 0 {
		t.learn = false
	}
}

// NewCount is the number of reported devices not yet marked known.
func (t *Tracker) NewCount() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.alerts) }

// Known returns the known MAC addresses, sorted.
func (t *Tracker) Known() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.knownLocked()
}

func (t *Tracker) knownLocked() []string {
	out := make([]string, 0, len(t.known))
	for m := range t.known {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// SetDeviceKnown marks mac as known (or, known false, as not known any
// more) and returns the new list for the caller to store.
func (t *Tracker) SetDeviceKnown(mac string, known bool) []string {
	mac = strings.ToLower(mac)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.known == nil {
		t.known = map[string]bool{}
	}
	if known {
		t.known[mac] = true
		delete(t.alerts, mac)
	} else {
		delete(t.known, mac)
	}
	return t.knownLocked()
}

// AcknowledgeAll marks every reported device as known and returns the new list.
func (t *Tracker) AcknowledgeAll() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.known == nil {
		t.known = map[string]bool{}
	}
	for m := range t.alerts {
		t.known[m] = true
	}
	t.alerts = nil
	return t.knownLocked()
}

// SetOffLink sets the address the gateway probe sends from: one that is in
// no LAN – MPVPN's tunnel address.
func (t *Tracker) SetOffLink(a netip.Addr) { t.mu.Lock(); t.offlink = a; t.mu.Unlock() }

// New creates a tracker; networks and leases are read on every refresh.
func New(networks func() []Network, leases func() []Lease) *Tracker {
	return &Tracker{networks: networks, leases: leases, clients: map[string]*Client{}, byIP: map[netip.Addr]string{}, wake: make(chan struct{}, 1)}
}

// Configure switches discovery, scan and history. Switching the history off
// drops what was recorded; switching discovery off drops everything.
func (t *Tracker) Configure(o Options) {
	if !o.Discovery {
		o.Scan, o.Log = false, false
	}
	if !o.Log {
		o.Notify = false // "new" needs a memory of what was there
	}
	t.mu.Lock()
	was := t.opt
	t.opt = o
	switch {
	case !o.Notify:
		t.alerts, t.learn = nil, false
	case !was.Notify && len(t.known) == 0:
		t.learn = true // switched on without a list: what is here now is known
	}
	switch {
	case !o.Discovery:
		t.clients, t.byIP = map[string]*Client{}, map[netip.Addr]string{}
	case was.Log && !o.Log:
		t.forgetHistoryLocked()
	}
	t.mu.Unlock()
	if o.Discovery && !was.Discovery {
		t.Kick()
	}
}

// Options returns the current switches.
func (t *Tracker) Options() Options { t.mu.Lock(); defer t.mu.Unlock(); return t.opt }

// Kick asks for an immediate refresh (with scan, when it is on).
func (t *Tracker) Kick() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// Clear deletes the history (offline devices, counters, timestamps).
func (t *Tracker) Clear() {
	t.mu.Lock()
	t.forgetHistoryLocked()
	t.mu.Unlock()
}

func (t *Tracker) forgetHistoryLocked() {
	for k, c := range t.clients {
		if !c.Online {
			t.dropLocked(k)
			continue
		}
		c.Flows, c.Uplinks = 0, nil
		c.first = time.Time{}
	}
}

func (t *Tracker) dropLocked(key string) {
	if c := t.clients[key]; c != nil {
		if a, err := netip.ParseAddr(c.IP); err == nil && t.byIP[a] == key {
			delete(t.byIP, a)
		}
	}
	delete(t.clients, key)
}

// Observe records that a connection of src took uplink up (from the
// ingress, per new connection). Only with the history on.
func (t *Tracker) Observe(src netip.Addr, up string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	src = src.Unmap()
	if !t.opt.Log {
		// no history: only the fact that it uses MPVPN as gateway (no counters)
		if key, ok := t.byIP[src]; ok && t.clients[key] != nil {
			t.clients[key].traffic = now()
		}
		return
	}
	key, ok := t.byIP[src]
	c := t.clients[key]
	if !ok || c == nil {
		if len(t.clients) >= maxClients || !t.localLocked(src) {
			return
		}
		key = "ip:" + src.String()
		c = &Client{Key: key, IP: src.String(), names: map[string]string{}, sources: map[string]bool{}}
		t.clients[key] = c
		t.byIP[src] = key
	}
	n := now()
	if c.first.IsZero() {
		c.first = n
	}
	c.last, c.reachable, c.traffic = n, n, n
	c.sources["traffic"] = true
	c.Flows++
	if c.Uplinks == nil {
		c.Uplinks = map[string]int{}
	}
	c.Uplinks[up]++
}

// localLocked: src is in one of the served networks (not the box itself).
func (t *Tracker) localLocked(src netip.Addr) bool {
	for _, n := range t.networks() {
		if n.Prefix.Contains(src) && src != n.Self {
			return true
		}
	}
	return false
}

// Run refreshes until ctx ends.
func (t *Tracker) Run(ctx context.Context) {
	tick := time.NewTicker(refreshEvery)
	defer tick.Stop()
	t.Refresh(ctx, false)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.Refresh(ctx, false)
		case <-t.wake:
			t.Refresh(ctx, true)
		}
	}
}

// Refresh reads the neighbour table and the leases and, when due (or
// forced), scans the networks and asks the devices for their names.
func (t *Tracker) Refresh(ctx context.Context, force bool) {
	t.mu.Lock()
	o := t.opt
	if !o.Discovery || t.scanning {
		t.mu.Unlock()
		return
	}
	nets := t.networks()
	doScan := o.Scan && (force || now().Sub(t.lastScan) >= scanEvery)
	doNames := o.Scan && (force || now().Sub(t.lastNames) >= namesEvery)
	if doScan || doNames {
		t.scanning = true
	}
	t.mu.Unlock()

	if doScan || doNames {
		var targets []netip.Addr
		if doNames {
			targets = t.onlineIPs()
		}
		res := probeNetworks(ctx, nets, doScan, targets)
		t.update(nets, readNeighbours(), t.leases())
		t.mu.Lock()
		off := t.offlink
		t.mu.Unlock()
		gw := gatewayProbe(ctx, t.onlineIPs(), off)
		t.mu.Lock()
		pn := now()
		for ip, g := range gw {
			if key, ok := t.byIP[ip]; ok && t.clients[key] != nil {
				t.clients[key].gwProbe, t.clients[key].gwProbeAt = g, pn
			}
		}
		for _, c := range t.clients {
			finishGateway(c, nets, pn)
		}
		t.scanning = false
		if doScan {
			t.lastScan = now()
		}
		if doNames {
			t.lastNames = now()
		}
		for ip, info := range res {
			t.mergeNamesLocked(ip, info)
		}
		t.mu.Unlock()
		return
	}
	t.update(nets, readNeighbours(), t.leases())
}

func (t *Tracker) onlineIPs() []netip.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []netip.Addr
	for _, c := range t.clients {
		if a, err := netip.ParseAddr(c.IP); err == nil && c.Online {
			out = append(out, a)
		}
	}
	// devices seen in the neighbour table that are not known yet
	for _, n := range readNeighbours() {
		if _, ok := t.byIP[n.IP]; !ok && online(n.State) {
			out = append(out, n.IP)
		}
	}
	return out
}

func online(state string) bool {
	switch state {
	case "REACHABLE", "DELAY", "PROBE", "PERMANENT":
		return true
	}
	return false
}

func netOf(nets []Network, ip netip.Addr) *Network {
	for i := range nets {
		if nets[i].Prefix.Contains(ip) {
			return &nets[i]
		}
	}
	return nil
}

// clientLocked finds or creates the client with mac at ip.
func (t *Tracker) clientLocked(mac string, ip netip.Addr) *Client {
	mac = strings.ToLower(mac)
	key := mac
	if mac == "" {
		key = "ip:" + ip.String()
	}
	c := t.clients[key]
	if c == nil {
		if old, ok := t.byIP[ip]; ok && strings.HasPrefix(old, "ip:") && mac != "" {
			// known by its address only (traffic): now with its MAC
			c = t.clients[old]
			delete(t.clients, old)
			c.Key = key
		} else {
			if len(t.clients) >= maxClients {
				return nil
			}
			c = &Client{Key: key, names: map[string]string{}, sources: map[string]bool{}}
		}
		t.clients[key] = c
	}
	if c.IP != "" && c.IP != ip.String() {
		if a, err := netip.ParseAddr(c.IP); err == nil && t.byIP[a] == key {
			delete(t.byIP, a)
		}
	}
	if other, ok := t.byIP[ip]; ok && other != key {
		// the address moved to another device: the old one is gone from it
		if o := t.clients[other]; o != nil {
			o.Online = false
		}
	}
	c.MAC, c.IP = mac, ip.String()
	t.byIP[ip] = key
	return c
}

func (t *Tracker) update(nets []Network, neigh []Neighbour, leases []Lease) {
	fresh, learned, onNew, onLearn := t.updateLocked(nets, neigh, leases)
	if learned != nil && onLearn != nil {
		onLearn(learned)
	}
	if onNew != nil {
		for _, a := range fresh {
			onNew(a)
		}
	}
}

func (t *Tracker) updateLocked(nets []Network, neigh []Neighbour, leases []Lease) (fresh []Alert, learned []string, onNew func(Alert), onLearn func([]string)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.opt.Discovery {
		return
	}
	defer func() {
		fresh, learned = t.checkNewLocked()
		onNew, onLearn = t.onNew, t.onLearn
	}()
	n := now()
	selfs := map[netip.Addr]bool{}
	for _, nw := range nets {
		selfs[nw.Self] = true
	}
	for _, c := range t.clients {
		c.Online = false
		for s := range c.sources {
			if s != "traffic" {
				delete(c.sources, s)
			}
		}
		c.Static = false
	}
	for _, e := range neigh {
		nw := netOf(nets, e.IP)
		if nw == nil || selfs[e.IP] || e.MAC == "" || e.State == "FAILED" || e.State == "INCOMPLETE" {
			continue
		}
		c := t.clientLocked(e.MAC, e.IP)
		if c == nil {
			continue
		}
		c.sources["neighbour"] = true
		c.Iface = e.Iface
		if online(e.State) {
			c.reachable = n
		}
	}
	for _, l := range leases {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil || netOf(nets, ip) == nil {
			continue
		}
		key := strings.ToLower(l.MAC)
		c := t.clients[key]
		if c == nil {
			// a lease without a neighbour entry: offline unless seen otherwise
			if c = t.clientLocked(l.MAC, ip); c == nil {
				continue
			}
		}
		c.sources["dhcp"] = true
		if l.Static {
			c.Static = true
		}
		if h := strings.TrimSpace(l.Hostname); h != "" {
			c.names["dhcp"] = h
		}
	}
	for key, c := range t.clients {
		ip, _ := netip.ParseAddr(c.IP)
		if nw := netOf(nets, ip); nw != nil {
			c.Network, c.VLAN = nw.Name, nw.VLAN
			if c.Iface == "" {
				c.Iface = nw.Iface
			}
		}
		c.Online = !c.reachable.IsZero() && n.Sub(c.reachable) < onlineFor
		if c.Online {
			if c.first.IsZero() {
				c.first = n
			}
			c.last = n
		}
		switch {
		case !t.opt.Log && !c.Online:
			t.dropLocked(key) // no history: only what is here now
			continue
		case !c.last.IsZero() && n.Sub(c.last) > forgetAfter:
			t.dropLocked(key)
			continue
		}
		finish(c)
		finishGateway(c, nets, n)
	}
	return
}

// checkNewLocked reports the online devices whose MAC is not known, once
// each, or – right after the notification was switched on without a list –
// takes them all as known.
func (t *Tracker) checkNewLocked() (fresh []Alert, learned []string) {
	if !t.opt.Notify {
		for _, c := range t.clients {
			c.Unknown = false
		}
		return nil, nil
	}
	if t.known == nil {
		t.known = map[string]bool{}
	}
	if t.learn {
		for _, c := range t.clients {
			if c.Online && c.MAC != "" {
				t.known[c.MAC] = true
			}
		}
		t.learn = false
		learned = t.knownLocked()
	}
	if t.alerts == nil {
		t.alerts = map[string]*Alert{}
	}
	n := now()
	for _, c := range t.clients {
		c.Unknown = c.MAC != "" && !t.known[c.MAC]
		if !c.Unknown {
			continue
		}
		if a := t.alerts[c.MAC]; a != nil {
			a.IP, a.Hostname, a.Network, a.VLAN = c.IP, c.Hostname, c.Network, c.VLAN // keep it current
			continue
		}
		if !c.Online || len(t.alerts) >= maxAlerts {
			continue
		}
		a := &Alert{MAC: c.MAC, IP: c.IP, Hostname: c.Hostname, Vendor: c.Vendor, Network: c.Network, VLAN: c.VLAN, At: n}
		t.alerts[c.MAC] = a
		fresh = append(fresh, *a)
	}
	return fresh, learned
}

// finishGateway decides which gateway the device uses (see gateway.go).
func finishGateway(c *Client, nets []Network, n time.Time) {
	ip, _ := netip.ParseAddr(c.IP)
	c.IsRouter = false
	for _, nw := range nets {
		if nw.Router.IsValid() && nw.Router == ip {
			c.IsRouter = true
		}
	}
	switch {
	case c.IsRouter:
		c.Gateway, c.GatewayBy = "", ""
	case !c.traffic.IsZero() && n.Sub(c.traffic) < onlineFor:
		c.Gateway, c.GatewayBy = GatewayMPVPN, "traffic"
	case c.gwProbe != "" && n.Sub(c.gwProbeAt) < gwFreshness:
		c.Gateway, c.GatewayBy = c.gwProbe, "ping"
	default:
		c.Gateway, c.GatewayBy = "", ""
	}
}

// finish derives vendor, name and kind from what is known.
func finish(c *Client) {
	c.RandomMAC = c.MAC != "" && RandomMAC(c.MAC)
	if c.Vendor == "" && c.MAC != "" {
		c.Vendor = Vendor(c.MAC)
	}
	c.Hostname = pickName(c.names)
	c.Kind = Classify(c.Hostname, c.Vendor, c.Services, c.RandomMAC)
}

// pickName: DHCP host name first (what the device calls itself), then mDNS,
// then NetBIOS.
func pickName(names map[string]string) string {
	for _, s := range []string{"dhcp", "mdns", "netbios"} {
		if v := names[s]; v != "" {
			return v
		}
	}
	return ""
}

// NameInfo is what a device told about itself when asked.
type NameInfo struct {
	MDNS     string
	NetBIOS  string
	Services []string
}

func (t *Tracker) mergeNamesLocked(ip netip.Addr, info NameInfo) {
	key, ok := t.byIP[ip]
	if !ok {
		return // seen by the next neighbour read; names come with the next round
	}
	c := t.clients[key]
	if c == nil {
		return
	}
	if info.MDNS != "" {
		c.names["mdns"] = strings.TrimSuffix(strings.TrimSuffix(info.MDNS, "."), ".local")
	}
	if info.NetBIOS != "" {
		c.names["netbios"] = strings.ToLower(info.NetBIOS)
	}
	if len(info.Services) > 0 {
		c.Services = info.Services
	}
	finish(c)
}

// Status returns networks and clients for the UI, sorted by network and
// address. Without the history, timestamps and counters are left out.
func (t *Tracker) Status() Status {
	nets := t.networks()
	t.mu.Lock()
	defer t.mu.Unlock()
	st := Status{Options: t.opt, Networks: nets, Clients: []Client{}, Scanning: t.scanning, New: []Alert{}, Known: len(t.known)}
	for _, a := range t.alerts {
		st.New = append(st.New, *a)
	}
	sort.Slice(st.New, func(i, j int) bool { return st.New[i].At.After(st.New[j].At) })
	if st.Networks == nil {
		st.Networks = []Network{}
	}
	if !t.lastScan.IsZero() {
		ls := t.lastScan
		st.LastScan = &ls
	}
	for _, c := range t.clients {
		out := *c
		out.Sources = make([]string, 0, len(c.sources))
		for s := range c.sources {
			out.Sources = append(out.Sources, s)
		}
		sort.Strings(out.Sources)
		if t.opt.Log {
			if !c.first.IsZero() {
				f, l := c.first, c.last
				out.FirstSeen, out.LastSeen = &f, &l
			}
			if c.Uplinks != nil {
				out.Uplinks = make(map[string]int, len(c.Uplinks))
				for k, v := range c.Uplinks {
					out.Uplinks[k] = v
				}
			}
		} else {
			out.Flows, out.Uplinks = 0, nil
		}
		out.Services = append([]string(nil), c.Services...)
		st.Clients = append(st.Clients, out)
	}
	sort.Slice(st.Clients, func(i, j int) bool {
		a, _ := netip.ParseAddr(st.Clients[i].IP)
		b, _ := netip.ParseAddr(st.Clients[j].IP)
		return a.Less(b)
	})
	return st
}
