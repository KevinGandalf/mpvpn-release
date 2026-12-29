package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/clients"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// netRuntime applies the VLANs (interfaces, routing policy, DHCP servers,
// admin access, isolation) and runs the client discovery of the Netzwerk
// page. Apply is called at start, on every live-apply and on SIGHUP.
// docs/vlan.md.
type netRuntime struct {
	mu      sync.Mutex
	links   *vlan.Manager
	store   dhcp.Store // lease store (admin database), nil = memory
	lan     *dhcp.Manager
	vdhcp   map[int]*dhcp.Manager
	derr    map[int]string
	tracker *clients.Tracker
	cancel  context.CancelFunc
	notify  *clients.Notifier
	proxy   config.ProxyConfig // which DHCP servers announce the web proxy
}

func newNetRuntime(store dhcp.Store) *netRuntime {
	n := &netRuntime{links: vlan.NewManager(statedir.Dir()), store: store, vdhcp: map[int]*dhcp.Manager{}, derr: map[int]string{}}
	n.tracker = clients.New(n.networks, n.leases)
	n.notify = clients.NewNotifier()
	return n
}

// SetDB stores what the new-device notification learns and records each new
// device in the audit log (needs the admin database).
func (n *netRuntime) SetDB(db *store.Store) {
	n.tracker.OnLearn(func(known []string) {
		v := strings.Join(known, ",")
		if v == "" {
			v = "-"
		}
		if err := db.SetSetting("clients_known", v); err != nil {
			slog.Error("clients: storing the known devices failed", "error", err)
			return
		}
		slog.Info("clients: new-device notification on – devices present now are known", "known", len(known))
	})
	n.tracker.OnNewDevice(func(a clients.Alert) {
		_, body := clients.Text(a)
		slog.Warn("clients: new unknown device", "mac", a.MAC, "ip", a.IP, "name", a.Hostname, "vendor", a.Vendor, "network", a.Network)
		_ = db.LogAudit("new_device", "clients", a.MAC, body)
		n.notify.Send(a)
	})
}

// SetLAN gives the runtime the LAN's DHCP server (leases and names).
func (n *netRuntime) SetLAN(m *dhcp.Manager) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lan = m
	m.SetWPAD(n.proxy.WPADPort("lan"))
}

// vlanParent is the interface VLANs without an explicit parent are created on.
func vlanParent() string { return dhcp.DefaultInterface() }

// Apply brings the host in line with c's VLANs and client settings.
func (n *netRuntime) Apply(c *config.Config) {
	n.mu.Lock()
	defer n.mu.Unlock()
	vlans := c.VLANs
	pol := vlan.NewPolicy(vlans, vlanParent)
	vlan.Set(pol)
	if !c.TUN.SkipHostConfig {
		if err := n.links.Apply(vlan.Links(pol)); err != nil {
			slog.Error("vlan: not every interface is ready", "error", err)
		}
	}
	n.proxy = c.Proxy
	if n.lan != nil {
		n.lan.SetWPAD(c.Proxy.WPADPort("lan"))
	}
	// DHCP per VLAN
	want := map[int]bool{}
	for _, v := range vlans {
		e := pol.Lookup(mustAddr(v.Address))
		if e == nil {
			continue
		}
		want[v.ID] = true
		m := n.vdhcp[v.ID]
		if !v.DHCP.Enabled {
			if m != nil {
				m.Close()
				delete(n.vdhcp, v.ID)
			}
			delete(n.derr, v.ID)
			continue
		}
		if m == nil {
			var st dhcp.Store = &dhcp.MemStore{}
			if n.store != nil {
				st = dhcp.ScopedStore{Store: n.store, Scope: fmt.Sprintf("vlan%d", v.ID)}
			}
			m = dhcp.NewManager(st)
			n.vdhcp[v.ID] = m
		}
		m.SetWPAD(c.Proxy.WPADPort(strconv.Itoa(v.ID)))
		dc := dhcp.Config{Enabled: true, Interface: e.Iface, RangeStart: v.DHCP.RangeStart, RangeEnd: v.DHCP.RangeEnd,
			LeaseTime: v.DHCP.LeaseTime, DNS: v.DHCP.DNS, Domain: v.DHCP.Domain}
		var statics []dhcp.Static
		for _, s := range v.DHCP.Statics {
			mac, err := dhcp.NormMAC(s.MAC)
			if err != nil {
				continue
			}
			statics = append(statics, dhcp.Static{MAC: mac, IP: s.IP, Hostname: dhcp.CleanHostname(s.Hostname)})
		}
		if err := m.Apply(dc, statics); err != nil {
			n.derr[v.ID] = err.Error()
			slog.Error("vlan: DHCP server not started", "vlan", v.ID, "error", err)
		} else {
			delete(n.derr, v.ID)
		}
	}
	for id, m := range n.vdhcp {
		if !want[id] {
			m.Close()
			delete(n.vdhcp, id)
			delete(n.derr, id)
		}
	}
	// client discovery; the gateway probe sends from the tunnel address
	n.tracker.SetOffLink(c.TUN.Address.Addr())
	n.tracker.SetKnown(c.Clients.Known)
	n.notify.SetURL(c.Clients.NotifyURL)
	n.tracker.Configure(clients.Options{Discovery: c.Clients.DiscoveryOn(), Scan: c.Clients.ScanOn(), Log: c.Clients.LogOn(c.Logging.NoLog),
		Notify: c.Clients.NotifyOn(c.Logging.NoLog)})
	if len(vlans) > 0 {
		slog.Info("vlan: applied", "vlans", len(vlans), "admin_only", strings.Join(pol.AdminIfaces(), ","))
	}
}

func mustAddr(cidr string) netip.Addr {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Addr{}
	}
	return p.Addr()
}

// Start runs the client discovery and feeds it the uplink of every new
// connection.
func (n *netRuntime) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	stack.SetFlowObserver(n.tracker.Observe)
	go n.tracker.Run(ctx)
}

// Close stops the VLAN DHCP servers and the discovery. The VLAN interfaces
// stay (the kill switch keeps them closed while MPVPN is down).
func (n *netRuntime) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cancel != nil {
		n.cancel()
	}
	stack.SetFlowObserver(nil)
	for _, m := range n.vdhcp {
		m.Close()
	}
}

// Tracker is the client discovery (for the admin UI).
func (n *netRuntime) Tracker() *clients.Tracker { return n.tracker }

// networks: the private LAN networks of the host plus the VLANs.
func (n *netRuntime) networks() []clients.Network {
	pol := vlan.Current()
	vlanIf := map[string]*vlan.Entry{}
	for _, e := range pol.Entries() {
		vlanIf[e.Iface] = e
	}
	st := n.links.Status()
	var out []clients.Network
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || strings.HasPrefix(i.Name, "mpvpn") || vlanIf[i.Name] != nil {
			continue
		}
		nw, err := dhcp.InterfaceNetwork(i.Name)
		if err != nil || !nw.Prefix.Addr().IsPrivate() {
			continue
		}
		out = append(out, clients.Network{Name: "LAN", Iface: i.Name, Prefix: nw.Prefix.Masked(), Self: nw.Self, Up: i.Flags&net.FlagUp != 0, Router: defaultGateway(i.Name, nw.Prefix)})
	}
	if len(out) > 1 {
		for k := range out {
			out[k].Name = "LAN " + out[k].Iface
		}
	}
	n.mu.Lock()
	derr := map[int]string{}
	for k, v := range n.derr {
		derr[k] = v
	}
	n.mu.Unlock()
	for _, e := range pol.Entries() {
		ls := st[e.Iface]
		nw := clients.Network{Name: e.Name, Iface: e.Iface, VLAN: e.ID, Prefix: e.Prefix, Self: e.Gateway, Uplinks: e.Uplinks,
			Admin: e.Admin, Isolate: e.Isolate, Up: ls.Up, Error: ls.Error}
		if nw.Error == "" && derr[e.ID] != "" {
			nw.Error = "DHCP: " + derr[e.ID]
		}
		out = append(out, nw)
	}
	return out
}

// defaultGateway is the host's default gateway on iface when it lies in p
// (/proc/net/route, main table).
func defaultGateway(iface string, p netip.Prefix) netip.Addr {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 3 || f[0] != iface || f[1] != "00000000" {
			continue
		}
		var g uint32
		if _, err := fmt.Sscanf(f[2], "%08X", &g); err != nil || g == 0 {
			continue
		}
		a := netip.AddrFrom4([4]byte{byte(g), byte(g >> 8), byte(g >> 16), byte(g >> 24)})
		if p.Contains(a) {
			return a
		}
	}
	return netip.Addr{}
}

func (n *netRuntime) leases() []clients.Lease {
	n.mu.Lock()
	ms := []*dhcp.Manager{}
	if n.lan != nil {
		ms = append(ms, n.lan)
	}
	for _, m := range n.vdhcp {
		ms = append(ms, m)
	}
	n.mu.Unlock()
	var out []clients.Lease
	for _, m := range ms {
		for _, l := range m.Leases() {
			out = append(out, clients.Lease{MAC: l.MAC, IP: l.IP, Hostname: l.Hostname, Static: l.Static})
		}
	}
	return out
}

// VLANStatus reports interface and DHCP state per VLAN (admin UI).
func (n *netRuntime) VLANStatus() map[int]map[string]any {
	st := n.links.Status()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[int]map[string]any{}
	for _, e := range vlan.Current().Entries() {
		ls := st[e.Iface]
		s := map[string]any{"iface": e.Iface, "up": ls.Up, "error": ls.Error}
		if m := n.vdhcp[e.ID]; m != nil {
			ds := m.Status()
			s["dhcp_running"], s["dhcp_error"] = ds.Running, ds.Error
			s["dhcp_leases"] = len(m.Leases())
			if len(ds.Rogues) > 0 {
				s["dhcp_rogues"] = ds.Rogues
			}
		}
		if e := n.derr[e.ID]; e != "" {
			s["dhcp_error"] = e
		}
		out[e.ID] = s
	}
	return out
}

// VLANLeases lists the leases of one VLAN's DHCP server.
func (n *netRuntime) VLANLeases(id int) []dhcp.Lease {
	n.mu.Lock()
	m := n.vdhcp[id]
	n.mu.Unlock()
	if m == nil {
		return []dhcp.Lease{}
	}
	return m.Leases()
}

// Lookup and Domain answer local names from every DHCP server (LAN first).
func (n *netRuntime) Lookup(name string) (netip.Addr, bool) {
	n.mu.Lock()
	ms := []*dhcp.Manager{}
	if n.lan != nil {
		ms = append(ms, n.lan)
	}
	ids := make([]int, 0, len(n.vdhcp))
	for id := range n.vdhcp {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		ms = append(ms, n.vdhcp[id])
	}
	n.mu.Unlock()
	for _, m := range ms {
		if a, ok := m.Lookup(name); ok {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// Domains are the local domains of all DHCP servers.
func (n *netRuntime) Domains() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []string{"lan"}
	if n.lan != nil {
		out = append(out, n.lan.Domain())
	}
	for _, m := range n.vdhcp {
		out = append(out, m.Domain())
	}
	sort.Strings(out)
	return out
}

func (n *netRuntime) Domain() string {
	n.mu.Lock()
	lan := n.lan
	n.mu.Unlock()
	if lan != nil {
		return lan.Domain()
	}
	return "lan"
}

// vlanGuard adds the VLAN parts of the input guard: admin UI only from the
// admin VLANs (plus the management WireGuard), isolated VLANs.
func vlanGuard(g *stack.InputGuard, c *config.Config) {
	if len(c.VLANs) == 0 {
		return
	}
	pol := vlan.NewPolicy(c.VLANs, vlanParent)
	if ifs := pol.AdminIfaces(); len(ifs) > 0 {
		if c.Admin.ManagementWG.Enabled {
			ifs = append(ifs, mgmtwg.Interface)
		}
		g.AdminIfaces = ifs
	}
	for _, e := range pol.Entries() {
		if e.Isolate {
			g.Isolated = append(g.Isolated, e.Iface)
		}
	}
}

// runClientsCLI: mpvpn-pro -clients – look for the devices of the LAN and the
// VLANs right now (neighbour table, DHCP leases, scan, mDNS/NetBIOS names)
// and print them; the shell counterpart of the Netzwerk page. Respects
// clients.discovery and clients.scan.
func runClientsCLI(cfgPath string) int {
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	var leases []clients.Lease
	devRules := map[string]string{}
	if cfg.Admin.Enabled {
		dbPath := adminDBPath(cfgPath, "")
		if dbPath == "" {
			dbPath = cfg.Admin.DBPath
		}
		if _, err := os.Stat(dbPath); err == nil {
			if db, err := store.Open(dbPath); err == nil {
				if key, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey); err == nil {
					db.SetMasterKey(key)
				}
				applyStoredSettings(db, cfg)
				if m, err := db.DeviceRules(); err == nil {
					devRules = m
				}
				if ls, err := db.LoadLeases(); err == nil {
					for _, l := range ls {
						if _, mac, ok := strings.Cut(l.MAC, "|"); ok {
							l.MAC = mac
						}
						leases = append(leases, clients.Lease{MAC: l.MAC, IP: l.IP, Hostname: l.Hostname})
					}
				}
				db.Close()
			}
		}
	}
	if !cfg.Clients.DiscoveryOn() {
		fmt.Fprintln(os.Stderr, "client discovery is switched off (clients.discovery / -set clients_discovery=yes)")
		return 1
	}
	vlan.Set(vlan.NewPolicy(cfg.VLANs, vlanParent))
	n := &netRuntime{links: vlan.NewManager(""), vdhcp: map[int]*dhcp.Manager{}, derr: map[int]string{}}
	tr := clients.New(n.networks, func() []clients.Lease { return leases })
	tr.SetOffLink(cfg.TUN.Address.Addr())
	tr.Configure(clients.Options{Discovery: true, Scan: cfg.Clients.ScanOn(), Log: true})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tr.Refresh(ctx, true)
	st := tr.Status()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	notify := cfg.Clients.NotifyOn(cfg.Logging.NoLog)
	known := map[string]bool{}
	for _, m := range cfg.Clients.Known {
		known[m] = true
	}
	fmt.Fprintln(w, "NETWORK\tIP\tMAC\tNAME\tVENDOR\tKIND\tGATEWAY\tUPLINK\tONLINE\tSOURCES")
	unknown := 0
	for _, c := range st.Clients {
		mac := c.MAC
		if c.RandomMAC {
			mac += " (random)"
		}
		if notify && c.MAC != "" && !known[c.MAC] {
			mac += " NEW"
			unknown++
		}
		net := c.Network
		if c.VLAN != 0 {
			net = fmt.Sprintf("%s (VLAN %d)", c.Network, c.VLAN)
		}
		gw := dash(c.Gateway)
		if c.IsRouter {
			gw = "(router)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%v\t%s\n", net, c.IP, mac, dash(c.Hostname), dash(c.Vendor), c.Kind, gw, dash(devRules[c.IP]), c.Online, strings.Join(c.Sources, ","))
	}
	_ = w.Flush()
	if unknown > 0 {
		fmt.Printf("%d device(s) not in clients_known (NEW) – mark them known: mpvpn-pro -device-known MAC,MAC,…\n", unknown)
	}
	if len(st.Clients) == 0 {
		fmt.Println("no devices found")
	}
	return 0
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
