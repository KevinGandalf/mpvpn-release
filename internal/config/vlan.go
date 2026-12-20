package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// VLANConfig is an 802.1Q VLAN that MPVPN creates on the LAN interface and
// serves as gateway (docs/vlan.md). Clients in it are routed only through
// its uplinks, may get their address from MPVPN's DHCP server and may be the
// only ones allowed into the admin UI.
type VLANConfig struct {
	// ID is the VLAN tag (1–4094).
	ID int `yaml:"id" json:"id"`
	// Name is shown in the UI ("IoT", "Gäste"); default "vlanID".
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// Parent is the physical interface carrying the tagged frames (default:
	// the LAN interface, i.e. the one of the default route).
	Parent string `yaml:"parent,omitempty" json:"parent,omitempty"`
	// Address is MPVPN's own address in the VLAN with its prefix, e.g.
	// 10.10.0.1/24 – the clients' gateway and DNS server.
	Address string `yaml:"address" json:"address"`
	// Uplinks the clients of this VLAN go through (names, "direct" for the
	// WAN). Empty = all uplinks, like the untagged LAN.
	Uplinks []string `yaml:"uplinks,omitempty" json:"uplinks,omitempty"`
	// Fallback: when none of Uplinks is up, use the other uplinks instead of
	// dropping the traffic (default: drop – the VLAN never leaves through a
	// provider it was not assigned to).
	Fallback bool `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	// Admin: the admin UI answers clients of this VLAN. As soon as one VLAN
	// has it, the admin UI answers only those VLANs (plus the management
	// WireGuard and the box itself).
	Admin bool `yaml:"admin,omitempty" json:"admin,omitempty"`
	// Isolate: clients of this VLAN reach only the internet (through the
	// tunnels) and MPVPN's DNS/DHCP – not the LAN or other VLANs.
	Isolate bool `yaml:"isolate,omitempty" json:"isolate,omitempty"`
	// DHCP server of this VLAN.
	DHCP VLANDHCPConfig `yaml:"dhcp,omitempty" json:"dhcp,omitempty"`
}

// VLANDHCPConfig is the DHCP server of one VLAN (router and DNS are MPVPN's
// address in the VLAN unless set).
type VLANDHCPConfig struct {
	Enabled    bool         `yaml:"enabled" json:"enabled"`
	RangeStart string       `yaml:"range_start,omitempty" json:"range_start,omitempty"`
	RangeEnd   string       `yaml:"range_end,omitempty" json:"range_end,omitempty"`
	LeaseTime  string       `yaml:"lease_time,omitempty" json:"lease_time,omitempty"`
	DNS        []string     `yaml:"dns,omitempty" json:"dns,omitempty"`
	Domain     string       `yaml:"domain,omitempty" json:"domain,omitempty"`
	Statics    []VLANStatic `yaml:"statics,omitempty" json:"statics,omitempty"`
}

// VLANStatic is a fixed address in a VLAN.
type VLANStatic struct {
	MAC      string `yaml:"mac" json:"mac"`
	IP       string `yaml:"ip" json:"ip"`
	Hostname string `yaml:"hostname,omitempty" json:"hostname,omitempty"`
}

// ClientsConfig is the client discovery of the Netzwerk page. Everything it
// collects stays in RAM.
type ClientsConfig struct {
	// Discovery (default on): find devices in the LAN and the VLANs
	// (neighbour table, DHCP leases, mDNS/NetBIOS names).
	Discovery *bool `yaml:"discovery,omitempty"`
	// Scan (default on): probe every address of the local networks every few
	// minutes, so quiet devices show up too.
	Scan *bool `yaml:"scan,omitempty"`
	// Log (default on): keep a history – first/last seen, devices that went
	// offline and which uplinks a device used. Off: only devices present
	// right now, no per-device records. logging.no_log switches it off.
	Log *bool `yaml:"log,omitempty"`
	// Notify (default off): report devices whose MAC is not in Known – in
	// the admin UI, the log and, when NotifyURL is set, as an HTTP POST
	// (ntfy, Gotify, a webhook) through the tunnels. Needs the history.
	Notify *bool `yaml:"notify,omitempty"`
	// Known are the MAC addresses of the devices that are expected in the
	// networks. Empty when Notify is switched on: the devices present then
	// are learned as known.
	Known []string `yaml:"known,omitempty"`
	// NotifyURL receives a POST with a short text per new device (empty =
	// only admin UI and log).
	NotifyURL string `yaml:"notify_url,omitempty"`
}

// NotifyOn reports whether new devices are reported (needs the history).
func (c ClientsConfig) NotifyOn(noLog bool) bool { return c.LogOn(noLog) && boolOr(c.Notify, false) }

// NormKnown normalises a list of MAC addresses (lower case, colons, sorted,
// no duplicates); it fails on anything that is not a MAC address.
func NormKnown(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		hw, err := net.ParseMAC(m)
		if err != nil || len(hw) != 6 {
			return nil, fmt.Errorf("not a MAC address: %q", m)
		}
		k := hw.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ValidNotifyURL accepts "" or an http(s) URL with a host.
func ValidNotifyURL(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("notify URL: http(s)://host/path")
	}
	return nil
}

func boolOr(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

// DiscoveryOn reports whether client discovery runs.
func (c ClientsConfig) DiscoveryOn() bool { return boolOr(c.Discovery, true) }

// ScanOn reports whether the active scan runs (only with discovery).
func (c ClientsConfig) ScanOn() bool { return c.DiscoveryOn() && boolOr(c.Scan, true) }

// LogOn reports whether the per-device history is kept (never with no_log).
func (c ClientsConfig) LogOn(noLog bool) bool {
	return c.DiscoveryOn() && !noLog && boolOr(c.Log, true)
}

var vlanNameRe = regexp.MustCompile(`^[\p{L}\p{N} ._-]{1,32}$`)

// VLANIface is the interface name of a VLAN on parent: "eth0.10", or
// "vlan10" when that would not fit the 15 characters Linux allows.
func VLANIface(parent string, id int) string {
	n := fmt.Sprintf("%s.%d", parent, id)
	if len(n) > 15 {
		return fmt.Sprintf("vlan%d", id)
	}
	return n
}

// DisplayName is the VLAN's name or "VLAN <id>".
func (v VLANConfig) DisplayName() string {
	if s := strings.TrimSpace(v.Name); s != "" {
		return s
	}
	return fmt.Sprintf("VLAN %d", v.ID)
}

// Prefix parses Address (host address with prefix length).
func (v VLANConfig) Prefix() (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(v.Address))
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("vlan %d: address %q: want an IPv4 address with prefix, e.g. 10.%d.0.1/24", v.ID, v.Address, v.ID%256)
	}
	return p, nil
}

// ValidateVLANs checks the VLAN list on its own: tags, addresses (no
// overlap with each other or with tun), names, DHCP ranges and statics.
// Whether the uplinks exist is checked where they are known (uplinks may
// come from the admin database).
func ValidateVLANs(vs []VLANConfig, tun netip.Prefix) error {
	ids := map[int]bool{}
	var nets []netip.Prefix
	for _, v := range vs {
		if v.ID < 1 || v.ID > 4094 {
			return fmt.Errorf("vlan id %d: 1–4094", v.ID)
		}
		if ids[v.ID] {
			return fmt.Errorf("vlan %d is defined twice", v.ID)
		}
		ids[v.ID] = true
		if v.Name != "" && !vlanNameRe.MatchString(v.Name) {
			return fmt.Errorf("vlan %d: name %q: 1–32 letters, digits, space . _ -", v.ID, v.Name)
		}
		if v.Parent != "" && !ifaceName.MatchString(v.Parent) {
			return fmt.Errorf("vlan %d: parent %q is not an interface name", v.ID, v.Parent)
		}
		if v.Admin && v.Isolate {
			return fmt.Errorf("vlan %d: an isolated VLAN cannot be the admin VLAN", v.ID)
		}
		p, err := v.Prefix()
		if err != nil {
			return err
		}
		if p.Bits() < 8 || p.Bits() > 30 {
			return fmt.Errorf("vlan %d: prefix /%d: use /8 to /30", v.ID, p.Bits())
		}
		m := p.Masked()
		if p.Addr() == m.Addr() || p.Addr() == lastAddr(m) {
			return fmt.Errorf("vlan %d: %s is the network or broadcast address – use a host address such as %s", v.ID, p.Addr(), m.Addr().Next())
		}
		for _, o := range nets {
			if o.Overlaps(m) {
				return fmt.Errorf("vlan %d: network %s overlaps %s of another VLAN", v.ID, m, o)
			}
		}
		if tun.IsValid() && tun.Masked().Overlaps(m) {
			return fmt.Errorf("vlan %d: network %s overlaps the tunnel address %s", v.ID, m, tun)
		}
		nets = append(nets, m)
		seen := map[string]bool{}
		for _, u := range v.Uplinks {
			if strings.TrimSpace(u) == "" {
				return fmt.Errorf("vlan %d: empty uplink name", v.ID)
			}
			if seen[u] {
				return fmt.Errorf("vlan %d: uplink %q listed twice", v.ID, u)
			}
			seen[u] = true
		}
		if err := v.DHCP.validate(v.ID, p); err != nil {
			return err
		}
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

var macRe = regexp.MustCompile(`^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$`)

func (d VLANDHCPConfig) validate(id int, p netip.Prefix) error {
	if !d.Enabled && d.RangeStart == "" && d.RangeEnd == "" {
		return nil
	}
	ip := func(field, s string) (netip.Addr, error) {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !a.Is4() || !p.Masked().Contains(a) {
			return netip.Addr{}, fmt.Errorf("vlan %d: dhcp %s %q: an address in %s", id, field, s, p.Masked())
		}
		return a, nil
	}
	a, err := ip("range_start", d.RangeStart)
	if err != nil {
		return err
	}
	b, err := ip("range_end", d.RangeEnd)
	if err != nil {
		return err
	}
	if b.Less(a) {
		return fmt.Errorf("vlan %d: dhcp range_end is lower than range_start", id)
	}
	if !p.Addr().Less(a) && !b.Less(p.Addr()) {
		return fmt.Errorf("vlan %d: the DHCP range contains MPVPN's own address %s", id, p.Addr())
	}
	if d.LeaseTime != "" {
		l, err := time.ParseDuration(d.LeaseTime)
		if err != nil || l < 2*time.Minute || l > 30*24*time.Hour {
			return fmt.Errorf("vlan %d: dhcp lease_time: between 2m and 720h, e.g. 12h", id)
		}
	}
	for _, s := range d.DNS {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err != nil || !a.Is4() {
			return fmt.Errorf("vlan %d: dhcp dns %q is not an IPv4 address", id, s)
		}
	}
	if d.Domain != "" && !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`).MatchString(d.Domain) {
		return fmt.Errorf("vlan %d: dhcp domain %q", id, d.Domain)
	}
	macs := map[string]bool{}
	for _, s := range d.Statics {
		if !macRe.MatchString(strings.TrimSpace(s.MAC)) {
			return fmt.Errorf("vlan %d: static %q: invalid MAC", id, s.MAC)
		}
		k := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s.MAC), "-", ":"))
		if macs[k] {
			return fmt.Errorf("vlan %d: static MAC %s listed twice", id, k)
		}
		macs[k] = true
		if _, err := ip("static", s.IP); err != nil {
			return err
		}
	}
	return nil
}

// ParseVLANs reads the JSON form of the vlans setting.
func ParseVLANs(val string) ([]VLANConfig, error) {
	val = strings.TrimSpace(val)
	if val == "" || val == "[]" || val == "null" {
		return []VLANConfig{}, nil
	}
	var vs []VLANConfig
	dec := json.NewDecoder(strings.NewReader(val))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&vs); err != nil {
		return nil, fmt.Errorf("vlans: JSON list of VLANs: %w", err)
	}
	return vs, nil
}

// VLANsJSON is the JSON form of vs (the vlans setting).
func VLANsJSON(vs []VLANConfig) string {
	if len(vs) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(vs)
	return string(b)
}
