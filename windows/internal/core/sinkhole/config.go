package sinkhole

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config is dns.sinkhole in the configuration. Everything is off by default.
type Config struct {
	// Enabled for every client without an entry in Targets: LAN, VLANs,
	// road-warrior and tailnet devices.
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Lists: ids of the selection (hagezi-normal, …), names of own lists
	// (Custom) or https:// URLs. Unset: hagezi-normal; []: only Deny.
	Lists []string `yaml:"lists,omitempty" json:"lists"`
	// Custom are own lists, by URL or with their names written out.
	Custom []Custom `yaml:"custom,omitempty" json:"custom"`
	// Allow and Deny are own names for everybody, each with all subdomains;
	// they win over the lists.
	Allow []string `yaml:"allow,omitempty" json:"allow"`
	Deny  []string `yaml:"deny,omitempty" json:"deny"`
	// Targets have settings of their own: devices, subnets and VLANs.
	Targets []Target `yaml:"targets,omitempty" json:"targets"`
	// Host also filters the queries of the box itself (MPVPN on a single
	// computer). Off: they are never blocked.
	Host bool `yaml:"host,omitempty" json:"host"`
	// Interval between downloads (default 24h, at least 1h).
	Interval time.Duration `yaml:"interval,omitempty" json:"-"`
}

// Custom is an own list: URL, or Names.
type Custom struct {
	Name  string   `yaml:"name" json:"name"`
	URL   string   `yaml:"url,omitempty" json:"url,omitempty"`
	Names []string `yaml:"names,omitempty" json:"names,omitempty"`
}

// Target is a device (MAC or IPv4 address), a subnet (192.168.20.0/24) or a
// VLAN ("vlan:20") with its own selection. The more specific entry wins:
// MAC, address, smallest subnet, VLAN.
type Target struct {
	Target  string `yaml:"target" json:"target"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
	// Lists replace the general selection (unset: the general one).
	Lists []string `yaml:"lists,omitempty" json:"lists"`
	// Allow are exceptions on top of the general ones.
	Allow []string `yaml:"allow,omitempty" json:"allow,omitempty"`
}

// The YAML form keeps "lists: []" (no lists) apart from no "lists" at all (the
// default selection); omitempty alone drops both.

func listsPtr(l []string) *[]string {
	if l == nil {
		return nil
	}
	return &l
}

// MarshalYAML implements yaml.Marshaler.
func (c Config) MarshalYAML() (any, error) {
	return struct {
		Enabled  bool          `yaml:"enabled"`
		Lists    *[]string     `yaml:"lists,omitempty"`
		Custom   []Custom      `yaml:"custom,omitempty"`
		Allow    []string      `yaml:"allow,omitempty"`
		Deny     []string      `yaml:"deny,omitempty"`
		Targets  []Target      `yaml:"targets,omitempty"`
		Host     bool          `yaml:"host,omitempty"`
		Interval time.Duration `yaml:"interval,omitempty"`
	}{c.Enabled, listsPtr(c.Lists), c.Custom, c.Allow, c.Deny, c.Targets, c.Host, c.Interval}, nil
}

// MarshalYAML implements yaml.Marshaler.
func (t Target) MarshalYAML() (any, error) {
	return struct {
		Target  string    `yaml:"target"`
		Enabled bool      `yaml:"enabled"`
		Lists   *[]string `yaml:"lists,omitempty"`
		Allow   []string  `yaml:"allow,omitempty"`
	}{t.Target, t.Enabled, listsPtr(t.Lists), t.Allow}, nil
}

const (
	maxLists   = 32
	maxTargets = 500
)

var customName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,39}$`)

type targetKind int

const (
	targetBad targetKind = iota
	targetVLAN
	targetIP
	targetMAC
	targetNet
)

// where is a parsed Target.Target.
type where struct {
	kind targetKind
	vlan int
	net  netip.Prefix // targetNet, and /32 for targetIP
	mac  string
}

func parseTarget(s string) where {
	if v, ok := strings.CutPrefix(s, "vlan:"); ok {
		if id, err := strconv.Atoi(v); err == nil && id >= 1 && id <= 4094 {
			return where{kind: targetVLAN, vlan: id}
		}
		return where{}
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Bits() > 0 {
		if p.Bits() == 32 {
			return where{kind: targetIP, net: p}
		}
		return where{kind: targetNet, net: p.Masked()}
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return where{kind: targetIP, net: netip.PrefixFrom(a, 32)}
	}
	if m, err := net.ParseMAC(s); err == nil && len(m) == 6 {
		return where{kind: targetMAC, mac: m.String()}
	}
	return where{}
}

// ListIDs is the general selection with the default filled in.
func (c *Config) ListIDs() []string {
	if c.Lists == nil {
		return []string{DefaultList}
	}
	return c.Lists
}

func (c *Config) listsOf(t Target) []string {
	if t.Lists == nil {
		return c.ListIDs()
	}
	return t.Lists
}

// source is where the names of a list come from: a download or names.
type source struct {
	id, name, url string
	names         []string
}

func fromURL(name, u string) source {
	sum := sha256.Sum256([]byte(u))
	return source{id: "url-" + hex.EncodeToString(sum[:8]), name: name, url: u}
}

// resolve finds the list behind an entry of Lists.
func (c *Config) resolve(ref string) (source, bool) {
	for _, p := range Presets {
		if p.ID == ref {
			return source{id: p.ID, name: p.Name, url: p.URL}, true
		}
	}
	for _, x := range c.Custom {
		if x.Name == ref {
			if x.URL != "" {
				return fromURL(x.Name, x.URL), true
			}
			return source{id: "own-" + x.Name, name: x.Name, names: x.Names}, true
		}
	}
	if checkURL(ref) == nil {
		return fromURL(ref, ref), true
	}
	return source{}, false
}

func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("list address %q: must be an https:// URL", s)
	}
	return nil
}

// active reports whether the blocker is on for anybody.
func (c *Config) active() bool {
	return c.Enabled || slices.ContainsFunc(c.Targets, func(t Target) bool { return t.Enabled })
}

// refs are the lists needed by anybody, each once.
func (c *Config) refs() []string {
	var out []string
	add := func(l []string) {
		for _, r := range l {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	if c.Enabled {
		add(c.ListIDs())
	}
	for _, t := range c.Targets {
		if t.Enabled {
			add(c.listsOf(t))
		}
	}
	return out
}

// sources are the lists that have to be downloaded, each once.
func (c *Config) sources() []source {
	var out []source
	for _, r := range c.refs() {
		s, ok := c.resolve(r)
		if ok && s.url != "" && !slices.ContainsFunc(out, func(x source) bool { return x.id == s.id }) {
			out = append(out, s)
		}
	}
	return out
}

// Normalize checks the whole configuration and brings names, addresses and
// pasted lists into their stored form.
func (c *Config) Normalize() (err error) {
	if c.Custom, err = NormCustom(c.Custom); err != nil {
		return err
	}
	if c.Targets, err = NormTargets(c.Targets); err != nil {
		return err
	}
	if c.Lists != nil {
		if c.Lists, err = NormLists(c.Lists); err != nil {
			return err
		}
	}
	if c.Allow, err = ParseNames(strings.Join(c.Allow, "\n")); err != nil {
		return fmt.Errorf("allow: %w", err)
	}
	if c.Deny, err = ParseNames(strings.Join(c.Deny, "\n")); err != nil {
		return fmt.Errorf("deny: %w", err)
	}
	if c.Interval != 0 && c.Interval < time.Hour {
		return fmt.Errorf("interval: at least 1h")
	}
	all := slices.Clone(c.Lists)
	for _, t := range c.Targets {
		all = append(all, t.Lists...)
	}
	for _, r := range all {
		if _, ok := c.resolve(r); !ok {
			return fmt.Errorf("unknown block list %q", r)
		}
	}
	return nil
}

// NormLists trims a selection and drops duplicates. Whether the lists exist
// is checked by Normalize: single settings are applied one after the other.
func NormLists(in []string) ([]string, error) {
	out := []string{}
	for _, s := range in {
		if s = strings.TrimSpace(s); strings.HasPrefix(s, "https://") {
			s = strings.ReplaceAll(s, ",", "%2C") // a comma separates lists in dns_sinkhole_lists
		}
		if s == "" || slices.Contains(out, s) {
			continue
		}
		if !customName.MatchString(s) && checkURL(s) != nil {
			return nil, fmt.Errorf("unknown block list %q", s)
		}
		out = append(out, s)
	}
	if len(out) > maxLists {
		return nil, fmt.Errorf("at most %d block lists", maxLists)
	}
	return out, nil
}

// NormCustom checks own lists.
func NormCustom(in []Custom) ([]Custom, error) {
	if len(in) > maxLists {
		return nil, fmt.Errorf("at most %d own lists", maxLists)
	}
	out := []Custom{}
	for _, x := range in {
		x.Name, x.URL = strings.TrimSpace(x.Name), strings.TrimSpace(x.URL)
		if !customName.MatchString(x.Name) {
			return nil, fmt.Errorf("list name %q: 1–40 letters, digits, space . _ -", x.Name)
		}
		if slices.ContainsFunc(Presets, func(p Preset) bool { return p.ID == x.Name }) || slices.ContainsFunc(out, func(o Custom) bool { return o.Name == x.Name }) {
			return nil, fmt.Errorf("list name %q is taken", x.Name)
		}
		if x.URL != "" {
			if err := checkURL(x.URL); err != nil {
				return nil, err
			}
			x.Names = nil
		} else {
			var err error
			if x.Names, err = parseNames(strings.Join(x.Names, "\n"), true); err != nil {
				return nil, fmt.Errorf("list %q: %w", x.Name, err)
			}
			if len(x.Names) == 0 {
				return nil, fmt.Errorf("list %q is empty", x.Name)
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// NormTargets checks the entries for devices, subnets and VLANs.
func NormTargets(in []Target) ([]Target, error) {
	if len(in) > maxTargets {
		return nil, fmt.Errorf("at most %d devices, subnets and VLANs", maxTargets)
	}
	out := []Target{}
	for _, t := range in {
		t.Target = strings.ToLower(strings.TrimSpace(t.Target))
		switch w := parseTarget(t.Target); w.kind {
		case targetBad:
			return nil, fmt.Errorf("target %q: a MAC address, an IPv4 address, a subnet like 192.168.20.0/24 or vlan:ID", t.Target)
		case targetMAC:
			t.Target = w.mac
		case targetIP:
			t.Target = w.net.Addr().String()
		case targetNet:
			t.Target = w.net.String()
		}
		if slices.ContainsFunc(out, func(o Target) bool { return o.Target == t.Target }) {
			return nil, fmt.Errorf("target %s is listed twice", t.Target)
		}
		var err error
		if t.Lists != nil {
			if t.Lists, err = NormLists(t.Lists); err != nil {
				return nil, err
			}
		}
		if t.Allow, err = ParseNames(strings.Join(t.Allow, "\n")); err != nil {
			return nil, fmt.Errorf("target %s: %w", t.Target, err)
		}
		out = append(out, t)
	}
	return out, nil
}
