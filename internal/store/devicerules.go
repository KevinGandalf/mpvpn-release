package store

import (
	"fmt"
	"net/netip"
	"strings"
)

// Device rules: a rule with only a client address (src_ip = one IPv4 host)
// sends everything of that device through one uplink. The Netzwerk page and
// `mpvpn-pro -device-uplink` create them; they are ordinary rules, so the
// Regeln page, the config file (rules: match: src_ip) and backups see them.

// DeviceRulePriority puts device rules after the other rules (they keep
// priority 0 by default): a rule for a destination still wins, a device
// rule wins over the Split DNS lists. docs/vlan.md.
const DeviceRulePriority = 1000

// DeviceHost parses a device address: an IPv4 host, also written as /32.
func DeviceHost(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Bits() != 32 || !p.Addr().Is4() {
			return netip.Addr{}, false
		}
		return p.Addr(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// IsDeviceRule: r has nothing but a single client address.
func IsDeviceRule(r RuleRow) bool {
	if r.DstIP != "" || r.Domain != "" || r.DstPort != 0 || r.Proto != 0 {
		return false
	}
	_, ok := DeviceHost(r.SrcIP)
	return ok
}

// DeviceRules maps device address → uplink of the enabled device rules
// (the first one per address, as the engine matches them).
func (s *Store) DeviceRules() (map[string]string, error) {
	rules, err := s.ListRules()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, r := range rules {
		if !r.Enabled || !IsDeviceRule(r) {
			continue
		}
		a, _ := DeviceHost(r.SrcIP)
		if _, ok := out[a.String()]; !ok {
			out[a.String()] = r.UplinkName
		}
	}
	return out, nil
}

// SetDeviceRule sends everything of the device at ip through uplink: it
// updates its device rule or creates one; uplink "" removes it. It reports
// what it did: "created", "updated", "deleted" or "unchanged".
func (s *Store) SetDeviceRule(ip, uplink string) (string, error) {
	a, ok := DeviceHost(ip)
	if !ok {
		return "", fmt.Errorf("device address must be one IPv4 address, not %q", ip)
	}
	uplink = strings.TrimSpace(uplink)
	rules, err := s.ListRules()
	if err != nil {
		return "", err
	}
	var mine []RuleRow
	for _, r := range rules {
		if b, ok := DeviceHost(r.SrcIP); ok && b == a && IsDeviceRule(r) {
			mine = append(mine, r)
		}
	}
	if uplink == "" {
		if len(mine) == 0 {
			return "unchanged", nil
		}
		for _, r := range mine {
			if err := s.DeleteRule(r.ID); err != nil {
				return "", err
			}
		}
		return "deleted", nil
	}
	if len(mine) == 0 {
		_, err := s.CreateRule(&RuleRow{Priority: DeviceRulePriority, SrcIP: a.String() + "/32", UplinkName: uplink, Enabled: true})
		return "created", err
	}
	// keep the first, drop duplicates
	for _, r := range mine[1:] {
		if err := s.DeleteRule(r.ID); err != nil {
			return "", err
		}
	}
	r := mine[0]
	if r.UplinkName == uplink && r.Enabled {
		return "unchanged", nil
	}
	r.UplinkName, r.Enabled = uplink, true
	return "updated", s.UpdateRule(&r)
}
