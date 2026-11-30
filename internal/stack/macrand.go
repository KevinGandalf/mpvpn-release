package stack

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// WAN-MAC randomisation (Netz-Fingerprint, item 1)
//
// A fixed WAN MAC is a strong, long-lived identifier: it is seen by the
// upstream switch/router and can tie the MPVPN host to a location over time.
// MACRandomizer assigns a random locally-administered unicast MAC to the WAN
// interface at startup and restores the original one on shutdown.
//
// It uses the real iproute2 "ip" binary exactly like host.go: bring the link
// down, set the address, bring it up again. A MAC change is an IPv4-only
// concern here – it does not touch IPv6 state, and MPVPN keeps IPv6 disabled
// regardless (blockIPv6 / the nftables IPv6 drop table).

// macAddrRe matches the "link/ether aa:bb:cc:dd:ee:ff" line of `ip link show`.
var macAddrRe = regexp.MustCompile(`(?i)link/ether\s+([0-9a-f]{2}(:[0-9a-f]{2}){5})`)

// MACRandomizer changes and restores the MAC of one interface. The runner is
// injectable so tests exercise the command sequence without a real NIC.
type MACRandomizer struct {
	iface   string
	run     func(args ...string) (string, error)
	origMAC string
	curMAC  string
	applied bool
}

// ipRunner returns a runner that executes the real "ip" binary, like host.go.
func ipRunner() (func(args ...string) (string, error), error) {
	ipbin, err := exec.LookPath("ip")
	if err != nil {
		return nil, fmt.Errorf("ip tool missing: cannot change the WAN MAC (install iproute2)")
	}
	return func(args ...string) (string, error) {
		out, err := exec.Command(ipbin, args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}, nil
}

// NewMACRandomizer builds a randomizer for the real host.
func NewMACRandomizer(iface string) (*MACRandomizer, error) {
	run, err := ipRunner()
	if err != nil {
		return nil, err
	}
	return newMACRandomizer(iface, run), nil
}

// newMACRandomizer is the test-friendly constructor (injected runner).
func newMACRandomizer(iface string, run func(args ...string) (string, error)) *MACRandomizer {
	return &MACRandomizer{iface: iface, run: run}
}

// randomLocalMAC returns a random locally-administered unicast MAC: in the
// first octet the second-least-significant bit (locally administered) is set
// and the least-significant bit (unicast) is cleared.
func randomLocalMAC() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[0] = (b[0] | 0x02) &^ 0x01
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]), nil
}

// currentMAC reads the interface's current MAC via `ip link show`.
func (m *MACRandomizer) currentMAC() (string, error) {
	out, err := m.run("link", "show", "dev", m.iface)
	if err != nil {
		return "", fmt.Errorf("ip link show %s: %s: %w", m.iface, out, err)
	}
	mm := macAddrRe.FindStringSubmatch(out)
	if mm == nil {
		return "", fmt.Errorf("could not read MAC of %s from: %q", m.iface, out)
	}
	return strings.ToLower(mm[1]), nil
}

// setMAC brings the link down, sets the address and brings it up again.
// Taking the link down makes the kernel drop every route through it (the
// default route from DHCP included), and a DHCP client such as udhcpc does
// not put it back until its next renewal – the box would be offline. So the
// IPv4 routes of the interface are saved before and restored afterwards.
func (m *MACRandomizer) setMAC(mac string) error {
	routes := m.saveRoutes()
	up, _ := m.run("link", "show", "dev", m.iface)
	wasUp := strings.Contains(up, ",UP") || strings.Contains(up, "<UP")
	if wasUp {
		if out, err := m.run("link", "set", "dev", m.iface, "down"); err != nil {
			return fmt.Errorf("ip link down %s: %s: %w", m.iface, out, err)
		}
	}
	if out, err := m.run("link", "set", "dev", m.iface, "address", mac); err != nil {
		// Try to bring the link back so a failed change does not leave the WAN down.
		if wasUp {
			_, _ = m.run("link", "set", "dev", m.iface, "up")
			m.restoreRoutes(routes)
		}
		return fmt.Errorf("ip link set address %s %s: %s: %w", m.iface, mac, out, err)
	}
	if !wasUp {
		return nil // before networking (boot): DHCP will configure the link
	}
	if out, err := m.run("link", "set", "dev", m.iface, "up"); err != nil {
		return fmt.Errorf("ip link up %s: %s: %w", m.iface, out, err)
	}
	m.restoreRoutes(routes)
	return nil
}

// saveRoutes returns the IPv4 routes through the interface in every table,
// except the ones the kernel re-creates by itself (local/broadcast and the
// connected subnet).
func (m *MACRandomizer) saveRoutes() []string {
	out, err := m.run("-4", "-o", "route", "show", "table", "all", "dev", m.iface)
	if err != nil {
		return nil
	}
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(strings.ReplaceAll(l, "\\", " "))
		if l == "" || strings.HasPrefix(l, "local ") || strings.HasPrefix(l, "broadcast ") ||
			strings.Contains(l, "proto kernel") || strings.Contains(l, " table local") {
			continue
		}
		keep = append(keep, l)
	}
	return keep
}

// restoreRoutes re-adds saved routes. The device line ("dev X") is part of
// each saved route; flags the kernel prints but does not accept are removed.
func (m *MACRandomizer) restoreRoutes(routes []string) {
	for _, r := range routes {
		var args []string
		f := strings.Fields(r)
		for i := 0; i < len(f); i++ {
			switch f[i] {
			case "linkdown", "dead", "offload", "trap", "pervasive", "notify", "rt_offload", "rt_trap":
				continue
			case "expires", "rtt", "rttvar", "cache":
				i++ // drop the value too
				continue
			}
			args = append(args, f[i])
		}
		cmd := append([]string{"-4", "route", "replace"}, args...)
		var err error
		var out string
		for try := 0; try < 10; try++ { // the gateway needs the connected route (link up)
			if out, err = m.run(cmd...); err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if err != nil {
			slog.Warn("fingerprint: could not restore a route after the MAC change", "route", r, "error", strings.TrimSpace(out))
		}
	}
}

// Apply remembers the original MAC and assigns a random locally-administered
// unicast one. It is a no-op (and returns the original MAC) if called twice.
func (m *MACRandomizer) Apply() (string, error) {
	if m.applied {
		return m.curMAC, nil
	}
	orig, err := m.currentMAC()
	if err != nil {
		return "", err
	}
	newMAC, err := randomLocalMAC()
	if err != nil {
		return "", err
	}
	if err := m.setMAC(newMAC); err != nil {
		return "", err
	}
	m.origMAC = orig
	m.curMAC = newMAC
	m.applied = true
	slog.Info("fingerprint: WAN MAC randomised", "interface", m.iface, "mac", newMAC)
	return newMAC, nil
}

// Restore puts the original MAC back. Safe to call when Apply never ran.
func (m *MACRandomizer) Restore() {
	if m == nil || !m.applied {
		return
	}
	if err := m.setMAC(m.origMAC); err != nil {
		slog.Warn("fingerprint: could not restore original WAN MAC", "interface", m.iface, "error", err)
		return
	}
	m.applied = false
	slog.Info("fingerprint: original WAN MAC restored", "interface", m.iface, "mac", m.origMAC)
}

// OriginalMAC returns the MAC remembered before randomisation (empty if none).
func (m *MACRandomizer) OriginalMAC() string {
	if m == nil {
		return ""
	}
	return m.origMAC
}
