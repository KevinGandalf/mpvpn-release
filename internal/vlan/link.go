package vlan

import (
	"bufio"
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Link is a VLAN interface MPVPN keeps on the host.
type Link struct {
	Name   string       // eth0.10
	Parent string       // eth0
	ID     int          // 10
	Addr   netip.Prefix // 10.10.0.1/24
}

// LinkStatus is shown in the admin UI.
type LinkStatus struct {
	Name  string `json:"name"`
	Up    bool   `json:"up"`
	Error string `json:"error,omitempty"`
}

// Hooks for tests.
var (
	run = func(args ...string) ([]byte, error) {
		ip, err := exec.LookPath("ip")
		if err != nil {
			return nil, fmt.Errorf("iproute2 (ip) not found")
		}
		return exec.Command(ip, args...).CombinedOutput()
	}
	vlanConfigFile = "/proc/net/vlan/config"
	// ifaceAddrs returns the IPv4 prefixes on an interface (nil if it does
	// not exist).
	ifaceAddrs = func(name string) ([]netip.Prefix, bool) {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return nil, false
		}
		as, _ := ifc.Addrs()
		var out []netip.Prefix
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				ip, _ := netip.AddrFromSlice(ipn.IP.To4())
				ones, _ := ipn.Mask.Size()
				out = append(out, netip.PrefixFrom(ip, ones))
			}
		}
		return out, true
	}
	ifaceUp = func(name string) bool {
		ifc, err := net.InterfaceByName(name)
		return err == nil && ifc.Flags&net.FlagUp != 0
	}
)

const stateFile = "vlans.state"

// Manager creates, updates and removes the VLAN interfaces. It only ever
// deletes interfaces it created itself (listed in its state file).
type Manager struct {
	mu       sync.Mutex
	stateDir string
	status   map[string]LinkStatus
}

func NewManager(stateDir string) *Manager {
	return &Manager{stateDir: stateDir, status: map[string]LinkStatus{}}
}

// existing reads /proc/net/vlan/config: interface → (id, parent).
func existing() map[string]Link {
	out := map[string]Link{}
	b, err := os.ReadFile(vlanConfigFile)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "|")
		if len(f) != 3 {
			continue
		}
		id, err := strconv.Atoi(strings.TrimSpace(f[1]))
		if err != nil {
			continue // header lines
		}
		n := strings.TrimSpace(f[0])
		out[n] = Link{Name: n, ID: id, Parent: strings.TrimSpace(f[2])}
	}
	return out
}

func (m *Manager) owned() []string {
	if m.stateDir == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(m.stateDir, stateFile))
	if err != nil {
		return nil
	}
	return strings.Fields(string(b))
}

func (m *Manager) saveOwned(names []string) {
	if m.stateDir == "" {
		return
	}
	sort.Strings(names)
	_ = os.MkdirAll(m.stateDir, 0o700)
	_ = os.WriteFile(filepath.Join(m.stateDir, stateFile), []byte(strings.Join(names, "\n")+"\n"), 0o600)
}

// Apply makes the host's VLAN interfaces match links: creates missing ones,
// fixes tag, parent and address, brings them up and removes the ones MPVPN
// created earlier that are no longer configured. It continues past errors
// (one broken VLAN must not take the others down) and returns the first.
func (m *Manager) Apply(links []Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	have := existing()
	want := map[string]bool{}
	var firstErr error
	fail := func(name string, err error) {
		m.status[name] = LinkStatus{Name: name, Error: err.Error()}
		slog.Error("vlan: interface not ready", "interface", name, "error", err)
		if firstErr == nil {
			firstErr = err
		}
	}
	owned := map[string]bool{}
	for _, n := range m.owned() {
		owned[n] = true
	}
	m.status = map[string]LinkStatus{}
	for _, l := range links {
		want[l.Name] = true
		if cur, ok := have[l.Name]; ok && (cur.ID != l.ID || cur.Parent != l.Parent) {
			if !owned[l.Name] {
				fail(l.Name, fmt.Errorf("%s exists with tag %d on %s (not created by MPVPN) – remove it or choose another parent", l.Name, cur.ID, cur.Parent))
				continue
			}
			if out, err := run("link", "del", l.Name); err != nil {
				fail(l.Name, fmt.Errorf("ip link del %s: %s", l.Name, strings.TrimSpace(string(out))))
				continue
			}
			delete(have, l.Name)
		}
		if _, ok := have[l.Name]; !ok {
			if _, exists := ifaceAddrs(l.Parent); !exists {
				fail(l.Name, fmt.Errorf("parent interface %s does not exist", l.Parent))
				continue
			}
			if out, err := run("link", "add", "link", l.Parent, "name", l.Name, "type", "vlan", "id", strconv.Itoa(l.ID)); err != nil {
				msg := strings.TrimSpace(string(out))
				if strings.Contains(msg, "Unknown device type") || strings.Contains(msg, "not supported") {
					msg += " – the kernel has no 802.1Q support (module 8021q)"
				}
				fail(l.Name, fmt.Errorf("ip link add %s: %s", l.Name, msg))
				continue
			}
			slog.Info("vlan: interface created", "interface", l.Name, "parent", l.Parent, "id", l.ID)
		}
		owned[l.Name] = true
		addrs, _ := ifaceAddrs(l.Name)
		hasWant := false
		for _, a := range addrs {
			if a == l.Addr {
				hasWant = true
				continue
			}
			_, _ = run("addr", "del", a.String(), "dev", l.Name)
		}
		if !hasWant {
			if out, err := run("addr", "add", l.Addr.String(), "dev", l.Name); err != nil {
				fail(l.Name, fmt.Errorf("ip addr add %s dev %s: %s", l.Addr, l.Name, strings.TrimSpace(string(out))))
				continue
			}
		}
		if out, err := run("link", "set", l.Name, "up"); err != nil {
			fail(l.Name, fmt.Errorf("ip link set %s up: %s", l.Name, strings.TrimSpace(string(out))))
			continue
		}
		m.status[l.Name] = LinkStatus{Name: l.Name, Up: ifaceUp(l.Name)}
	}
	var keep []string
	for n := range owned {
		if want[n] {
			keep = append(keep, n)
			continue
		}
		if _, ok := have[n]; ok {
			if out, err := run("link", "del", n); err != nil {
				slog.Warn("vlan: could not remove interface", "interface", n, "error", strings.TrimSpace(string(out)))
				keep = append(keep, n)
				continue
			}
			slog.Info("vlan: interface removed", "interface", n)
		}
	}
	m.saveOwned(keep)
	return firstErr
}

// Status reports each configured interface.
func (m *Manager) Status() map[string]LinkStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]LinkStatus{}
	for k, v := range m.status {
		if v.Error == "" {
			v.Up = ifaceUp(k)
		}
		out[k] = v
	}
	return out
}

// Links builds the interface list of a policy.
func Links(p *Policy) []Link {
	var out []Link
	for _, e := range p.Entries() {
		out = append(out, Link{Name: e.Iface, Parent: e.Parent, ID: e.ID, Addr: netip.PrefixFrom(e.Gateway, e.Prefix.Bits())})
	}
	return out
}
