package stack

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	PolicyTable = 23900
	PolicyMark  = 0x6d7076
)

type HostConfig struct {
	Name           string
	Addr           netip.Prefix
	MTU            int
	CaptureDefault bool
	SkipHostConfig bool
	// KillSwitch (with CaptureDefault) keeps all non-LAN traffic blocked while
	// the tunnel is not up: after a crash, during restarts and after a stop.
	KillSwitch bool
	// StateDir holds firewall.nft, loaded at boot by the mpvpn-firewall service.
	StateDir string
}

type HostState struct {
	name       string
	split      bool
	configured bool
	ipv6Route  bool
	killSwitch bool
	stateDir   string
}

// Policy-rule priorities used in capture mode (lower runs first).
const (
	prioMarked   = 32762 // WireGuard's own UDP (fwmarked) always uses main
	prioDNS      = 32763 // DNS to any resolver goes into the tunnel
	prioSuppress = 32764 // main table, except routes shorter than /8
	prioCapture  = 32765 // everything not fwmarked: table 23900 (the tunnel)
	// suppressLen drops main-table routes with a prefix of /7 or shorter, so a
	// rogue DHCP option-121 route such as 0.0.0.0/1 ("TunnelVision") cannot pull
	// traffic past the tunnel, while LAN, Docker and similar routes still work.
	suppressLen = "7"
)

func ApplyHost(cfg HostConfig) (*HostState, error) {
	st := &HostState{name: cfg.Name, stateDir: cfg.StateDir}
	if cfg.SkipHostConfig {
		// The operator configures the link and routes, but IPv6 is still
		// disabled: it is a hard requirement, not part of the link setup.
		noRoute := func(...string) (string, error) { return "", fmt.Errorf("skip_host_config") }
		if err := blockIPv6(noRoute, st); err != nil {
			return nil, err
		}
		applyFirewall(cfg.StateDir, cfg.Name, false)
		return st, nil
	}
	ipbin, err := exec.LookPath("ip")
	if err != nil {
		return nil, fmt.Errorf("ip tool missing: cannot assign %s on %s (install iproute2)", cfg.Addr, cfg.Name)
	}
	run := func(args ...string) (string, error) {
		out, err := exec.Command(ipbin, args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if cfg.CaptureDefault {
		if v, _ := run("-V"); !isIproute2(v) {
			return nil, fmt.Errorf("capture_default_route needs iproute2 (policy rules with fwmark and table %d); %s is not iproute2 – install it (Alpine: apk add iproute2, Debian/Ubuntu: apt install iproute2)", PolicyTable, ipbin)
		}
	}

	if cfg.MTU > 0 {
		if out, err := run("link", "set", "dev", cfg.Name, "mtu", strconv.Itoa(cfg.MTU)); err != nil {
			return nil, fmt.Errorf("ip link mtu: %s: %w", out, err)
		}
	}
	if out, err := run("link", "set", "dev", cfg.Name, "up"); err != nil {
		return nil, fmt.Errorf("ip link up %s: %s: %w", cfg.Name, out, err)
	}
	if cfg.Addr.IsValid() {
		if out, err := run("addr", "replace", cfg.Addr.String(), "dev", cfg.Name); err != nil {
			return nil, fmt.Errorf("ip addr replace %s: %s: %w", cfg.Addr, out, err)
		}
	}
	st.configured = true

	if err := blockIPv6(run, st); err != nil {
		st.Restore()
		return nil, err
	}

	if !cfg.CaptureDefault {
		// Capture is off: no kill switch, and remove one left by an earlier
		// run so the host is not cut off. Forwarding that MPVPN turned on goes
		// off again, otherwise LAN traffic would be routed out in clear.
		removeCapture(run)
		applyFirewall(cfg.StateDir, cfg.Name, false)
		disableOwnForwarding(cfg.StateDir)
		return st, nil
	}

	st.killSwitch = cfg.KillSwitch
	if cfg.KillSwitch {
		// Firewall first: from here on nothing but tunnel, WireGuard and LAN
		// traffic can leave, whatever the routes do.
		if err := applyFirewall(cfg.StateDir, cfg.Name, true); err != nil {
			st.Restore()
			return nil, err
		}
	} else {
		applyFirewall(cfg.StateDir, cfg.Name, false)
	}

	table := strconv.Itoa(PolicyTable)
	if out, err := run("route", "replace", "default", "dev", cfg.Name, "table", table); err != nil {
		st.Restore()
		return nil, fmt.Errorf("vpn table default: %s: %w", out, err)
	}
	// Fallback that survives the TUN going away (crash, OOM kill, restart):
	// without it the table is empty and lookups fall through to the WAN route.
	if out, err := run("route", "replace", "blackhole", "default", "table", table, "metric", "4294967295"); err != nil {
		st.Restore()
		return nil, fmt.Errorf("vpn table blackhole: %s: %w", out, err)
	}
	st.split = true
	markHex := fmt.Sprintf("0x%x", PolicyMark)
	// "not" negates a whole ip rule, so marked traffic is sent to main by its
	// own rule first; the DNS rules then only see unmarked packets (WireGuard
	// endpoints on port 53 keep working).
	rules := [][]string{
		{"rule", "add", "fwmark", markHex, "table", "main", "priority", strconv.Itoa(prioMarked)},
		{"rule", "add", "ipproto", "udp", "dport", "53", "table", table, "priority", strconv.Itoa(prioDNS)},
		{"rule", "add", "ipproto", "tcp", "dport", "53", "table", table, "priority", strconv.Itoa(prioDNS)},
		{"rule", "add", "table", "main", "suppress_prefixlength", suppressLen, "priority", strconv.Itoa(prioSuppress)},
		{"rule", "add", "not", "fwmark", markHex, "table", table, "priority", strconv.Itoa(prioCapture)},
	}
	delCaptureRules(run) // idempotent: a previous run (or kill switch) may have left them
	for _, r := range rules {
		if out, err := run(r...); err != nil && !strings.Contains(out, "File exists") {
			st.Restore()
			return nil, fmt.Errorf("ip %s: %s: %w", strings.Join(r, " "), out, err)
		}
	}
	// WireGuard replies must survive a strict rp_filter (Alpine default).
	applyReplyMark(true)
	// LAN devices using this host as gateway: forwarded traffic follows the
	// same rules into the TUN; the kill switch only lets it out via mpvpn0.
	enableForwarding(cfg.StateDir)
	return st, nil
}

// forwardMarker records that MPVPN (not the admin) switched IPv4 forwarding on.
const forwardMarker = "ip_forward.mpvpn"

func enableForwarding(stateDir string) {
	p := filepath.Join(procSysNet, "ipv4", "ip_forward")
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == "1" {
		return // already on (by the admin or an earlier run): leave the marker as is
	}
	if err := os.WriteFile(p, []byte("1\n"), 0644); err != nil {
		slog.Warn("capture: could not enable IPv4 forwarding (LAN gateway mode off)", "error", err)
		return
	}
	if stateDir != "" {
		_ = os.WriteFile(filepath.Join(stateDir, forwardMarker), []byte("1\n"), 0o600)
	}
}

// disableOwnForwarding turns IPv4 forwarding off again if MPVPN turned it on.
func disableOwnForwarding(stateDir string) {
	if stateDir == "" {
		return
	}
	m := filepath.Join(stateDir, forwardMarker)
	if _, err := os.Stat(m); err != nil {
		return
	}
	if err := os.WriteFile(filepath.Join(procSysNet, "ipv4", "ip_forward"), []byte("0\n"), 0644); err == nil {
		_ = os.Remove(m)
		slog.Info("capture off: IPv4 forwarding switched off again (MPVPN had enabled it)")
	}
}

// isIproute2 tells the real iproute2 "ip" apart from BusyBox's applet, which
// cannot express "not fwmark" rules or tables above 255.
func isIproute2(version string) bool {
	return strings.Contains(version, "iproute2")
}

// delCaptureRules removes MPVPN's policy rules (by priority, so changes of the
// rule text between versions do not leave old ones behind).
func delCaptureRules(run func(...string) (string, error)) {
	for _, prio := range []int{prioMarked, prioDNS, prioDNS, prioSuppress, prioCapture} {
		_, _ = run("rule", "del", "priority", strconv.Itoa(prio))
	}
}

// removeCapture undoes capture routing completely (rules, table, firewall).
func removeCapture(run func(...string) (string, error)) {
	delCaptureRules(run)
	_, _ = run("route", "flush", "table", strconv.Itoa(PolicyTable))
	applyReplyMark(false)
}

// procSysNet is /proc/sys/net; a variable so tests can point it at a fake tree.
var procSysNet = "/proc/sys/net"

// blockIPv6 turns IPv6 off on every interface (including "all" and
// "default", so interfaces created later start disabled) and verifies it.
// It is fail-closed: if any interface keeps IPv6, it returns an error and MPVPN
// does not start, because IPv6 traffic would bypass the IPv4-only tunnels.
// IPv6 is never switched back on by MPVPN; see Restore.
func blockIPv6(run func(...string) (string, error), st *HostState) error {
	paths, _ := filepath.Glob(filepath.Join(procSysNet, "ipv6", "conf", "*", "disable_ipv6"))
	if len(paths) == 0 {
		// Kernel built or booted without IPv6 (e.g. ipv6.disable=1): no leak possible.
		slog.Info("ipv6: not available in this kernel – nothing to disable")
		return nil
	}
	var failed []string
	for _, p := range paths {
		_ = os.WriteFile(p, []byte("1\n"), 0644)
		if v, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(v)) != "1" {
			failed = append(failed, filepath.Base(filepath.Dir(p)))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("ipv6: could not disable IPv6 on %s (MPVPN refuses to run with IPv6 enabled; set net.ipv6.conf.all.disable_ipv6=1 or boot with ipv6.disable=1)", strings.Join(failed, ", "))
	}
	// Second layer in case an address appears anyway: no IPv6 route to anywhere.
	if out, err := run("-6", "route", "replace", "unreachable", "default", "metric", "1"); err == nil {
		st.ipv6Route = true
	} else {
		slog.Debug("ipv6: unreachable default not set", "out", out)
	}
	slog.Info("ipv6: disabled on all interfaces", "interfaces", len(paths))
	return nil
}

// reassertIPv6 sets disable_ipv6=1 again wherever something switched it off
// and returns the interfaces it had to fix and those it could not.
func reassertIPv6() (fixed, failed []string) {
	paths, _ := filepath.Glob(filepath.Join(procSysNet, "ipv6", "conf", "*", "disable_ipv6"))
	for _, p := range paths {
		if v, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(v)) == "1" {
			continue
		}
		name := filepath.Base(filepath.Dir(p))
		_ = os.WriteFile(p, []byte("1\n"), 0644)
		if v, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(v)) != "1" {
			failed = append(failed, name)
		} else {
			fixed = append(fixed, name)
		}
	}
	return fixed, failed
}

// WatchIPv6 keeps IPv6 disabled while MPVPN runs: network managers and DHCP
// or interface scripts may switch it back on per interface. The nftables
// IPv6 drop table blocks IPv6 traffic in between and if a write fails.
func WatchIPv6(stop <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			fixed, failed := reassertIPv6()
			if len(fixed) > 0 {
				slog.Warn("ipv6: was re-enabled by something else – disabled again", "interfaces", strings.Join(fixed, ","))
			}
			if len(failed) > 0 {
				slog.Error("ipv6: cannot disable IPv6 – only the nftables drop table blocks it now", "interfaces", strings.Join(failed, ","))
			}
		}
	}
}

func (h *HostState) Restore() {
	if h == nil || !h.configured {
		return
	}
	ipbin, err := exec.LookPath("ip")
	if err != nil {
		return
	}
	run := func(args ...string) (string, error) {
		out, err := exec.Command(ipbin, args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if h.split && (h.killSwitch || panicked.Load()) {
		// Kill switch: rules, blackhole route and firewall stay, so nothing
		// leaves outside the tunnel until MPVPN runs again. LAN access stays.
		slog.Warn("kill switch active: no internet access until MPVPN runs again (set tun.kill_switch: false to allow it)")
	} else if h.split {
		removeCapture(run)
		applyFirewall(h.stateDir, h.name, false)
		disableOwnForwarding(h.stateDir)
	}
	// IPv6 stays disabled on purpose: switching it back on when MPVPN stops or
	// restarts would let traffic leave outside the tunnels. Only the extra
	// unreachable route is removed; the sysctls remain at disable_ipv6=1.
	if h.ipv6Route {
		run("-6", "route", "del", "unreachable", "default", "metric", "1")
	}
}
