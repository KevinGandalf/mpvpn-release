package stack

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// The firewall is MPVPN's own nftables tables. They live next to any other
// ruleset (they never flush it) and survive MPVPN crashing or stopping. The same
// text is saved as <state dir>/firewall.nft, which the mpvpn-firewall service
// loads at boot before the network comes up, so the rules apply from boot on.
//
//   - mpvpn_ipv6: drops every IPv6 packet (input, forward, output). An
//     independent second layer to disable_ipv6, in case something re-enables
//     IPv6 on an interface.
//   - mpvpn (kill switch, capture mode): traffic may leave only through the
//     tunnel (mpvpn0), as fwmarked WireGuard UDP to the endpoints, or to local
//     networks (RFC 1918, link-local, multicast/broadcast, DHCP). Forwarded LAN
//     traffic may only go into the tunnel. With MPVPN down, mpvpn0 does not
//     exist, so nothing reaches the internet.

const firewallFile = "firewall.nft"

// localNets are destinations that are never "the internet": allowed outside the
// tunnel so LAN access (SSH, admin UI, DHCP, mDNS) keeps working.
const localNets = "10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255"

// lookNft is replaced in tests.
var lookNft = func() (string, error) { return exec.LookPath("nft") }

// InputGuard lists the host's own services that answer only local networks
// (admin UI, DNS, status, SSH, DHCP); from anywhere else their ports are
// dropped. BlockDoT rejects DNS over TLS/QUIC (853) from LAN clients, so they
// fall back to MPVPN's resolver and Split DNS sees their names.
type InputGuard struct {
	TCP      []int
	UDP      []int
	BlockDoT bool
	// BlockDoH rejects HTTPS (TCP and QUIC on 443) from LAN clients to the
	// addresses of well-known public DNS-over-HTTPS resolvers (DoHAddrs);
	// the DNS listener also answers their host names with NXDOMAIN.
	BlockDoH bool
	// AdminOnly: the admin UI (AdminPort) answers only this interface (the
	// management WireGuard) and the box itself – not even the LAN.
	AdminOnly string
	AdminPort int
	// AdminIfaces: the admin UI answers only these interfaces (VLANs marked
	// admin, plus the management WireGuard) and the box itself.
	AdminIfaces []string
	// Isolated VLAN interfaces: their clients reach the tunnels and MPVPN's
	// DNS/DHCP only – no other host service, no LAN, no other VLAN.
	Isolated []string
	// ProxyPort of the web proxy: open for the isolated VLANs in
	// ProxyIsolated (the proxy itself refuses every local destination).
	ProxyPort     int
	ProxyIsolated []string
	// RoadWarrior is the interface of the road-warrior access (mpvpn-rw):
	// its devices reach DNS (and ping) on the box and no other host service;
	// forwarded, only into the tunnel – with RoadWarriorLAN also into local
	// networks, but never straight out to the WAN.
	RoadWarrior    string
	RoadWarriorLAN bool
	// RoadWarriorPSK: address and TCP port of the preshared-key service on
	// that interface (invalid: off).
	RoadWarriorPSK netip.AddrPort
	// Telegram is the TCP port of the Telegram proxy (0: off). It is open
	// only on TelegramAddr inside the road-warrior tunnel, and with
	// TelegramLAN for the local networks.
	Telegram     int
	TelegramAddr netip.Addr
	TelegramLAN  bool
	// InboundUDP are the UDP ports of the box's own WireGuard servers
	// (management, road warrior). Packets to them are marked on the way in so
	// a strict rp_filter in capture mode does not drop handshakes that come
	// from the internet (their source would route into the tunnel).
	InboundUDP []int
	// InboundTCP are TCP ports of services on the box that answer the
	// internet (the HTTPS side of the HTTP/3 access). Like InboundUDP their
	// connections are marked, and the box's replies get the mark back in
	// output, so they leave over the WAN instead of into the tunnel.
	InboundTCP []int
}

// ifset is an nftables anonymous set of interface names.
func ifset(names []string) string {
	q := make([]string, 0, len(names))
	for _, n := range names {
		q = append(q, strconv.Quote(n))
	}
	sort.Strings(q)
	return "{ " + strings.Join(q, ", ") + " }"
}

// DoHAddrs are anycast addresses of public DoH resolvers (Cloudflare, Google,
// Quad9, OpenDNS, AdGuard, NextDNS, Mullvad, Control D, CleanBrowsing, DNS.SB,
// AliDNS, DNSPod, dns0.eu). Only port 443 from forwarded LAN traffic is
// rejected; MPVPN's own Direct DoH (from the host) is not affected.
var DoHAddrs = []string{
	"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
	"8.8.8.8", "8.8.4.4",
	"9.9.9.9", "9.9.9.10", "9.9.9.11", "9.9.9.12", "149.112.112.112", "149.112.112.10", "149.112.112.11",
	"208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
	"94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "94.140.14.15", "94.140.15.16",
	"45.90.28.0/24", "45.90.30.0/24",
	"194.242.2.0/24",
	"76.76.2.0/24", "76.76.10.0/24",
	"185.228.168.0/24", "185.228.169.0/24",
	"185.222.222.222", "45.11.45.11",
	"223.5.5.5", "223.6.6.6", "1.12.12.12", "120.53.53.53",
	"193.110.81.0/24", "185.253.5.0/24",
}

var dohPrefixes = sync.OnceValue(func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range DoHAddrs {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, 32))
		}
	}
	return out
})

// IsDoHAddr reports whether a belongs to a well-known public DoH resolver.
func IsDoHAddr(a netip.Addr) bool {
	for _, p := range dohPrefixes() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var fw struct {
	mu       sync.Mutex
	guard    InputGuard
	applied  bool
	stateDir string
	tun      string
	kill     bool
	ttl      int // IPv4 TTL to normalise outbound packets to (0 = off)
	tailnet  TailnetFirewall
	clients  []string // host veths of the client uplinks' namespaces (fremd.go)
}

// SetNormalizeTTL sets the fixed outbound IPv4 TTL (0 disables it) and, when
// the firewall is already loaded, reloads it so the change takes effect. It
// is IPv4-only: see the mpvpn_ttl table in firewallRuleset.
func SetNormalizeTTL(ttl int) error {
	fw.mu.Lock()
	fw.ttl = ttl
	applied, sd, tun, kill := fw.applied, fw.stateDir, fw.tun, fw.kill
	fw.mu.Unlock()
	if !applied {
		return nil
	}
	return applyFirewall(sd, tun, kill)
}

// SetInputGuard changes the guarded ports and reloads the firewall right away
// (when MPVPN has loaded it already), so a new admin or SSH port is protected
// without a restart.
func SetInputGuard(g InputGuard) error {
	fw.mu.Lock()
	fw.guard = g
	applied, sd, tun, kill := fw.applied, fw.stateDir, fw.tun, fw.kill
	fw.mu.Unlock()
	if !applied {
		return nil
	}
	return applyFirewall(sd, tun, kill)
}

// CheckInputGuard asks the kernel whether it can load the guard's rules,
// without changing anything (nft -c). It fails e.g. when the modules of the
// running kernel are gone after a kernel update.
func CheckInputGuard(g InputGuard) error {
	nft, err := lookNft()
	if err != nil {
		return fmt.Errorf("nftables is missing: %w", err)
	}
	cmd := exec.Command(nft, "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(guardRuleset("mpvpn0", g))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func portSet(ps []int) string {
	seen := map[int]bool{}
	var out []string
	for _, p := range ps {
		if p > 0 && p < 65536 && !seen[p] {
			seen[p] = true
			out = append(out, strconv.Itoa(p))
		}
	}
	sort.Slice(out, func(i, j int) bool { a, _ := strconv.Atoi(out[i]); b, _ := strconv.Atoi(out[j]); return a < b })
	return strings.Join(out, ", ")
}

// guardRuleset is table mpvpn_in (input guard and DoT block); it is loaded in
// every mode, with or without kill switch.
func guardRuleset(tunName string, g InputGuard) string {
	return guardRulesetTS(tunName, g, TailnetFirewall{})
}

func guardRulesetTS(tunName string, g InputGuard, ts TailnetFirewall) string {
	var b strings.Builder
	b.WriteString("add table inet mpvpn_in\ndelete table inet mpvpn_in\n")
	fmt.Fprintf(&b, "table inet mpvpn_in {\n\tset local4 { type ipv4_addr; flags interval; elements = { %s } }\n", localNets)
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -5; policy accept;\n\t\tiifname \"lo\" accept\n")
	if g.AdminOnly != "" && g.AdminPort > 0 {
		fmt.Fprintf(&b, "\t\ttcp dport %d iifname != %q drop comment \"admin UI only through the management WireGuard\"\n", g.AdminPort, g.AdminOnly)
	} else if len(g.AdminIfaces) > 0 && g.AdminPort > 0 {
		fmt.Fprintf(&b, "\t\ttcp dport %d iifname != %s drop comment \"admin UI only from the admin VLANs\"\n", g.AdminPort, ifset(g.AdminIfaces))
	}
	if len(g.Isolated) > 0 {
		iso := ifset(g.Isolated)
		fmt.Fprintf(&b, "\t\tiifname %s ct state established,related accept\n", iso)
		fmt.Fprintf(&b, "\t\tiifname %s udp dport { 53, 67 } accept comment \"isolated VLAN: DNS and DHCP\"\n", iso)
		fmt.Fprintf(&b, "\t\tiifname %s tcp dport 53 accept\n", iso)
		if len(g.ProxyIsolated) > 0 && g.ProxyPort > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s tcp dport %d accept comment \"isolated VLAN: web proxy\"\n", ifset(g.ProxyIsolated), g.ProxyPort)
		}
		fmt.Fprintf(&b, "\t\tiifname %s udp sport { 137, 5353 } accept comment \"name answers to the client discovery\"\n", iso)
		fmt.Fprintf(&b, "\t\tiifname %s icmp type echo-request accept\n", iso)
		fmt.Fprintf(&b, "\t\tiifname %s drop comment \"isolated VLAN: no other host service\"\n", iso)
	}
	if g.Telegram > 0 && !g.TelegramLAN {
		fmt.Fprintf(&b, "\t\tiifname != %q tcp dport %d drop comment \"Telegram proxy: only through the road-warrior tunnel\"\n", cmp.Or(g.RoadWarrior, "none"), g.Telegram)
	}
	b.WriteString(tailnetGuard(ts))
	if rw := g.RoadWarrior; rw != "" {
		if p := g.RoadWarriorPSK; p.IsValid() {
			fmt.Fprintf(&b, "\t\tiifname != %q ip daddr %s tcp dport %d drop comment \"PSK service: only through the road-warrior tunnel\"\n", rw, p.Addr(), p.Port())
			fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s tcp dport %d accept comment \"road warrior: PSK service\"\n", rw, p.Addr(), p.Port())
		}
		if a := g.TelegramAddr; g.Telegram > 0 && a.IsValid() {
			fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s tcp dport %d accept comment \"road warrior: Telegram proxy\"\n", rw, a, g.Telegram)
		}
		fmt.Fprintf(&b, "\t\tiifname %q ct state established,related accept\n", rw)
		fmt.Fprintf(&b, "\t\tiifname %q udp dport 53 accept comment \"road warrior: DNS\"\n", rw)
		fmt.Fprintf(&b, "\t\tiifname %q tcp dport 53 accept\n", rw)
		fmt.Fprintf(&b, "\t\tiifname %q icmp type echo-request accept\n", rw)
		fmt.Fprintf(&b, "\t\tiifname %q drop comment \"road warrior: no other host service\"\n", rw)
	}
	b.WriteString("\t\tip saddr @local4 accept comment \"LAN and local\"\n\t\tct state established,related accept\n")
	if t := portSet(g.TCP); t != "" {
		fmt.Fprintf(&b, "\t\ttcp dport { %s } drop comment \"MPVPN services: LAN only\"\n", t)
	}
	if u := portSet(g.UDP); u != "" {
		fmt.Fprintf(&b, "\t\tudp dport { %s } drop comment \"MPVPN services: LAN only\"\n", u)
	}
	b.WriteString("\t}\n")
	if g.BlockDoH {
		fmt.Fprintf(&b, "\tset doh4 { type ipv4_addr; flags interval; elements = { %s } }\n", strings.Join(DoHAddrs, ", "))
	}
	if u, tc := portSet(g.InboundUDP), portSet(g.InboundTCP); u != "" || tc != "" {
		b.WriteString("\tchain premangle {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
		if u != "" {
			fmt.Fprintf(&b, "\t\tfib daddr type local udp dport { %s } meta mark set 0x%x ct mark set 0x%x comment \"own servers (WireGuard, HTTP/3): pass rp_filter in capture mode\"\n", u, PolicyMark, PolicyMark)
		}
		if tc != "" {
			fmt.Fprintf(&b, "\t\tfib daddr type local tcp dport { %s } meta mark set 0x%x ct mark set 0x%x comment \"own servers (HTTPS): pass rp_filter in capture mode\"\n", tc, PolicyMark, PolicyMark)
		}
		b.WriteString("\t}\n")
		fmt.Fprintf(&b, "\tchain outmark {\n\t\ttype route hook output priority mangle; policy accept;\n\t\tmeta mark 0 ct mark 0x%x meta mark set ct mark comment \"replies of the own servers leave over the WAN\"\n\t}\n", PolicyMark)
	}
	if g.BlockDoT || g.BlockDoH || len(g.Isolated) > 0 || g.RoadWarrior != "" {
		b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -5; policy accept;\n")
		if rw := g.RoadWarrior; rw != "" {
			if g.RoadWarriorLAN {
				fmt.Fprintf(&b, "\t\tiifname %q oifname != %q ip daddr != @local4 drop comment \"road warrior: never straight to the WAN\"\n", rw, tunName)
			} else {
				fmt.Fprintf(&b, "\t\tiifname %q oifname != %q drop comment \"road warrior: only into the tunnel\"\n", rw, tunName)
				fmt.Fprintf(&b, "\t\toifname %q iifname != %q drop comment \"road warrior: not reachable from the LAN\"\n", rw, tunName)
			}
		}
		if len(g.Isolated) > 0 {
			iso := ifset(g.Isolated)
			fmt.Fprintf(&b, "\t\tiifname %s oifname != %q drop comment \"isolated VLAN: only into the tunnel\"\n", iso, tunName)
			fmt.Fprintf(&b, "\t\toifname %s iifname != %q drop comment \"nothing else reaches an isolated VLAN\"\n", iso, tunName)
		}
		if g.BlockDoT {
			fmt.Fprintf(&b, "\t\toifname %q tcp dport 853 reject with tcp reset comment \"DNS over TLS: use MPVPN's resolver\"\n\t\toifname %q udp dport 853 reject comment \"DNS over QUIC: use MPVPN's resolver\"\n", tunName, tunName)
		}
		if g.BlockDoH {
			fmt.Fprintf(&b, "\t\toifname %q ip daddr @doh4 tcp dport 443 reject with tcp reset comment \"DNS over HTTPS: use MPVPN's resolver\"\n\t\toifname %q ip daddr @doh4 udp dport 443 reject comment \"DNS over HTTPS/3: use MPVPN's resolver\"\n", tunName, tunName)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// FirewallRuleset returns the nftables text for the given mode. It replaces
// MPVPN's tables atomically and is safe to load repeatedly.
func FirewallRuleset(tunName string, killSwitch bool) string {
	fw.mu.Lock()
	g := fw.guard
	fw.mu.Unlock()
	return firewallRuleset(tunName, killSwitch, g)
}

// FirewallRulesetTTL is like FirewallRuleset but with an explicit TTL, for
// tests that assert the TTL rule text deterministically.
func FirewallRulesetTTL(tunName string, killSwitch bool, ttl int) string {
	fw.mu.Lock()
	g := fw.guard
	fw.mu.Unlock()
	return firewallRulesetTTL(tunName, killSwitch, g, ttl)
}

// FirewallRuleset / firewallRuleset build the ruleset for a given mode; both
// read the normalise-TTL value from the shared firewall state.
func firewallRuleset(tunName string, killSwitch bool, g InputGuard) string {
	fw.mu.Lock()
	ttl, ts := fw.ttl, fw.tailnet
	fw.mu.Unlock()
	return firewallRulesetFull(tunName, killSwitch, g, ttl, ts)
}

func firewallRulesetTTL(tunName string, killSwitch bool, g InputGuard, ttl int) string {
	return firewallRulesetFull(tunName, killSwitch, g, ttl, TailnetFirewall{})
}

func firewallRulesetFull(tunName string, killSwitch bool, g InputGuard, ttl int, ts TailnetFirewall) string {
	fw.mu.Lock()
	cl := append([]string(nil), fw.clients...)
	fw.mu.Unlock()
	var b strings.Builder
	b.WriteString("# MPVPN firewall - written by mpvpn-pro, loaded at boot by mpvpn-firewall.\n")
	b.WriteString("add table inet mpvpn_ipv6\ndelete table inet mpvpn_ipv6\n")
	b.WriteString(`table inet mpvpn_ipv6 {
	chain input { type filter hook input priority -10; policy accept; meta nfproto ipv6 drop; }
	chain forward { type filter hook forward priority -10; policy accept; meta nfproto ipv6 drop; }
	chain output { type filter hook output priority -10; policy accept; meta nfproto ipv6 drop; }
}
`)
	// TTL normalisation (Netz-Fingerprint, item 3): rewrite the IPv4 TTL of
	// every outbound packet to a fixed value so hop counts and OS defaults do
	// not leak on the WAN. IPv4-only on purpose (`ip ttl`, never ip6). The
	// table is always replaced so disabling it removes the rule.
	b.WriteString("add table inet mpvpn_ttl\ndelete table inet mpvpn_ttl\n")
	if ttl > 0 {
		fmt.Fprintf(&b, `table inet mpvpn_ttl {
	chain output {
		type route hook output priority mangle; policy accept;
		meta nfproto ipv4 ip ttl set %d
	}
}
`, ttl)
	}
	b.WriteString("add table inet mpvpn\ndelete table inet mpvpn\n")
	if killSwitch {
		tsOut, tsFwd := tailnetKillSwitch(ts)
		tsFwd += clientKillSwitch(cl)
		fmt.Fprintf(&b, `table inet mpvpn {
	set local4 { type ipv4_addr; flags interval; elements = { %s } }
	chain output {
		type filter hook output priority 0; policy drop;
		oifname "lo" accept
		meta mark 0x%x accept comment "WireGuard UDP to the endpoints"
		oifname %q accept comment "into the tunnel"
		ip daddr @local4 accept comment "LAN and local traffic"
		udp sport 68 udp dport 67 accept comment "DHCP renewals"
		ct direction reply accept comment "replies to inbound connections"
%s	}
	chain forward {
		type filter hook forward priority 0; policy drop;
		oifname %q accept comment "LAN devices only into the tunnel"
		iifname %q accept
		ip saddr @local4 ip daddr @local4 accept comment "between local networks"
%s	}
}
`, localNets, PolicyMark, tunName, tsOut, tunName, tunName, tsFwd)
	}
	b.WriteString(guardRulesetTS(tunName, g, ts))
	b.WriteString(tailnetRuleset(ts, tunName))
	b.WriteString(clientRuleset(cl))
	return b.String()
}

// panicked is set by PanicLockdown and stays set until the process ends: the
// kill switch then stays closed on stop (even without tun.kill_switch), the
// uplinks are not rebuilt by a live-apply and the status reports "panic".
// Recovery is a restart of the service.
var panicked atomic.Bool

// Panicked reports whether the panic lockdown ran in this process.
func Panicked() bool { return panicked.Load() }

// MarkPanicked sets the panic state before anything is torn down, so nothing
// running in parallel (startup, live-apply) builds new tunnels meanwhile.
func MarkPanicked() { panicked.Store(true) }

// PanicLockdown forces the host into the hard-closed kill-switch state used by
// the Notfall panic button: it loads the kill-switch firewall (so only tunnel,
// WireGuard and LAN traffic may leave) and blackholes the capture policy table
// so nothing falls through to the WAN. It is best-effort layering on top of
// tearing the uplinks down in main.go; a failure to load nft is returned so the
// caller can surface it, but the uplink teardown already stopped forwarding.
func PanicLockdown(stateDir, tunName string) error {
	panicked.Store(true)
	if tunName == "" {
		tunName = "mpvpn0"
	}
	// Blackhole the VPN policy table so unmarked traffic has no exit even if
	// the TUN route is still present (ignored when capture/iproute2 is off).
	if ipbin, err := exec.LookPath("ip"); err == nil {
		table := strconv.Itoa(PolicyTable)
		_, _ = exec.Command(ipbin, "route", "replace", "blackhole", "default", "table", table, "metric", "1").CombinedOutput()
	}
	return applyFirewall(stateDir, tunName, true)
}

// applyFirewall loads the ruleset and saves it for boot. Without nft the kill
// switch cannot be enforced, so capture mode then fails closed; the IPv6 table
// alone is best effort (disable_ipv6 is the primary IPv6 block).
func applyFirewall(stateDir, tunName string, killSwitch bool) error {
	fw.mu.Lock()
	fw.applied, fw.stateDir, fw.tun, fw.kill = true, stateDir, tunName, killSwitch
	guard := fw.guard
	fw.mu.Unlock()
	defer syncOpenWrt(stateDir, guard)
	rules := FirewallRuleset(tunName, killSwitch)
	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o700); err == nil {
			if err := os.WriteFile(filepath.Join(stateDir, firewallFile), []byte(rules), 0o600); err != nil {
				slog.Warn("firewall: could not save rules for boot", "error", err)
			}
		}
	}
	nft, err := lookNft()
	if err != nil {
		if killSwitch {
			return fmt.Errorf("kill switch needs nftables (nft not found) – install it (Alpine: apk add nftables, Debian/Ubuntu: apt install nftables) or set tun.kill_switch: false")
		}
		slog.Warn("firewall: nft not found – IPv6 is blocked by sysctl only (install nftables for a second layer)")
		return nil
	}
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		if killSwitch {
			return fmt.Errorf("kill switch: nft: %s: %w", strings.TrimSpace(string(out)), err)
		}
		slog.Warn("firewall: IPv6 drop table not loaded", "error", err, "out", strings.TrimSpace(string(out)))
		return nil
	}
	if killSwitch {
		slog.Info("firewall: kill switch active – only tunnel, WireGuard and LAN traffic may leave")
	}
	return nil
}
