package stack

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirewallRuleset(t *testing.T) {
	ks := FirewallRuleset("mpvpn0", true)
	for _, want := range []string{
		"table inet mpvpn_ipv6", "meta nfproto ipv6 drop",
		"chain output", "policy drop", `oifname "mpvpn0" accept`, "meta mark 0x6d7076 accept",
		"chain forward", "192.168.0.0/16",
	} {
		if !strings.Contains(ks, want) {
			t.Errorf("kill switch ruleset lacks %q", want)
		}
	}
	plain := FirewallRuleset("mpvpn0", false)
	if strings.Contains(plain, "policy drop") || !strings.Contains(plain, "meta nfproto ipv6 drop") {
		t.Fatal("without kill switch: IPv6 drop only, no drop policy")
	}
	// Reloading must replace MPVPN's tables, never flush other rulesets.
	if strings.Contains(ks, "flush ruleset") || !strings.Contains(plain, "delete table inet mpvpn\n") {
		t.Fatal("ruleset must be self-contained and remove a stale kill switch")
	}
}

// Without nft the kill switch cannot be enforced: capture must not start.
func TestKillSwitchFailsClosedWithoutNft(t *testing.T) {
	old := lookNft
	lookNft = func() (string, error) { return "", errors.New("not found") }
	defer func() { lookNft = old }()
	dir := t.TempDir()
	if err := applyFirewall(dir, "mpvpn0", true); err == nil {
		t.Fatal("kill switch without nft must fail")
	}
	if err := applyFirewall(dir, "mpvpn0", false); err != nil {
		t.Fatalf("IPv6-only firewall without nft is best effort: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, firewallFile))
	if !strings.Contains(string(b), "mpvpn_ipv6") {
		t.Fatal("boot file not written")
	}
}

// Replies of direct (WAN) TCP need their mark back too, not only WireGuard
// UDP: otherwise strict rp_filter drops them and direct connections time out.
func TestReplyMarkCoversAllProtocols(t *testing.T) {
	r := MarkRuleset(true)
	if strings.Contains(r, "l4proto udp") || !strings.Contains(r, "ct mark 0x6d7076 meta mark set ct mark") || !strings.Contains(r, "meta mark 0x6d7076 ct mark set meta mark") {
		t.Fatalf("ruleset:\n%s", r)
	}
}

func TestTTLNormalisation(t *testing.T) {
	on := FirewallRulesetTTL("mpvpn0", false, 64)
	for _, want := range []string{
		"table inet mpvpn_ttl",
		"type route hook output priority mangle",
		"meta nfproto ipv4 ip ttl set 64",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("TTL ruleset lacks %q:\n%s", want, on)
		}
	}
	// IPv4-only: never an ip6/hoplimit rule.
	if strings.Contains(on, "ip6 ") || strings.Contains(on, "hoplimit") {
		t.Fatalf("TTL rule must be IPv4-only:\n%s", on)
	}
	// Off: the table is still declared+deleted (so a stale rule is removed)
	// but carries no ttl-set rule.
	off := FirewallRulesetTTL("mpvpn0", false, 0)
	if !strings.Contains(off, "delete table inet mpvpn_ttl") {
		t.Fatalf("disabled TTL must still remove a stale table:\n%s", off)
	}
	if strings.Contains(off, "ip ttl set") {
		t.Fatalf("disabled TTL must not emit a ttl-set rule:\n%s", off)
	}
}

func TestInputGuard(t *testing.T) {
	r := firewallRuleset("mpvpn0", true, InputGuard{TCP: []int{8443, 22, 53, 8443, 0}, UDP: []int{53}, BlockDoT: true})
	for _, want := range []string{"table inet mpvpn_in", "ip saddr @local4 accept", "ct state established,related accept",
		"tcp dport { 22, 53, 8443 } drop", "udp dport { 53 } drop", `oifname "mpvpn0" tcp dport 853 reject with tcp reset`} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	// local networks are accepted before any drop
	if strings.Index(r, "ip saddr @local4 accept comment \"LAN and local\"") > strings.Index(r, "tcp dport { 22") {
		t.Error("LAN accept must come before the drops")
	}
	if strings.Contains(firewallRuleset("mpvpn0", false, InputGuard{}), "dport {") {
		t.Error("no ports, no drops")
	}
}

func TestGuardBlocksDoH(t *testing.T) {
	r := guardRuleset("mpvpn0", InputGuard{BlockDoH: true})
	for _, want := range []string{"set doh4", "1.1.1.1", "8.8.8.8", "9.9.9.9", `oifname "mpvpn0" ip daddr @doh4 tcp dport 443 reject with tcp reset`, `ip daddr @doh4 udp dport 443 reject`} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, r)
		}
	}
	if strings.Contains(guardRuleset("mpvpn0", InputGuard{}), "doh4") {
		t.Fatal("DoH rules without BlockDoH")
	}
}

func TestGuardAdminOnly(t *testing.T) {
	r := guardRuleset("mpvpn0", InputGuard{TCP: []int{8443}, AdminOnly: "mpvpn-mgmt", AdminPort: 8443})
	lock := strings.Index(r, `tcp dport 8443 iifname != "mpvpn-mgmt" drop`)
	lan := strings.Index(r, "ip saddr @local4 accept")
	if lock < 0 || lan < 0 || lock > lan {
		t.Fatalf("admin lock missing or after the LAN accept:\n%s", r)
	}
	if strings.Contains(guardRuleset("mpvpn0", InputGuard{TCP: []int{8443}}), "management") {
		t.Fatal("lock without AdminOnly")
	}
}

func TestGuardVLANs(t *testing.T) {
	g := InputGuard{TCP: []int{8443, 22}, UDP: []int{53}, AdminPort: 8443, AdminIfaces: []string{"eth0.20", "mpvpn-mgmt"}, Isolated: []string{"eth0.30"}}
	r := guardRuleset("mpvpn0", g)
	for _, want := range []string{
		`tcp dport 8443 iifname != { "eth0.20", "mpvpn-mgmt" } drop`,
		`iifname { "eth0.30" } udp dport { 53, 67 } accept`,
		`iifname { "eth0.30" } drop`,
		`iifname { "eth0.30" } oifname != "mpvpn0" drop`,
		`oifname { "eth0.30" } iifname != "mpvpn0" drop`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, r)
		}
	}
	// the admin rule comes before "LAN accepted"
	if strings.Index(r, "admin VLANs") > strings.Index(r, "LAN and local") {
		t.Fatal("admin VLAN rule after the LAN accept")
	}
	// the management-WireGuard lock wins over the admin VLANs
	g.AdminOnly = "mpvpn-mgmt"
	if r := guardRuleset("mpvpn0", g); strings.Contains(r, "admin VLANs") || !strings.Contains(r, `iifname != "mpvpn-mgmt"`) {
		t.Fatal("AdminOnly must win")
	}
	if nft, err := exec.LookPath("nft"); err == nil && os.Geteuid() == 0 {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(FirewallRulesetTTL("mpvpn0", true, 64) + guardRuleset("mpvpn0", InputGuard{TCP: []int{8443}, AdminPort: 8443, AdminIfaces: []string{"eth0.20"}, Isolated: []string{"eth0.30", "eth0.31"}, BlockDoT: true}))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -c: %v\n%s", err, out)
		}
	}
}

func TestGuardRoadWarrior(t *testing.T) {
	g := InputGuard{TCP: []int{8443, 22}, UDP: []int{53}, AdminPort: 8443, RoadWarrior: "mpvpn-rw", InboundUDP: []int{51831, 51830, 443}, InboundTCP: []int{443},
		RoadWarriorPSK: netip.MustParseAddrPort("10.255.78.1:51831")}
	r := guardRuleset("mpvpn0", g)
	for _, want := range []string{
		`iifname != "mpvpn-rw" ip daddr 10.255.78.1 tcp dport 51831 drop`,
		`iifname "mpvpn-rw" ip daddr 10.255.78.1 tcp dport 51831 accept`,
		`iifname "mpvpn-rw" udp dport 53 accept`,
		`iifname "mpvpn-rw" drop`,
		`iifname "mpvpn-rw" oifname != "mpvpn0" drop`,
		`oifname "mpvpn-rw" iifname != "mpvpn0" drop`,
		`fib daddr type local udp dport { 443, 51830, 51831 } meta mark set 0x6d7076`,
		`fib daddr type local tcp dport { 443 } meta mark set 0x6d7076`,
		`meta mark 0 ct mark 0x6d7076 meta mark set ct mark`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, r)
		}
	}
	// the road-warrior drop comes before "LAN accepted" (10.255.78.0/24 is local)
	if strings.Index(r, `iifname "mpvpn-rw" drop`) > strings.Index(r, "LAN and local") {
		t.Fatal("road-warrior rule after the LAN accept")
	}
	g.RoadWarriorLAN = true
	r = guardRuleset("mpvpn0", g)
	if !strings.Contains(r, `iifname "mpvpn-rw" oifname != "mpvpn0" ip daddr != @local4 drop`) || strings.Contains(r, `oifname "mpvpn-rw" iifname`) {
		t.Fatalf("LAN access:\n%s", r)
	}
	if strings.Contains(guardRuleset("mpvpn0", InputGuard{TCP: []int{8443}}), "road warrior") {
		t.Fatal("road-warrior rules without RoadWarrior")
	}
	if nft, err := exec.LookPath("nft"); err == nil && os.Geteuid() == 0 {
		for _, lan := range []bool{false, true} {
			g.RoadWarriorLAN = lan
			cmd := exec.Command(nft, "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(FirewallRulesetTTL("mpvpn0", true, 64) + guardRuleset("mpvpn0", g))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft -c: %v\n%s", err, out)
			}
		}
	}
}

func TestProxyGuard(t *testing.T) {
	g := InputGuard{TCP: []int{3128}, Isolated: []string{"eth0.10", "eth0.30"}, ProxyPort: 3128, ProxyIsolated: []string{"eth0.10"}}
	r := guardRuleset("mpvpn0", g)
	open := strings.Index(r, `iifname { "eth0.10" } tcp dport 3128 accept`)
	drop := strings.Index(r, `drop comment "isolated VLAN: no other host service"`)
	if open < 0 || drop < open || !strings.Contains(r, `tcp dport { 3128 } drop comment "MPVPN services: LAN only"`) {
		t.Errorf("proxy rules:\n%s", r)
	}
	if !IsDoHAddr(netip.MustParseAddr("1.1.1.1")) || !IsDoHAddr(netip.MustParseAddr("194.242.2.7")) || IsDoHAddr(netip.MustParseAddr("203.0.113.1")) {
		t.Error("IsDoHAddr")
	}
}
