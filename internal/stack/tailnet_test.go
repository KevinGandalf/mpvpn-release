package stack

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTailnetRulesetOff(t *testing.T) {
	r := firewallRulesetFull("mpvpn0", true, InputGuard{}, 0, TailnetFirewall{})
	// tables are always replaced (turning it off removes them) but stay empty
	if !strings.Contains(r, "delete table inet mpvpn_ts\n") || strings.Contains(r, "table inet mpvpn_ts {") || strings.Contains(r, "tailscale0") {
		t.Fatal(r)
	}
}

func TestTailnetRulesetUplink(t *testing.T) {
	r := firewallRulesetFull("mpvpn0", true, InputGuard{}, 0, TailnetFirewall{UplinkUID: 105, UplinkPorts: []int{41700, 41701},
		UplinkAllow: []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.10")}, UplinkDNS: []netip.Addr{netip.MustParseAddr("192.168.1.1")}})
	for _, want := range []string{
		"meta skuid 105 udp sport { 41700, 41701 } meta mark set 0x6d7076",
		"set allow4 { type ipv4_addr; elements = { 203.0.113.10 } }",
		"meta skuid 105 ip daddr @allow4 meta mark set 0x6d7076",
		`meta skuid 105 oifname "lo" accept`,
		"meta skuid 105 ip daddr @dns4 th dport 53 accept",
		"meta skuid 105 counter drop",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q", want)
		}
	}
	// the drop is the last word for this user
	if strings.Index(r, "meta skuid 105 counter drop") < strings.Index(r, "meta skuid 105 meta mark 0x6d7076 accept") {
		t.Error("drop before the accept of the marked packets")
	}
	if strings.Contains(r, "tailscale0") || strings.Contains(r, "masquerade") {
		t.Fatal("exit node rules without exit node:\n" + r)
	}
	// before the first uplink registered its port: the user may send nothing
	bare := firewallRulesetFull("mpvpn0", false, InputGuard{}, 0, TailnetFirewall{UplinkUID: 105})
	if strings.Contains(bare, "meta mark set") || !strings.Contains(bare, "meta skuid 105 counter drop") {
		t.Fatal(bare)
	}
}

func TestTailnetRulesetExitNode(t *testing.T) {
	r := firewallRulesetFull("mpvpn0", true, InputGuard{TCP: []int{8443, 22}, AdminPort: 8443}, 0,
		TailnetFirewall{ExitIface: "tailscale0", SNAT: true, AdminPorts: []int{8443, 22}})
	for _, want := range []string{
		"meta mark & 0xff0000 == 0x80000 meta mark set 0x6d7076",
		`oifname "tailscale0" accept comment "into the tailnet"`,
		`iifname "tailscale0" ip daddr @local4 accept`,
		`oifname "tailscale0" ct state established,related accept`,
		`iifname "tailscale0" oifname != { "tailscale0", "mpvpn0" } ip daddr @local4 masquerade`,
		`iifname "tailscale0" tcp dport { 22, 8443 } accept`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q", want)
		}
	}
	// forwarded tailnet traffic to the internet only into the tunnel: no
	// rule lets tailscale0 out to anything but the LAN or mpvpn0
	if strings.Contains(r, `iifname "tailscale0" accept`) {
		t.Error("tailscale0 forwarded unrestricted")
	}
	// the admin accept must come before the "LAN only" drop
	if strings.Index(r, `iifname "tailscale0" tcp dport`) > strings.Index(r, "MPVPN services: LAN only") {
		t.Error("tailnet admin access after the drop")
	}
	noSNAT := firewallRulesetFull("mpvpn0", false, InputGuard{}, 0, TailnetFirewall{ExitIface: "tailscale0"})
	if strings.Contains(noSNAT, "masquerade") || strings.Contains(noSNAT, "tcp dport { 22") {
		t.Error(noSNAT)
	}
}

func TestTailnetRulesetPanic(t *testing.T) {
	panicked.Store(true)
	defer panicked.Store(false)
	r := firewallRulesetFull("mpvpn0", true, InputGuard{}, 0, TailnetFirewall{UplinkUID: 105, ExitIface: "tailscale0", SNAT: true})
	if strings.Contains(r, "skuid") || strings.Contains(r, "0x80000") || strings.Contains(r, `oifname "tailscale0" accept`) {
		t.Fatal("tailnet rules survive the panic lockdown:\n" + r)
	}
}
