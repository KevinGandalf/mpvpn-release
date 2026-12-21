package stack

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// TailnetFirewall is the firewall part of the Tailscale integration
// (internal/tailnet, docs/tailscale.md). Zero value: nothing is added.
//
//   - UplinkUID: the user the tailscaled of the Tailscale uplinks runs as.
//     Only its own traffic may leave, with MPVPN's fwmark straight to the WAN
//     like the WireGuard packets of the other uplinks: UDP from its WireGuard
//     ports (UplinkPorts: peers, disco, STUN) and connections to the
//     coordination server and the DERP relays (UplinkAllow); DNS to the
//     resolvers of resolv.conf (UplinkDNS) unmarked. Everything else of this
//     user is dropped: when the exit node fails, userspace tailscaled dials
//     destinations outside the tailnet from the host – that must not leave.
//   - ExitIface (tailscale0): the box is exit node / subnet router. tailscaled
//     marks its own sockets 0x80000/0xff0000; they get MPVPN's fwmark too
//     (WAN, and replies pass rp_filter). Traffic of the tailnet devices is
//     forwarded from tailscale0 and follows the capture rules into the
//     tunnel; with the kill switch it may additionally reach the LAN
//     (subnet routes), nothing else.
//   - SNAT: tailnet traffic into the LAN leaves with the box's LAN address.
//   - AdminPorts: admin UI and SSH also answer the tailnet.
type TailnetFirewall struct {
	UplinkUID   uint32
	UplinkPorts []int
	UplinkAllow []netip.Addr
	UplinkDNS   []netip.Addr
	ExitIface   string
	SNAT        bool
	AdminPorts  []int
}

// SetTailnet changes the Tailscale rules and reloads the firewall when it is
// loaded already.
func SetTailnet(t TailnetFirewall) error {
	fw.mu.Lock()
	fw.tailnet = t
	applied, sd, tun, kill := fw.applied, fw.stateDir, fw.tun, fw.kill
	fw.mu.Unlock()
	if !applied {
		return nil
	}
	return applyFirewall(sd, tun, kill)
}

// tailscaleMark is the fwmark tailscaled puts on its own sockets.
const tailscaleMark, tailscaleMask = 0x80000, 0xff0000

// tailnetRuleset is table inet mpvpn_ts (marks) and ip mpvpn_ts_nat (SNAT
// into the LAN); both are always replaced, so turning the feature off
// removes them. After a panic lockdown it stays empty: tailscaled's traffic
// then falls into the blackholed tunnel table like everything else.
func tailnetRuleset(t TailnetFirewall, tunName string) string {
	var b strings.Builder
	b.WriteString("add table inet mpvpn_ts\ndelete table inet mpvpn_ts\n")
	b.WriteString("add table ip mpvpn_ts_nat\ndelete table ip mpvpn_ts_nat\n")
	if panicked.Load() || (t.UplinkUID == 0 && t.ExitIface == "") {
		return b.String()
	}
	b.WriteString("table inet mpvpn_ts {\n")
	allow, dns := addrSet(t.UplinkAllow), addrSet(t.UplinkDNS)
	if t.UplinkUID != 0 && allow != "" {
		fmt.Fprintf(&b, "\tset allow4 { type ipv4_addr; elements = { %s } }\n", allow)
	}
	if t.UplinkUID != 0 && dns != "" {
		fmt.Fprintf(&b, "\tset dns4 { type ipv4_addr; elements = { %s } }\n", dns)
	}
	b.WriteString("\tchain output {\n\t\ttype route hook output priority mangle; policy accept;\n")
	if t.UplinkUID != 0 {
		if p := portSet(t.UplinkPorts); p != "" {
			fmt.Fprintf(&b, "\t\tmeta skuid %d udp sport { %s } meta mark set 0x%x comment \"tailscaled of the uplinks: WireGuard, disco, STUN straight to the WAN\"\n", t.UplinkUID, p, PolicyMark)
		}
		if allow != "" {
			fmt.Fprintf(&b, "\t\tmeta skuid %d ip daddr @allow4 meta mark set 0x%x comment \"tailscaled of the uplinks: coordination server and DERP\"\n", t.UplinkUID, PolicyMark)
		}
	}
	if t.ExitIface != "" {
		fmt.Fprintf(&b, "\t\tmeta mark & 0x%x == 0x%x meta mark set 0x%x comment \"tailscaled (exit node): straight to the WAN\"\n", tailscaleMask, tailscaleMark, PolicyMark)
	}
	b.WriteString("\t}\n")
	if t.UplinkUID != 0 {
		fmt.Fprintf(&b, "\tchain guard {\n\t\ttype filter hook output priority -1; policy accept;\n")
		fmt.Fprintf(&b, "\t\tmeta skuid %d oifname \"lo\" accept comment \"SOCKS5 server for MPVPN\"\n", t.UplinkUID)
		fmt.Fprintf(&b, "\t\tmeta skuid %d meta mark 0x%x accept\n", t.UplinkUID, PolicyMark)
		if dns != "" {
			fmt.Fprintf(&b, "\t\tmeta skuid %d ip daddr @dns4 th dport 53 accept comment \"name lookups of tailscaled\"\n", t.UplinkUID)
		}
		fmt.Fprintf(&b, "\t\tmeta skuid %d counter drop comment \"tailscaled of the uplinks: nothing else (no direct dial when the exit node fails)\"\n\t}\n", t.UplinkUID)
	}
	b.WriteString("}\n")
	if t.ExitIface != "" && t.SNAT {
		fmt.Fprintf(&b, `table ip mpvpn_ts_nat {
	set local4 { type ipv4_addr; flags interval; elements = { %s } }
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname %q oifname != { %q, %q } ip daddr @local4 masquerade comment "tailnet into the LAN: box address"
	}
}
`, localNets, t.ExitIface, t.ExitIface, tunName)
	}
	return b.String()
}

// tailnetKillSwitch: extra kill-switch rules (output, forward) for the exit
// node interface.
func tailnetKillSwitch(t TailnetFirewall) (output, forward string) {
	if t.ExitIface == "" || panicked.Load() {
		return "", ""
	}
	output = fmt.Sprintf("\t\toifname %q accept comment \"into the tailnet\"\n", t.ExitIface)
	forward = fmt.Sprintf("\t\tiifname %q ip daddr @local4 accept comment \"tailnet into the LAN (subnet router)\"\n\t\toifname %q ct state established,related accept comment \"replies into the tailnet\"\n", t.ExitIface, t.ExitIface)
	return output, forward
}

// tailnetGuard: admin UI and SSH from the tailnet (input guard).
func tailnetGuard(t TailnetFirewall) string {
	if t.ExitIface == "" || len(t.AdminPorts) == 0 {
		return ""
	}
	return fmt.Sprintf("\t\tiifname %q tcp dport { %s } accept comment \"admin UI and SSH from the tailnet\"\n", t.ExitIface, portSet(t.AdminPorts))
}

// addrSet is an nftables element list of IPv4 addresses ("" = none).
func addrSet(as []netip.Addr) string {
	seen := map[netip.Addr]bool{}
	var out []string
	for _, a := range as {
		if a.Is4() && !seen[a] {
			seen[a] = true
			out = append(out, a.String())
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
