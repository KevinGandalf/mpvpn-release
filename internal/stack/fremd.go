package stack

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

// Client uplinks (internal/fremd, docs/fremd-client.md): a provider's client
// runs in a network namespace that reaches the host over a veth pair
// (mpfc0, mpfc1, …; 10.231.0.0/16). On the host:
//
//   - the client's packets from the veth get MPVPN's fwmark: policy routing
//     sends them through the main table to the WAN (like WireGuard UDP), and
//     the kill switch lets them pass; NAT to the WAN address.
//   - nothing reaches a namespace from outside (only replies), and the
//     namespaces reach no service of the host.
//
// MPVPN's own traffic inside a namespace never uses the veth: the
// namespace's own firewall drops it there (fremd.Namespace.Ruleset).

// clientSubnet is fremd.Subnet (stack does not import fremd).
const clientSubnet = "10.231.0.0/16"

// SetClients sets the host veths of the running client uplinks and reloads
// the firewall. Without MPVPN's main firewall (no capture mode) only the
// client tables are loaded. IPv4 forwarding is switched on when needed.
func SetClients(ifaces []string, stateDir string) error {
	fw.mu.Lock()
	fw.clients = append([]string(nil), ifaces...)
	applied, sd, tun, kill := fw.applied, fw.stateDir, fw.tun, fw.kill
	fw.mu.Unlock()
	if len(ifaces) > 0 {
		enableForwarding(stateDir)
	}
	if applied {
		return applyFirewall(sd, tun, kill)
	}
	nft, err := lookNft()
	if err != nil {
		if len(ifaces) == 0 {
			return nil
		}
		return fmt.Errorf("client uplinks need nftables (nft not found) – install it (Alpine: apk add nftables)")
	}
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(clientRuleset(ifaces))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("client uplinks: nft: %s: %w", strings.TrimSpace(string(out)), err)
	}
	slog.Debug("firewall: client uplink tables loaded", "interfaces", strings.Join(ifaces, ","))
	return nil
}

// clientRuleset is table inet mpvpn_fc (mark, guards) and ip mpvpn_fc_nat;
// both are always replaced, so no client uplink removes them. After a panic
// lockdown they stay empty: the clients then have no way out.
func clientRuleset(ifaces []string) string {
	var b strings.Builder
	b.WriteString("add table inet mpvpn_fc\ndelete table inet mpvpn_fc\n")
	b.WriteString("add table ip mpvpn_fc_nat\ndelete table ip mpvpn_fc_nat\n")
	if len(ifaces) == 0 || panicked.Load() {
		return b.String()
	}
	set := ifset(ifaces)
	fmt.Fprintf(&b, `table inet mpvpn_fc {
	chain premangle {
		type filter hook prerouting priority mangle; policy accept;
		iifname %s meta mark set 0x%x ct mark set 0x%x comment "provider clients: straight to the WAN"
	}
	chain input {
		type filter hook input priority -6; policy accept;
		iifname %s ct state established,related accept
		iifname %s counter drop comment "client namespaces reach no service of the box"
	}
	chain forward {
		type filter hook forward priority -6; policy accept;
		oifname %s ct direction original counter drop comment "nothing into a client namespace from outside"
		iifname %s ip daddr %s counter drop comment "no client namespace into another"
	}
}
table ip mpvpn_fc_nat {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %s oifname != %s masquerade comment "provider clients: WAN address"
	}
}
`, set, PolicyMark, PolicyMark, set, set, set, set, clientSubnet, clientSubnet, set)
	return b.String()
}

// clientKillSwitch: extra kill-switch forward rules for the client
// namespaces (their own, marked traffic to their servers and the replies).
func clientKillSwitch(ifaces []string) string {
	if len(ifaces) == 0 || panicked.Load() {
		return ""
	}
	set := ifset(ifaces)
	return fmt.Sprintf("\t\tiifname %s meta mark 0x%x accept comment \"provider clients to their servers\"\n\t\toifname %s ct direction reply accept comment \"replies to the provider clients\"\n", set, PolicyMark, set)
}
