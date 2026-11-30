package stack

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Reverse-path filtering vs. capture mode
//
// In capture mode every unmarked lookup goes to the tunnel table. When a
// WireGuard reply arrives on the WAN interface, a strict rp_filter (Alpine's
// default, net.ipv4.conf.all.rp_filter=1) checks the source against the
// routes: without a mark that lookup also lands in the tunnel table, points
// at mpvpn0 instead of the WAN interface and the reply is dropped. The tunnel
// handshakes, but no packet ever comes back in: every uplink goes DOWN right
// after capture is switched on.
//
// The fix is the one wg-quick uses: outgoing WireGuard UDP – and the TCP/UDP of
// the "direct" (WAN) target, marked the same way – stores its mark in conntrack, replies get it restored in
// prerouting, and src_valid_mark=1 lets rp_filter use that mark – so the
// reverse lookup hits the "fwmark -> main" rule and passes. rp_filter stays
// strict for everything else.

const markTable = "mpvpn_mark"

// MarkRuleset is the nftables text that carries the WireGuard fwmark over to
// reply packets. With on=false it only removes the table.
func MarkRuleset(on bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", markTable, markTable)
	if on {
		fmt.Fprintf(&b, `table inet %s {
	chain premangle {
		type filter hook prerouting priority mangle; policy accept;
		ct mark 0x%x meta mark set ct mark comment "restore the mark on replies (rp_filter): WireGuard UDP and direct (WAN) traffic"
	}
	chain postmangle {
		type filter hook postrouting priority mangle; policy accept;
		meta mark 0x%x ct mark set meta mark comment "remember the mark of WireGuard and direct connections"
	}
}
`, markTable, PolicyMark, PolicyMark)
	}
	return b.String()
}

// PrepareCapture loads the reply-mark rules early (before the uplinks resolve
// and handshake), for the case that capture rules from a previous run are
// still in place.
func PrepareCapture() { applyReplyMark(true) }

// applyReplyMark makes WireGuard replies pass a strict rp_filter in capture
// mode (see above). Without nft it falls back to loose rp_filter, which also
// works but weakens spoofing protection on the host.
func applyReplyMark(on bool) {
	if on {
		writeSysctl(filepath.Join(procSysNet, "ipv4", "conf", "all", "src_valid_mark"), "1")
	}
	nft, err := lookNft()
	if err != nil {
		if on {
			slog.Warn("capture: nft not found – setting rp_filter to loose so WireGuard replies are not dropped (install nftables to keep it strict)")
			for _, ifc := range []string{"all", "default"} {
				writeSysctl(filepath.Join(procSysNet, "ipv4", "conf", ifc, "rp_filter"), "2")
			}
		}
		return
	}
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(MarkRuleset(on))
	if out, err := cmd.CombinedOutput(); err != nil && on {
		slog.Warn("capture: reply-mark rules not loaded – WireGuard replies may be dropped by rp_filter",
			"error", err, "out", strings.TrimSpace(string(out)))
	}
}

func writeSysctl(path, val string) {
	if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) == val {
		return
	}
	if err := os.WriteFile(path, []byte(val+"\n"), 0o644); err != nil && !os.IsNotExist(err) {
		slog.Warn("sysctl write failed", "path", path, "error", err)
	}
}
