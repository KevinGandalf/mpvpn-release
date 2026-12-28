package stack

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/KevinGandalf/mpvpn-Full/internal/hostcfg"
)

// openwrtPortsFile lists the ports that answer the internet, for
// mpvpn-openwrt: OpenWrt's own firewall drops everything from the WAN that no
// rule allows, whatever MPVPN's tables say.
const openwrtPortsFile = "openwrt-ports"

var openwrtMu sync.Mutex

// Hooks for tests.
var (
	isOpenWrt   = hostcfg.IsOpenWrt
	openwrtSync = func() ([]byte, error) { return exec.Command("/usr/sbin/mpvpn-openwrt", "sync").CombinedOutput() }
)

func openwrtPorts(g InputGuard) string {
	var b strings.Builder
	for _, l := range []struct {
		proto string
		ports []int
	}{{"udp", g.InboundUDP}, {"tcp", g.InboundTCP}} {
		for _, p := range l.ports {
			if p > 0 {
				fmt.Fprintf(&b, "%s %d\n", l.proto, p)
			}
		}
	}
	return b.String()
}

// syncOpenWrt hands changed inbound ports to the OpenWrt firewall.
func syncOpenWrt(stateDir string, g InputGuard) {
	if stateDir == "" || !isOpenWrt() {
		return
	}
	openwrtMu.Lock()
	defer openwrtMu.Unlock()
	path, want := filepath.Join(stateDir, openwrtPortsFile), openwrtPorts(g)
	if have, _ := os.ReadFile(path); string(have) == want {
		return
	}
	if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
		slog.Warn("openwrt: inbound ports not saved", "error", err)
		return
	}
	if out, err := openwrtSync(); err != nil {
		slog.Warn("openwrt: firewall not updated", "error", err, "out", strings.TrimSpace(string(out)))
	}
}
