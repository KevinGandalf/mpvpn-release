package uplink

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

// Self-healing of a tunnel that stopped answering
//
// Seen on the test VM: after many restarts one provider stopped answering
// handshakes from the uplink's UDP source port, while the same key from a
// fresh port was answered at once (a stale NAT mapping in the home router or
// a per-flow block at the provider). A restart "fixed" it only because it
// picked new random ports. A dead hostname endpoint (the provider moved the
// server) has the same symptom.
//
// So when an uplink has been down for failThreshold probes, it is moved to a
// new random listen port and its hostname endpoints are resolved again. That
// repeats at most every healInterval while it stays down. Ports set in the
// conf (listen_port) and the port obfuscation forwards to are never moved.

// healInterval is the minimum time between two self-heal attempts.
var healInterval = 30 * time.Second

type peerEndpoint struct {
	pubHex   string // peer public key as UAPI hex
	endpoint string // as configured (hostname or IP, with port)
}

type healState struct {
	autoPort  bool // listen port was chosen by MPVPN, may be moved
	pinned    atomic.Bool
	last      atomic.Int64 // unix nanos of the last attempt
	heals     atomic.Int32
	endpoints []peerEndpoint
}

// PinPort keeps the uplink on its current listen port for good (obfuscation
// delivers datagrams to it).
func (u *WGUplink) PinPort() { u.heal.pinned.Store(true) }

// Heals reports how often the uplink was self-healed.
func (u *WGUplink) Heals() int { return int(u.heal.heals.Load()) }

// peerEndpoints lists the peers' configured endpoints (before resolution).
func peerEndpoints(conf string) []peerEndpoint {
	conf = strings.ReplaceAll(strings.ReplaceAll(conf, "\r\n", "\n"), `\n`, "\n")
	if wgquick.Is(conf) {
		f, err := wgquick.Parse(conf)
		if err != nil {
			return nil
		}
		conf = f.UAPI
	}
	var out []peerEndpoint
	var pub string
	for _, line := range strings.Split(conf, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "public_key":
			if h, err := keyToHex(strings.TrimSpace(v)); err == nil {
				pub = h
			}
		case "endpoint":
			if pub != "" {
				out = append(out, peerEndpoint{pubHex: pub, endpoint: strings.TrimSpace(v)})
			}
		}
	}
	return out
}

// maybeHeal runs a self-heal when the uplink is down and the last attempt is
// long enough ago. Called from the health loop after a failed probe.
func (u *WGUplink) maybeHeal(failThreshold int) {
	if u.dev == nil || u.healthy.Load() || int(u.fails.Load()) < failThreshold {
		return
	}
	now := time.Now()
	if last := u.heal.last.Load(); last != 0 && now.Sub(time.Unix(0, last)) < healInterval {
		return
	}
	u.heal.last.Store(now.UnixNano())
	u.pqReset()
	if err := u.selfHeal(); err != nil {
		slog.Warn("uplink self-heal failed", "uplink", u.name, "error", err)
	}
}

func (u *WGUplink) selfHeal() error {
	return selfHealDev(u.name, u.dev, &u.heal, &u.port, u.ListenPort())
}

// ipcDevice is a userspace WireGuard device (wireguard-go or amneziawg-go).
type ipcDevice interface {
	IpcGet() (string, error)
	IpcSet(string) error
}

// selfHealDev moves the device to a new source port (when MPVPN chose it)
// and resolves hostname endpoints again.
func selfHealDev(name string, dev ipcDevice, hs *healState, port *atomic.Int32, cur int) error {
	var b strings.Builder
	moved := ""
	if hs.autoPort && !hs.pinned.Load() {
		p, err := freeUDPPort()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "listen_port=%d\n", p)
		moved = fmt.Sprintf("%d->%d", cur, p)
		port.Store(int32(p))
	}
	reresolved := 0
	for _, pe := range hs.endpoints {
		host, _, err := splitEndpoint(pe.endpoint)
		if err != nil {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue // literal IP: nothing to resolve
		}
		ep, err := resolveEndpoint(pe.endpoint)
		if err != nil {
			slog.Warn("uplink self-heal: endpoint still does not resolve", "uplink", name, "endpoint", pe.endpoint, "error", err)
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\nupdate_only=true\nendpoint=%s\n", pe.pubHex, ep)
		reresolved++
	}
	if b.Len() == 0 {
		return nil // fixed port and IP endpoints: nothing we can change
	}
	if err := dev.IpcSet(b.String()); err != nil {
		return err
	}
	hs.heals.Add(1)
	slog.Warn("uplink down – self-heal: new source port / endpoints re-resolved",
		"uplink", name, "port", moved, "endpoints_reresolved", reresolved)
	return nil
}
