package uplink

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/pskservice"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type WGUplink struct {
	tunnel
	port    atomic.Int32 // UDP listen port of the WireGuard bind (moved by self-heal)
	dev     wgDevice     // wireguard-go, or amneziawg-go for AmneziaWG
	amnezia bool
	bind    interface{} // conn.Bind; an obfuscation/transport bind reports its transport
	heal    healState
	pq      *ephemeralState // nil: classic WireGuard
	psk     bool            // the conf carries a pre-shared key of its own
	pskKEM  string          // post-quantum KEM MPVPN agreed that key with (IVPN), "" = unknown origin
	box     bool            // the server is a MPVPN box
}

// hasPSK: the normalized UAPI conf sets a pre-shared key that is not zero
// (IVPN "Quantum Resistance", a PSK the provider derived with a PQ KEM).
func hasPSK(norm string) bool {
	for _, l := range strings.Split(norm, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "preshared_key="); ok && strings.Trim(v, "0") != "" {
			return true
		}
	}
	return false
}

// NewWGUplink starts a userspace WireGuard uplink (AmneziaWG when the conf
// carries AmneziaWG fields). With requirePQ it negotiates a post-quantum
// pre-shared key (Mullvad ephemeral peer) and is not used before that
// succeeded.
func NewWGUplink(name, uapiConf string, localIP netip.Addr, mtu, weight int, requirePQ bool) (*WGUplink, error) {
	norm, err := NormalizeUAPI(uapiConf)
	if err != nil {
		return nil, err
	}
	amnezia := wgquick.IsAmneziaWG(uapiConf)
	isInit := wgInit
	if amnezia {
		isInit = awgInit(norm)
	}
	var bind conn.Bind
	if cb, ok, err := transportBind(name, uapiConf, isInit); err != nil {
		return nil, err
	} else if ok {
		cb.batchInit = amnezia
		bind = cb
	} else if !amnezia || usesObfuscation(uapiConf) {
		if bind, err = bindFor(name, uapiConf); err != nil {
			return nil, err
		}
	} // else AmneziaWG on its own UDP bind

	tun, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localIP},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if err != nil {
		return nil, err
	}
	var dev wgDevice
	if amnezia {
		dev = newAWGDevice(name, tun, bind)
	} else {
		dev = device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, name+" "))
	}
	// Pin the listen port ourselves when the conf leaves it open: on kernels
	// without IPv6 (ipv6.disable=1) wireguard-go binds a random port but
	// reports 0, and obfuscation needs to know where to deliver datagrams.
	port := uapiListenPort(norm)
	autoPort := port == 0
	if port == 0 {
		if port, err = freeUDPPort(); err != nil {
			dev.Close()
			return nil, err
		}
		norm = fmt.Sprintf("listen_port=%d\n%s", port, norm)
	}
	if err := dev.IpcSet(norm); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	u := &WGUplink{dev: dev, bind: bind, amnezia: amnezia, psk: hasPSK(norm)}
	if u.psk {
		u.pskKEM = wgquick.PQKEM(uapiConf)
	}
	if amnezia {
		slog.Info("uplink: AmneziaWG (amneziawg-go)", "uplink", name)
	}
	u.box = strings.Contains(uapiConf, boxFileMarker)
	u.init(name, weight)
	u.net.Store(tnet)
	if wgquick.Is(uapiConf) {
		if f, err := wgquick.Parse(uapiConf); err == nil && len(f.DNS) > 0 {
			u.setDNS(net.JoinHostPort(f.DNS[0].String(), "53"))
		}
	}
	u.port.Store(int32(port))
	u.heal.autoPort = autoPort
	u.heal.endpoints = peerEndpoints(uapiConf)
	// Not healthy until the first probe succeeds (it runs right away): an
	// uplink that is dead at start must not receive traffic until
	// fail_threshold probes have failed.
	u.healthy.Store(false)
	var own *pskservice.Service
	if s, ok := pskservice.FromConf(uapiConf); ok && u.psk {
		own = &s
	}
	if requirePQ && own == nil && u.pskKEM != "" {
		// already post-quantum: no handshake succeeds without the PSK
	} else if requirePQ {
		u.startPQ(own)
	} else if own != nil && AutoPQ.Load() {
		u.startPQOwn(own)
	} else if AutoPQ.Load() && LooksLikeMullvad(uapiConf, localIP) {
		// automatic: the server is a Mullvad relay – negotiate the
		// post-quantum key without being asked (see pqAutoGate)
		u.startPQAuto()
	}
	return u, nil
}

// behindBox: the server is a MPVPN box (road-warrior access).
func (u *WGUplink) behindBox() bool { return u.box }

func (u *WGUplink) ListenPort() int {
	if u == nil || u.dev == nil {
		return 0
	}
	if raw, err := u.dev.IpcGet(); err == nil {
		if p := uapiListenPort(raw); p > 0 {
			return p
		}
	}
	return int(u.port.Load())
}

// LastHandshake is the time of the newest completed handshake with any peer
// (zero: none yet).
func (u *WGUplink) LastHandshake() time.Time {
	if u == nil || u.dev == nil {
		return time.Time{}
	}
	raw, err := u.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	return uapiLastHandshake(raw)
}

func uapiLastHandshake(uapi string) time.Time {
	var best time.Time
	var sec int64
	for _, line := range strings.Split(uapi, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ := strconv.ParseInt(v, 10, 64)
			if sec > 0 {
				if t := time.Unix(sec, nsec); t.After(best) {
					best = t
				}
			}
			sec = 0
		}
	}
	return best
}

// uapiListenPort returns the listen_port from a UAPI config, or 0.
func uapiListenPort(uapi string) int {
	for _, line := range strings.Split(uapi, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "listen_port="); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return 0
}

// freeUDPPort asks the kernel for a free IPv4 UDP port.
func freeUDPPort() (int, error) {
	pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return 0, err
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port, nil
}

// ObfuscationTarget points a loopback placeholder (port 51820 or empty) at the
// first userspace WireGuard listen port. An explicit target is left alone.
func ObfuscationTarget(ups []Uplink, configured string) string {
	var port int
	for _, u := range ups {
		wg, ok := u.(*WGUplink)
		if !ok {
			continue
		}
		if p := wg.ListenPort(); p > 0 {
			port = p
			wg.PinPort() // obfuscation delivers to this port: never move it
			break
		}
	}
	if port == 0 {
		return configured
	}
	host, p, err := net.SplitHostPort(configured)
	if configured == "" || err != nil || p == "51820" || p == "0" {
		if host == "" || err != nil {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return configured
}

func (u *WGUplink) Close() error {
	u.stopHealth()
	u.stopPQ()
	u.dev.Close()
	return nil
}
