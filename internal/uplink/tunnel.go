package uplink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// tunnel is what every uplink type shares: name, weight, counters, health
// state and the userspace network stack (gVisor) its connections go through.
// WireGuard and OpenVPN uplinks embed it and differ only in how packets of
// that stack reach the provider.
type tunnel struct {
	name    string
	weight  atomic.Int64
	metrics *metrics.Counter
	net     atomic.Pointer[netstack.Net]

	healthy atomic.Bool
	probed  atomic.Bool // a probe has succeeded at least once
	rttEWMA atomic.Int64
	fails   atomic.Int32

	healthMu   sync.Mutex
	healthStop chan struct{}
	kick       chan struct{}          // buffered(1): run the next health probe now
	suspect    atomic.Bool            // a connect failed; cleared by the next good probe
	dns        atomic.Pointer[string] // provider resolver reached through this tunnel ("ip:53")
}

func (t *tunnel) init(name string, weight int) {
	t.name, t.metrics, t.kick = name, &metrics.Counter{}, make(chan struct{}, 1)
	t.weight.Store(int64(weight))
}

// errNoStack: the tunnel has no network stack yet (OpenVPN before its first
// handshake, which assigns the address).
var errNoStack = errors.New("tunnel not connected yet")

func (t *tunnel) stack() (*netstack.Net, error) {
	if n := t.net.Load(); n != nil {
		return n, nil
	}
	return nil, errNoStack
}

// Checked is an uplink the health loop can probe and heal.
type Checked interface {
	Uplink
	tun() *tunnel
	maybeHeal(failThreshold int)
}

func (t *tunnel) tun() *tunnel { return t }

// DNSServer is the provider's resolver, reached through this tunnel ("" = none).
func (t *tunnel) DNSServer() string {
	if s := t.dns.Load(); s != nil {
		return *s
	}
	return ""
}

func (t *tunnel) setDNS(s string) { t.dns.Store(&s) }

// Kick marks the uplink suspect (new flows prefer other uplinks) and asks the
// health loop to probe right away. A connect that timed out through this
// tunnel is a strong hint it died; if the probe succeeds (the destination was
// the problem) the uplink is back within one RTT. Never blocks; repeated
// kicks coalesce.
func (t *tunnel) Kick() {
	t.suspect.Store(true)
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

// SetWeight changes the balancing weight live, without rebuilding the tunnel.
func (t *tunnel) SetWeight(w int) { t.weight.Store(int64(w)) }

func (t *tunnel) Name() string              { return t.name }
func (t *tunnel) Weight() int               { return int(t.weight.Load()) }
func (t *tunnel) Active() int64             { return t.metrics.Active.Load() }
func (t *tunnel) Healthy() bool             { return t.healthy.Load() }
func (t *tunnel) Suspect() bool             { return t.suspect.Load() }
func (t *tunnel) RTT() time.Duration        { return time.Duration(t.rttEWMA.Load()) }
func (t *tunnel) Metrics() *metrics.Counter { return t.metrics }

func (t *tunnel) Ping(ctx context.Context, dst netip.Addr, echo []byte) ([]byte, error) {
	n, err := t.stack()
	if err != nil {
		return nil, err
	}
	pc, err := n.DialPingAddr(netip.Addr{}, dst)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = pc.SetDeadline(dl)
	}
	if _, err := pc.Write(echo); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	m, err := pc.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:m], nil
}

func (t *tunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	n, err := t.stack()
	if err != nil {
		return nil, err
	}
	t.metrics.IncActive()
	t.metrics.AddRequest()
	c, err := n.DialContext(ctx, network, addr)
	if err != nil {
		t.metrics.DecActive()
		return nil, err
	}
	return &countedConn{Conn: c, metrics: t.metrics}, nil
}

func (t *tunnel) stopHealth() {
	t.healthMu.Lock()
	defer t.healthMu.Unlock()
	if t.healthStop == nil {
		return
	}
	select {
	case <-t.healthStop:
	default:
		close(t.healthStop)
	}
}

// New starts an uplink of the type its configuration describes: a wg-quick
// file or UAPI text (WireGuard), an .ovpn file (OpenVPN) or an [IKEv2]
// profile (IPsec/IKEv2).
//
// requirePQ allows only a post-quantum key exchange: hybrid ML-KEM in TLS for
// OpenVPN, a ML-KEM pre-shared key (Mullvad ephemeral peer) for WireGuard,
// an ML-KEM additional key exchange (RFC 9370) for IPsec/IKEv2.
func New(name, conf string, localIP netip.Addr, mtu, weight int, requirePQ bool) (Checked, error) {
	if IsIPsec(conf) {
		u, err := NewIPsecUplink(name, conf, mtu, weight, requirePQ)
		if err != nil {
			return nil, err
		}
		return u, nil
	}
	if IsTailscale(conf) {
		// Tailscale/Headscale: own tailscaled, exit node of the tailnet.
		if requirePQ {
			return nil, fmt.Errorf("uplink %s: Tailscale has no post-quantum key exchange yet – turn off \"PQ required\"", name)
		}
		return NewTailscaleUplink(name, conf, weight)
	}
	if IsClient(conf) {
		// Provider's own Linux client in a network namespace (AdGuard VPN,
		// NordVPN/NordWhisper, …): docs/fremd-client.md.
		if requirePQ {
			return nil, fmt.Errorf("uplink %s: MPVPN cannot check the key exchange of a provider's client – turn off \"PQ required\"", name)
		}
		return NewClientUplink(name, conf, weight)
	}
	if IsProxy(conf) {
		// SOCKS5 proxy uplinks (also Mullvad's proxies through a tunnel).
		if requirePQ {
			return nil, fmt.Errorf("uplink %s: a SOCKS5 proxy has no post-quantum key exchange – turn off \"PQ required\"", name)
		}
		return NewProxyUplink(name, conf, weight)
	}
	if IsOpenVPN(conf) {
		u, err := NewOVPNUplink(name, conf, mtu, weight, requirePQ)
		if err != nil {
			return nil, err
		}
		return u, nil
	}
	if !localIP.IsValid() {
		return nil, errors.New("local_ip: missing (the Address of the WireGuard interface)")
	}
	// AmneziaWG (DPI camouflage), [Transport] fallbacks and [Obfuscation]
	// run in NewWGUplink (amneziawg-go / wireguard-go); PQ-PSK and rotation
	// work as for plain WireGuard.
	u, err := NewWGUplink(name, conf, localIP, mtu, weight, requirePQ)
	if err != nil {
		return nil, err
	}
	return u, nil
}
