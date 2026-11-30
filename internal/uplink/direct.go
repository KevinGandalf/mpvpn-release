package uplink

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
)

// DirectName is the target name for traffic that bypasses the VPN.
const DirectName = "direct"

// Direct sends connections out of the host's default route (the WAN), past
// the tunnels. It is never part of the balancer: only rules and Split DNS
// lists whose target is "direct" use it, and a failing direct connection does
// not fall back to a VPN uplink (that would expose the same flow to a
// different network than the user chose, e.g. banking).
//
// Its sockets carry the WireGuard fwmark, so policy routing sends them through
// the main table and the kill switch lets them out – exactly like the
// WireGuard UDP itself. Nothing else is marked, so with MPVPN stopped no
// traffic leaves outside the tunnel.
type Direct struct {
	metrics *metrics.Counter
	dns     []string

	mu  sync.Mutex
	dev string // WAN interface, for display
}

// NewDirect creates the direct target. dnsServers are used for names whose
// target is direct ("host:port"); empty means the non-loopback servers of
// /etc/resolv.conf, then the default gateway.
func NewDirect(dnsServers []string) *Direct {
	return &Direct{metrics: &metrics.Counter{}, dns: normalizeDNS(dnsServers)}
}

func normalizeDNS(in []string) []string {
	var out []string
	for _, s := range in {
		if u, err := ParseUpstream(s); err == nil && strings.TrimSpace(s) != "" {
			out = append(out, u)
		}
	}
	return out
}

func (d *Direct) Name() string              { return DirectName }
func (d *Direct) Healthy() bool             { return true }
func (d *Direct) Weight() int               { return 0 }
func (d *Direct) Active() int64             { _, _, _, a := d.metrics.Snapshot(); return a }
func (d *Direct) RTT() time.Duration        { return 0 }
func (d *Direct) Metrics() *metrics.Counter { return d.metrics }
func (d *Direct) Close() error              { return nil }
func (d *Direct) SetDNS(servers []string)   { d.mu.Lock(); d.dns = normalizeDNS(servers); d.mu.Unlock() }
func (d *Direct) ConfiguredDNS() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dns...)
}

func (d *Direct) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dl := net.Dialer{Control: markSocket}
	c, err := dl.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	d.metrics.AddRequest()
	d.metrics.IncActive()
	return &countedConn{Conn: c, metrics: d.metrics}, nil
}

// DNSServers are the resolvers for names whose target is direct.
func (d *Direct) DNSServers() []string {
	if s := d.ConfiguredDNS(); len(s) > 0 {
		return s
	}
	if s := resolvConfServers("/etc/resolv.conf"); len(s) > 0 {
		return s
	}
	if gw, _ := DefaultRoute(); gw.IsValid() {
		return []string{net.JoinHostPort(gw.String(), "53")}
	}
	return nil
}

// resolvConfServers returns the non-loopback nameservers (in capture mode
// the host itself usually points at MPVPN on 127.0.0.1, which would loop).
func resolvConfServers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 || fs[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(fs[1])
		if err != nil || ip.IsLoopback() || !ip.Is4() {
			continue
		}
		out = append(out, net.JoinHostPort(ip.String(), "53"))
	}
	return out
}

// Device reports the WAN interface and gateway of the main routing table.
func (d *Direct) Device() (dev string, gw netip.Addr) {
	gw, dev = DefaultRoute()
	return dev, gw
}

// DefaultRoute reads the IPv4 default route of the main table from
// /proc/net/route (gateway, interface). It is the route the WireGuard UDP
// and direct traffic take.
func DefaultRoute() (netip.Addr, string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	best, bestMetric := "", -1
	var bestGW netip.Addr
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 8 || fs[1] != "00000000" || fs[7] != "00000000" {
			continue
		}
		var m int
		for _, c := range fs[6] {
			m = m*10 + int(c-'0')
		}
		gw := parseHexIP(fs[2])
		if bestMetric < 0 || m < bestMetric {
			best, bestMetric, bestGW = fs[0], m, gw
		}
	}
	return bestGW, best
}

// parseHexIP decodes /proc/net/route's little-endian hex IPv4.
func parseHexIP(h string) netip.Addr {
	if len(h) != 8 {
		return netip.Addr{}
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		var v byte
		for _, c := range h[i*2 : i*2+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'A' && c <= 'F':
				v |= byte(c - 'A' + 10)
			case c >= 'a' && c <= 'f':
				v |= byte(c - 'a' + 10)
			default:
				return netip.Addr{}
			}
		}
		b[3-i] = v
	}
	return netip.AddrFrom4(b)
}

// DeviceCounters reads the byte counters of a network interface.
func DeviceCounters(dev string) (rx, tx uint64) {
	read := func(n string) uint64 {
		b, err := os.ReadFile("/sys/class/net/" + dev + "/statistics/" + n)
		if err != nil {
			return 0
		}
		var v uint64
		for _, c := range strings.TrimSpace(string(b)) {
			if c < '0' || c > '9' {
				break
			}
			v = v*10 + uint64(c-'0')
		}
		return v
	}
	if dev == "" || strings.ContainsAny(dev, "/.") {
		return 0, 0
	}
	return read("rx_bytes"), read("tx_bytes")
}
