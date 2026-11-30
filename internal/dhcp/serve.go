package dhcp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// SocketMark is set on the server's socket: replies leave through the main
// routing table (the LAN), never into the tunnel. Same value as uplink.SocketMark.
const SocketMark = 0x6d7076

// Rogue is another DHCP server seen in the network.
type Rogue struct {
	ServerIP string    `json:"server_ip"`
	Offered  string    `json:"offered"`
	Router   string    `json:"router,omitempty"`
	At       time.Time `json:"at"`
}

// Status is shown in the admin UI.
type Status struct {
	Enabled   bool      `json:"enabled"`
	Running   bool      `json:"running"`
	Interface string    `json:"interface"`
	Self      string    `json:"self,omitempty"`
	Prefix    string    `json:"prefix,omitempty"`
	Error     string    `json:"error,omitempty"`
	Rogues    []Rogue   `json:"rogues"`
	LastScan  time.Time `json:"last_scan,omitempty"`
	Domain    string    `json:"domain"`
}

// Manager runs the server on an interface and switches it on and off live.
type Manager struct {
	*Server
	mu       sync.Mutex
	conn     *net.UDPConn
	iface    string
	err      string
	rogues   []Rogue
	lastScan time.Time
	stopScan chan struct{}
}

func NewManager(st Store) *Manager {
	m := &Manager{Server: New(st)}
	m.Server.SetConflictCheck(inUse)
	return m
}

// InterfaceNetwork finds the IPv4 address and prefix of an interface.
func InterfaceNetwork(name string) (Network, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return Network{}, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return Network{}, err
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok && !ip.IsLoopback() {
				ones, _ := ipn.Mask.Size()
				return Network{Self: ip, Prefix: netip.PrefixFrom(ip, ones).Masked()}, nil
			}
		}
	}
	return Network{}, fmt.Errorf("interface %s has no IPv4 address", name)
}

// DefaultInterface is the interface of the default route (the LAN on a
// typical one-NIC gateway).
func DefaultInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) > 7 && fs[1] == "00000000" && fs[7] == "00000000" {
			return fs[0]
		}
	}
	return ""
}

// Apply configures the server and starts or stops it to match c.Enabled.
func (m *Manager) Apply(c Config, statics []Static) error {
	iface := strings.TrimSpace(c.Interface)
	if iface == "" {
		iface = DefaultInterface()
	}
	n, err := InterfaceNetwork(iface)
	if err != nil {
		if c.Enabled {
			return err
		}
		n = Network{}
	}
	if c.Enabled || c.RangeStart != "" {
		if err := m.Server.Apply(c, n, statics); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !c.Enabled {
		m.closeLocked()
		m.Server.mu.Lock()
		m.Server.cfg.Enabled = false
		m.Server.mu.Unlock()
		return nil
	}
	if m.conn != nil && m.iface == iface {
		return nil
	}
	m.closeLocked()
	conn, err := server4.NewIPv4UDPConn(iface, &net.UDPAddr{Port: dhcpv4.ServerPort})
	if err != nil {
		m.err = err.Error()
		return fmt.Errorf("dhcp: cannot listen on %s:67: %w", iface, err)
	}
	if rc, err := conn.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, SocketMark) })
	}
	m.conn, m.iface, m.err = conn, iface, ""
	m.stopScan = make(chan struct{})
	go m.serve(conn)
	go m.scanLoop(iface, n.Self, m.stopScan)
	slog.Info("dhcp: server running", "interface", iface, "network", n.Prefix, "range", c.RangeStart+"-"+c.RangeEnd)
	return nil
}

func (m *Manager) closeLocked() {
	if m.conn != nil {
		_ = m.conn.Close()
		m.conn = nil
		slog.Info("dhcp: server stopped")
	}
	if m.stopScan != nil {
		close(m.stopScan)
		m.stopScan = nil
	}
}

// Close stops the server.
func (m *Manager) Close() { m.mu.Lock(); m.closeLocked(); m.mu.Unlock() }

func (m *Manager) serve(conn *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				slog.Warn("dhcp: read failed", "error", err)
			}
			return
		}
		req, err := dhcpv4.FromBytes(append([]byte(nil), buf[:n]...))
		if err != nil {
			continue
		}
		up, _ := peer.(*net.UDPAddr)
		go func() {
			resp := m.handle(req)
			if resp == nil {
				return
			}
			dst := &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
			switch {
			case !req.GatewayIPAddr.IsUnspecified() && req.GatewayIPAddr != nil:
				dst = &net.UDPAddr{IP: req.GatewayIPAddr, Port: dhcpv4.ServerPort} // relay agent
			case resp.MessageType() != dhcpv4.MessageTypeNak && req.ClientIPAddr != nil && !req.ClientIPAddr.IsUnspecified():
				dst = &net.UDPAddr{IP: req.ClientIPAddr, Port: dhcpv4.ClientPort} // renewing client
			case up != nil && up.IP != nil && !up.IP.IsUnspecified() && !up.IP.Equal(net.IPv4bcast) && resp.MessageType() != dhcpv4.MessageTypeNak:
				dst = &net.UDPAddr{IP: up.IP, Port: dhcpv4.ClientPort}
			}
			if _, err := conn.WriteTo(resp.ToBytes(), dst); err != nil {
				slog.Debug("dhcp: send failed", "dst", dst, "error", err)
			}
			if resp.MessageType() == dhcpv4.MessageTypeAck && !resp.YourIPAddr.IsUnspecified() {
				slog.Info("dhcp: lease", "mac", req.ClientHWAddr.String(), "ip", resp.YourIPAddr.String(), "hostname", req.HostName())
			}
		}()
	}
}

// Status reports the running state and other servers seen.
func (m *Manager) Status() Status {
	m.mu.Lock()
	st := Status{Running: m.conn != nil, Interface: m.iface, Error: m.err, Rogues: append([]Rogue{}, m.rogues...), LastScan: m.lastScan}
	m.mu.Unlock()
	m.Server.mu.Lock()
	st.Enabled = m.Server.cfg.Enabled
	if m.Server.net.Self.IsValid() {
		st.Self, st.Prefix = m.Server.net.Self.String(), m.Server.net.Prefix.String()
	}
	if !st.Running || st.Interface == "" {
		st.Interface = m.Server.cfg.Interface // the configured one while stopped
	}
	m.Server.mu.Unlock()
	st.Domain = m.Server.Domain()
	return st
}

// --- other DHCP servers in the network ---

func (m *Manager) scanLoop(iface string, self netip.Addr, stop chan struct{}) {
	t := time.NewTimer(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		m.Scan(iface, self)
		t.Reset(15 * time.Minute)
	}
}

// Scan sends a DHCPDISCOVER and records every answer that is not ours.
func (m *Manager) Scan(iface string, self netip.Addr) []Rogue {
	if iface == "" {
		iface = DefaultInterface()
	}
	var found []Rogue
	c, err := nclient4.New(iface, nclient4.WithTimeout(3*time.Second), nclient4.WithRetry(1))
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		hw := c.InterfaceAddr()
		disc, derr := dhcpv4.NewDiscovery(hw, dhcpv4.WithBroadcast(true))
		if derr == nil {
			_, _ = c.SendAndRead(ctx, nclient4.DefaultServers, disc, func(o *dhcpv4.DHCPv4) bool {
				if o.MessageType() != dhcpv4.MessageTypeOffer || o.TransactionID != disc.TransactionID {
					return false
				}
				sid := o.ServerIdentifier()
				if sid == nil {
					sid = o.ServerIPAddr
				}
				if a, ok := netip.AddrFromSlice(sid.To4()); ok && a == self {
					return false // our own offer: keep listening
				}
				r := Rogue{ServerIP: sid.String(), Offered: o.YourIPAddr.String(), At: time.Now().UTC()}
				if rt := o.Router(); len(rt) > 0 {
					r.Router = rt[0].String()
				}
				found = append(found, r)
				return false // collect all until the timeout
			})
		}
		cancel()
		_ = c.Close()
	} else {
		slog.Debug("dhcp: scan for other servers not possible", "error", err)
	}
	m.mu.Lock()
	m.rogues, m.lastScan = dedupe(found), time.Now().UTC()
	m.mu.Unlock()
	if len(found) > 0 {
		slog.Warn("dhcp: another DHCP server answers in this network – clients may get the wrong gateway", "server", found[0].ServerIP, "offered", found[0].Offered)
	}
	return found
}

func dedupe(rs []Rogue) []Rogue {
	seen := map[string]bool{}
	out := []Rogue{}
	for _, r := range rs {
		if !seen[r.ServerIP] {
			seen[r.ServerIP] = true
			out = append(out, r)
		}
	}
	return out
}

// --- conflict check: is an address already used by a device? ---

func inUse(ip netip.Addr) bool {
	if arpComplete(ip) {
		return true
	}
	if ping(ip, 400*time.Millisecond) {
		return true
	}
	return arpComplete(ip)
}

func arpComplete(ip netip.Addr) bool {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 4 && fs[0] == ip.String() && fs[2] == "0x2" && fs[3] != "00:00:00:00:00:00" {
			return true
		}
	}
	return false
}

func ping(ip netip.Addr, timeout time.Duration) bool {
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return false
	}
	defer c.Close()
	// LAN destinations use the main table already (suppress rule), no mark needed
	id := os.Getpid() & 0xffff
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: 1, Data: []byte("mpvpn-dhcp")}}
	b, _ := msg.Marshal(nil)
	if _, err := c.WriteTo(b, &net.IPAddr{IP: ip.AsSlice()}); err != nil {
		return false
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	for {
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			return false
		}
		if pa, ok := peer.(*net.IPAddr); !ok || !pa.IP.Equal(ip.AsSlice()) {
			continue
		}
		if r, err := icmp.ParseMessage(1, buf[:n]); err == nil && r.Type == ipv4.ICMPTypeEchoReply {
			return true
		}
	}
}
