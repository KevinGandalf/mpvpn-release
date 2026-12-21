//go:build linux

package fremd

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// FlowMark is put on every socket MPVPN opens inside a client's namespace.
// The namespace's firewall drops packets with this mark on the veth: they
// may only leave through the client's tunnel (or to its SOCKS5 server on
// lo). The client's own packets are unmarked and reach its servers.
const FlowMark = 0x6d7066

// Subnet holds the /30 links between the host and the namespaces.
var Subnet = netip.MustParsePrefix("10.231.0.0/16")

// IfacePrefix starts the host side of every veth pair ("mpfc0", "mpfc1", …).
const IfacePrefix = "mpfc"

// ipPath is iproute2's ip (replaced in tests).
var ipPath = "ip"

// Namespace is the network namespace of one client.
type Namespace struct {
	Name     string     // netns name (/run/netns/<Name>)
	Host     string     // veth on the host
	Peer     string     // veth in the namespace
	HostAddr netip.Addr // host side of the /30
	PeerAddr netip.Addr // namespace side
	idx      int
	fd       int
}

var slots = struct {
	sync.Mutex
	used map[int]bool
}{used: map[int]bool{}}

func takeSlot() (int, error) {
	slots.Lock()
	defer slots.Unlock()
	for i := 0; i < 1<<14; i++ {
		if !slots.used[i] {
			slots.used[i] = true
			return i, nil
		}
	}
	return 0, errors.New("no free namespace slot")
}

func freeSlot(i int) {
	slots.Lock()
	delete(slots.used, i)
	slots.Unlock()
}

// slotAddrs: the /30 of slot i (10.231.0.0/30, 10.231.0.4/30, …).
func slotAddrs(i int) (host, peer netip.Addr) {
	b := Subnet.Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(i)*4
	addr := func(x uint32) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})
	}
	return addr(v + 1), addr(v + 2)
}

// PeerMAC is the fixed, locally administered MAC address of the client side
// of an uplink's veth pair (derived from the uplink's name).
func PeerMAC(uplink string) string {
	h := sha256.Sum256([]byte("mpvpn-fremd-veth:" + uplink))
	return net.HardwareAddr{0x02, h[0], h[1], h[2], h[3], h[4]}.String()
}

// NSName is the netns name of an uplink's client.
func NSName(uplink string) string {
	var b strings.Builder
	for _, r := range uplink {
		if r < 128 && (r == '-' || r == '_' || r == '.' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return "mpvpn-fc-" + b.String()
}

func ip(args ...string) error {
	out, err := exec.Command(ipPath, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %s: %w", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

// CreateNamespace builds the namespace of an uplink's client: veth pair to
// the host, IPv6 off, firewall (kill switch) inside.
func CreateNamespace(uplink string) (*Namespace, error) {
	idx, err := takeSlot()
	if err != nil {
		return nil, err
	}
	n := &Namespace{Name: NSName(uplink), idx: idx, fd: -1,
		Host: fmt.Sprintf("%s%d", IfacePrefix, idx), Peer: fmt.Sprintf("%s%dn", IfacePrefix, idx)}
	n.HostAddr, n.PeerAddr = slotAddrs(idx)
	// leftovers of a crash
	_ = exec.Command(ipPath, "netns", "del", n.Name).Run()
	_ = exec.Command(ipPath, "link", "del", n.Host).Run()
	fail := func(err error) (*Namespace, error) {
		n.Close()
		return nil, err
	}
	if err := ip("netns", "add", n.Name); err != nil {
		freeSlot(idx)
		return nil, err
	}
	steps := [][]string{
		// the client side keeps one MAC address per uplink: clients without
		// /etc/machine-id (Alpine) derive the key of their stored login from
		// it (AdGuard VPN CLI) and would be logged out by every restart
		{"link", "add", n.Host, "type", "veth", "peer", "name", n.Peer, "address", PeerMAC(uplink), "netns", n.Name},
		{"addr", "add", n.HostAddr.String() + "/30", "dev", n.Host},
		{"link", "set", n.Host, "up"},
		{"-n", n.Name, "link", "set", "lo", "up"},
		{"-n", n.Name, "addr", "add", n.PeerAddr.String() + "/30", "dev", n.Peer},
		{"-n", n.Name, "link", "set", n.Peer, "up"},
		{"-n", n.Name, "route", "add", "default", "via", n.HostAddr.String()},
	}
	for _, s := range steps {
		if err := ip(s...); err != nil {
			return fail(err)
		}
	}
	fd, err := unix.Open(filepath.Join("/run/netns", n.Name), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(fmt.Errorf("open netns %s: %w", n.Name, err))
	}
	n.fd = fd
	if err := n.Do(func() error {
		for _, f := range []string{"all", "default", "lo"} {
			// absent when the kernel runs with ipv6.disable=1
			_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+f+"/disable_ipv6", []byte("1\n"), 0o644)
		}
		// Loose reverse-path filter: a client that routes 0/1 + 128/1 into
		// its tunnel but pins its own connection to the veth (SO_BINDTODEVICE,
		// e.g. dausos-cli) gets the server's replies on the veth, where a
		// strict filter drops them (the best route back is the tunnel).
		for _, f := range []string{"all", "default", n.Peer} {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+f+"/rp_filter", []byte("2\n"), 0o644); err != nil {
				return fmt.Errorf("rp_filter %s: %w", f, err)
			}
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	if err := n.LoadFirewall(); err != nil {
		return fail(err)
	}
	return n, nil
}

// Ruleset is the firewall inside the namespace (table inet mpvpn_fcns).
func (n *Namespace) Ruleset() string {
	return fmt.Sprintf(`add table inet mpvpn_fcns
delete table inet mpvpn_fcns
table inet mpvpn_fcns {
	chain output {
		type filter hook output priority -10; policy accept;
		meta nfproto ipv6 drop
		oifname %q meta mark 0x%x counter drop comment "MPVPN traffic only through the client's tunnel"
	}
	chain input {
		type filter hook input priority -10; policy accept;
		meta nfproto ipv6 drop
		iifname %q ct state established,related accept
		iifname %q counter drop comment "nothing from outside into the namespace"
	}
}
`, n.Peer, FlowMark, n.Peer, n.Peer)
}

// LoadFirewall (re)loads the namespace's firewall.
func (n *Namespace) LoadFirewall() error {
	cmd := exec.Command(nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(n.Ruleset())
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := n.Run(cmd, nil); err != nil {
		return fmt.Errorf("namespace %s: nft: %s: %w", n.Name, strings.TrimSpace(out.String()), err)
	}
	return nil
}

// FirewallLoaded reports whether the namespace's table is still there (a
// client may flush the ruleset of its namespace).
func (n *Namespace) FirewallLoaded() bool {
	cmd := exec.Command(nftPath, "list", "table", "inet", "mpvpn_fcns")
	cmd.Stdout, cmd.Stderr = nil, nil
	return n.Run(cmd, nil) == nil
}

// nftPath is nft (replaced in tests).
var nftPath = "nft"

// Do runs fn on an OS thread that is inside the namespace. Sockets fn
// creates stay in the namespace.
func (n *Namespace) Do(fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer unix.Close(orig)
		if err := unix.Setns(n.fd, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("setns %s: %w", n.Name, err)
			return
		}
		ferr := fn()
		if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
			// the thread stays in the namespace: let it die with the goroutine
			errc <- fmt.Errorf("setns back: %w", err)
			return
		}
		runtime.UnlockOSThread()
		errc <- ferr
	}()
	return <-errc
}

// Run starts cmd inside the namespace and waits for it. The child gets its
// own mount namespace when cmd asks for it (SysProcAttr.Cloneflags). The
// thread that started it stays alive until it ends, so Pdeathsig works.
// started is called once the process runs.
func (n *Namespace) Run(cmd *exec.Cmd, started func(*os.Process)) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer unix.Close(orig)
		if err := unix.Setns(n.fd, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("setns %s: %w", n.Name, err)
			return
		}
		serr := cmd.Start()
		back := unix.Setns(orig, unix.CLONE_NEWNET)
		if serr != nil {
			if back == nil {
				runtime.UnlockOSThread()
			}
			errc <- serr
			return
		}
		if started != nil {
			started(cmd.Process)
		}
		werr := cmd.Wait()
		if back == nil {
			runtime.UnlockOSThread()
		}
		errc <- werr
	}()
	return <-errc
}

func markFlow(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, FlowMark)
	}); err != nil {
		return err
	}
	return serr
}

// Dial opens a connection inside the namespace (marked: through the tunnel
// only). addr must hold an IP address; names are resolved with dns inside
// the namespace when given.
func (n *Namespace) Dial(ctx context.Context, network, addr, dns string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, perr := netip.ParseAddr(host); perr != nil {
		if dns == "" {
			return nil, fmt.Errorf("%s: no resolver in the client namespace – give an IP address or DNS =", host)
		}
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, nw, _ string) (net.Conn, error) {
			return n.dialRaw(ctx, nw, net.JoinHostPort(dns, "53"))
		}}
		as, err := r.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		if len(as) == 0 {
			return nil, fmt.Errorf("%s: no IPv4 address", host)
		}
		addr = net.JoinHostPort(as[0].String(), port)
	}
	return n.dialRaw(ctx, network, addr)
}

func (n *Namespace) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	var c net.Conn
	err := n.Do(func() error {
		d := net.Dialer{Control: markFlow}
		var e error
		c, e = d.DialContext(ctx, network, addr)
		return e
	})
	return c, err
}

// ListenUDP opens a marked UDP socket inside the namespace.
func (n *Namespace) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	var pc net.PacketConn
	err := n.Do(func() error {
		lc := net.ListenConfig{Control: markFlow}
		var e error
		pc, e = lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		return e
	})
	return pc, err
}

// Close removes the namespace (and with it the veth pair).
func (n *Namespace) Close() error {
	if n.fd >= 0 {
		unix.Close(n.fd)
		n.fd = -1
	}
	err := ip("netns", "del", n.Name)
	_ = exec.Command(ipPath, "link", "del", n.Host).Run()
	freeSlot(n.idx)
	return err
}
