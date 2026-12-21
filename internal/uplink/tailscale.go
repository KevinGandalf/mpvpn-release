package uplink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
)

// Tailscale uplinks (docs/tailscale.md)
//
// Each uplink runs its own tailscaled in userspace mode as the unprivileged
// user mpvpn-ts: it logs in at a Headscale server (LoginServer) or at
// Tailscale, uses ExitNode of the tailnet and offers a SOCKS5 server on
// 127.0.0.1. The uplink itself is a SOCKS5 uplink to that server, so
// balancing, failover, rules and health work as for every other uplink.
// tailscaled's own packets are marked by the firewall (table mpvpn_ts) and go
// straight to the WAN; the payload only leaves at the exit node.
//
//	[Tailscale]
//	LoginServer = https://hs.example.org
//	AuthKey     = …
//	ExitNode    = exit-fra

// IsTailscale reports whether conf is a Tailscale uplink.
func IsTailscale(conf string) bool { return tailnet.IsUplink(conf) }

// Tailscale state of the uplinks, set by main (statedir and RAM-disk).
var (
	TailscaleStateDir  = tailnet.StateDir
	TailscaleEphemeral bool // RAM-disk: state only in memory
	// TailscaleUID is called once per uplink start (creates the user).
	TailscaleUID = tailnet.EnsureUplinkUser
	// OnTailscaleFirewall is told what the tailscaled of the uplinks may
	// reach (stack.TailnetFirewall): their user, WireGuard ports, the
	// coordination servers and DERP relays, the resolvers. Called before a
	// tailscaled starts and whenever that changes.
	OnTailscaleFirewall func(uid uint32, ports []int, allow, dns []netip.Addr)
	resolvConf          = "/etc/resolv.conf"
)

// tsReg collects what every running Tailscale uplink needs in the firewall.
var tsReg = struct {
	sync.Mutex
	uid     uint32
	entries map[string]tsEntry
}{entries: map[string]tsEntry{}}

type tsEntry struct {
	port  int
	allow []netip.Addr
}

func tsSet(name string, e *tsEntry, uid uint32) {
	tsReg.Lock()
	if e == nil {
		delete(tsReg.entries, name)
	} else {
		tsReg.entries[name] = *e
		tsReg.uid = uid
	}
	uidNow := tsReg.uid
	var ports []int
	var allow []netip.Addr
	for _, x := range tsReg.entries {
		ports = append(ports, x.port)
		allow = append(allow, x.allow...)
	}
	tsReg.Unlock()
	if OnTailscaleFirewall != nil && uidNow != 0 {
		OnTailscaleFirewall(uidNow, ports, allow, tailnet.Resolvers(resolvConf))
	}
}

// lookup4 resolves a host name to IPv4 addresses (5 s at most).
func lookup4(host string) []netip.Addr {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	as, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		slog.Warn("uplink: Tailscale: cannot resolve", "host", host, "error", err)
	}
	return as
}

// TailscaleUplink is a SOCKS5 uplink to its own tailscaled.
type TailscaleUplink struct {
	*ProxyUplink
	cfg       *tailnet.UplinkConfig
	daemon    *tailnet.Daemon
	wgPort    int
	uid       uint32
	done      chan struct{}
	closeOnce sync.Once
}

// freeLoopbackPort picks a free TCP port on 127.0.0.1 for the SOCKS5 server.
func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// NewTailscaleUplink starts tailscaled for the uplink and the SOCKS5 uplink
// in front of it; the health check finds out when the exit node is reached.
func NewTailscaleUplink(name, conf string, weight int) (*TailscaleUplink, error) {
	c, err := tailnet.ParseUplink(conf)
	if err != nil {
		return nil, err
	}
	uid, gid, err := TailscaleUID()
	if err != nil {
		return nil, fmt.Errorf("Tailscale uplink %s: %w", name, err)
	}
	wgPort, err := freeUDPPort()
	if err != nil {
		return nil, err
	}
	// firewall first: only this port and the coordination server, before
	// tailscaled sends anything; the DERP relays follow after the login
	var ctrl []netip.Addr
	for _, h := range tailnet.ControlHosts(c.LoginServer) {
		ctrl = append(ctrl, lookup4(h)...)
	}
	tsSet(name, &tsEntry{port: wgPort, allow: ctrl}, uid)
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, err
	}
	socks := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	udp := c.UDP
	proxyConf := fmt.Sprintf("[SOCKS5]\nServer = %s\nUDP = %s\n", socks, udp)
	p, err := NewProxyUplink(name, proxyConf, weight)
	if err != nil {
		return nil, err
	}
	state := ""
	if !c.Ephemeral && !TailscaleEphemeral {
		state = filepath.Join(TailscaleStateDir, "uplink-"+name)
	}
	host := c.Hostname
	if host == "" {
		host = tailnet.DefaultHostname(name)
	}
	d, err := tailnet.Start(tailnet.Options{
		Name: "uplink-" + name, StateDir: state, Tun: "userspace-networking", Port: wgPort, SOCKS: socks, UID: uid, GID: gid,
	}, tailnet.UpOptions{
		LoginServer: c.LoginServer, AuthKey: c.AuthKey, Hostname: host, ExitNode: c.ExitNode, ShieldsUp: true,
	})
	if err != nil {
		tsSet(name, nil, 0)
		return nil, fmt.Errorf("Tailscale uplink %s: %w", name, err)
	}
	slog.Info("uplink: Tailscale", "uplink", name, "server", orTS(c.LoginServer), "exit_node", c.ExitNode, "ephemeral", state == "")
	u := &TailscaleUplink{ProxyUplink: p, cfg: c, daemon: d, wgPort: wgPort, uid: uid, done: make(chan struct{})}
	go u.refreshAllowed()
	return u, nil
}

// refreshAllowed keeps the firewall's list of coordination server and DERP
// addresses current (the DERP map comes with the login and can change).
func (u *TailscaleUplink) refreshAllowed() {
	var last string
	for i := 0; ; i++ {
		wait := 15 * time.Second
		if i > 8 {
			wait = 5 * time.Minute
		}
		select {
		case <-u.done:
			return
		case <-time.After(wait):
		}
		var allow []netip.Addr
		for _, h := range tailnet.ControlHosts(u.cfg.LoginServer) {
			allow = append(allow, lookup4(h)...)
		}
		if u.daemon.Status().BackendState == "Running" {
			if derp, err := u.daemon.DERPAddrs(lookup4); err == nil {
				allow = append(allow, derp...)
			}
		}
		if key := fmt.Sprint(allow); key != last && len(allow) > 0 {
			last = key
			tsSet(u.name, &tsEntry{port: u.wgPort, allow: allow}, u.uid)
		}
	}
}

func orTS(s string) string {
	if s == "" {
		return "Tailscale"
	}
	return s
}

// ready: tailscaled is logged in and the exit node is online. Before that
// nothing is sent: without an active exit node tailscaled would dial
// destinations outside the tailnet from the host itself.
func (u *TailscaleUplink) ready() error {
	st := u.daemon.Status()
	if st.Ready(true) {
		return nil
	}
	switch {
	case !st.Running:
		return fmt.Errorf("uplink %s: tailscaled not running", u.name)
	case st.AuthURL != "":
		return fmt.Errorf("uplink %s: Tailscale login needed (%s)", u.name, st.AuthURL)
	case st.BackendState != "Running":
		return fmt.Errorf("uplink %s: Tailscale %s", u.name, st.BackendState)
	default:
		return fmt.Errorf("uplink %s: exit node %s not active/online", u.name, u.cfg.ExitNode)
	}
}

func (u *TailscaleUplink) probeDial(ctx context.Context, addr string) (net.Conn, error) {
	if err := u.ready(); err != nil {
		return nil, err
	}
	return u.ProxyUplink.probeDial(ctx, addr)
}

func (u *TailscaleUplink) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := u.ready(); err != nil {
		return nil, err
	}
	return u.ProxyUplink.DialContext(ctx, network, addr)
}

// Status for the admin UI.
func (u *TailscaleUplink) Status() map[string]any {
	st := u.ProxyUplink.Status()
	ts := u.daemon.Status()
	st["type"] = "tailscale"
	st["server"] = orTS(u.cfg.LoginServer)
	st["exit_node"] = u.cfg.ExitNode
	st["tailnet"] = ts
	delete(st, "via")
	return st
}

// Daemon gives the shell and the admin UI the tailscaled of the uplink.
func (u *TailscaleUplink) Daemon() *tailnet.Daemon { return u.daemon }

func (u *TailscaleUplink) Close() error {
	u.closeOnce.Do(func() { close(u.done) })
	_ = u.ProxyUplink.Close()
	err := u.daemon.Close()
	tsSet(u.name, nil, 0)
	return err
}

func (u *TailscaleUplink) String() string { return fmt.Sprintf("tailscale uplink %s", u.name) }
