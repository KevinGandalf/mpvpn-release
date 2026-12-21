package tailnet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Binaries (replaced in tests). Both come from the Alpine package "tailscale".
var (
	TailscaledPath = "tailscaled"
	TailscalePath  = "tailscale"
)

// RunDir holds the sockets and the auth-key files (tmpfs); StateDir the node
// keys (one directory per instance). Both are traversable (0711) so the
// unprivileged mpvpn-ts user reaches its own 0700 directory inside; MPVPN's
// /etc/mpvpn stays closed.
var (
	RunDir   = "/run/mpvpn-tailscale"
	StateDir = "/var/lib/mpvpn-tailscale"
)

// ErrMissing: tailscaled is not installed.
var ErrMissing = errors.New("tailscaled not found – install it: apk add tailscale (Debian/Ubuntu: see tailscale.com/download)")

// Options start one tailscaled.
type Options struct {
	Name string // instance name (uplink name or "exit")
	// StateDir keeps the node key; "" = state in memory only (ephemeral node).
	StateDir string
	// Tun: "userspace-networking" for uplinks, an interface name (tailscale0)
	// for the exit node.
	Tun   string
	Port  int    // UDP port, 0 = any
	SOCKS string // SOCKS5 listen address (uplinks), e.g. 127.0.0.1:41081
	// UID/GID run tailscaled unprivileged (uplinks; 0 = root). The firewall
	// marks the sockets of this user so they go straight to the WAN.
	UID, GID uint32
}

// UpOptions are the settings given to "tailscale up".
type UpOptions struct {
	LoginServer       string
	AuthKey           string
	Hostname          string
	ExitNode          string   // use this exit node (uplinks)
	AdvertiseExitNode bool     // offer the box as exit node
	AdvertiseRoutes   []string // subnet router
	ShieldsUp         bool     // no connections from the tailnet to the box
	// NetfilterOff: tailscaled leaves the firewall alone (exit node; MPVPN
	// writes the rules itself, table mpvpn_ts).
	NetfilterOff bool
}

// Args returns the "tailscale up" arguments (without the socket). The auth
// key is read from keyFile, never put on the command line. The exit node is
// not part of it: tailscale resolves a name only once it is logged in, so it
// is set afterwards (ExitArgs); until then the uplink refuses to dial.
func (u UpOptions) Args(keyFile string) []string {
	a := []string{"up", "--reset", "--accept-dns=false", "--accept-routes=false", "--timeout=45s"}
	if u.LoginServer != "" {
		a = append(a, "--login-server="+u.LoginServer)
	}
	if keyFile != "" {
		a = append(a, "--auth-key=file:"+keyFile)
	}
	if u.Hostname != "" {
		a = append(a, "--hostname="+u.Hostname)
	}
	if u.AdvertiseExitNode {
		a = append(a, "--advertise-exit-node")
	}
	if len(u.AdvertiseRoutes) > 0 {
		a = append(a, "--advertise-routes="+strings.Join(u.AdvertiseRoutes, ","))
	}
	if u.ShieldsUp {
		a = append(a, "--shields-up")
	}
	if u.NetfilterOff {
		a = append(a, "--netfilter-mode=off", "--snat-subnet-routes=false")
	}
	return a
}

// ExitArgs returns the "tailscale set" arguments that select the exit node.
func (u UpOptions) ExitArgs() []string {
	return []string{"set", "--exit-node=" + u.ExitNode, "--exit-node-allow-lan-access=false"}
}

// Status is the part of "tailscale status --json" MPVPN shows and checks.
type Status struct {
	Running      bool      `json:"running"` // tailscaled process is up
	BackendState string    `json:"backend_state"`
	AuthURL      string    `json:"auth_url,omitempty"`
	Hostname     string    `json:"hostname,omitempty"`
	IPs          []string  `json:"ips,omitempty"`
	ExitNode     string    `json:"exit_node,omitempty"`
	ExitOnline   bool      `json:"exit_online"`
	Peers        int       `json:"peers"`
	PeersOnline  int       `json:"peers_online"`
	Health       []string  `json:"health,omitempty"`
	Error        string    `json:"error,omitempty"`
	Updated      time.Time `json:"updated"`
}

// Ready: logged in and, where an exit node is asked for, it is online.
func (s Status) Ready(wantExit bool) bool {
	if !s.Running || s.BackendState != "Running" {
		return false
	}
	return !wantExit || (s.ExitNode != "" && s.ExitOnline)
}

type statusJSON struct {
	BackendState string
	AuthURL      string
	TailscaleIPs []string
	Health       []string
	Self         *struct {
		HostName string
		DNSName  string
	}
	ExitNodeStatus *struct {
		ID           string
		Online       bool
		TailscaleIPs []string
	}
	Peer map[string]struct {
		HostName     string
		DNSName      string
		Online       bool
		ExitNode     bool
		TailscaleIPs []string
	}
}

// ParseStatus reads "tailscale status --json".
func ParseStatus(b []byte) (Status, error) {
	var j statusJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return Status{}, fmt.Errorf("tailscale status: %w", err)
	}
	st := Status{BackendState: j.BackendState, AuthURL: j.AuthURL, Health: j.Health}
	for _, ip := range j.TailscaleIPs {
		if !strings.Contains(ip, ":") { // IPv6 stays off on MPVPN hosts
			st.IPs = append(st.IPs, ip)
		}
	}
	if j.Self != nil {
		st.Hostname = j.Self.HostName
	}
	for _, p := range j.Peer {
		st.Peers++
		if p.Online {
			st.PeersOnline++
		}
		if p.ExitNode {
			st.ExitNode = p.HostName
			st.ExitOnline = p.Online
		}
	}
	if j.ExitNodeStatus != nil {
		st.ExitOnline = j.ExitNodeStatus.Online
		if st.ExitNode == "" && len(j.ExitNodeStatus.TailscaleIPs) > 0 {
			st.ExitNode = strings.Split(j.ExitNodeStatus.TailscaleIPs[0], "/")[0]
		}
	}
	return st, nil
}

// Daemon is one supervised tailscaled.
type Daemon struct {
	opt    Options
	socket string

	mu      sync.Mutex
	cmd     *exec.Cmd
	up      UpOptions
	upDone  bool
	status  Status
	logTail []string
	stop    chan struct{}
	done    chan struct{}
}

// Socket path of an instance.
func socketPath(name string) string { return filepath.Join(RunDir, name, "tailscaled.sock") }

// Start launches tailscaled, restarts it when it dies, and runs "tailscale
// up" with up whenever it (re)starts. Errors of the first start that cannot
// heal (binary missing) are returned.
func Start(opt Options, up UpOptions) (*Daemon, error) {
	if _, err := exec.LookPath(TailscaledPath); err != nil {
		return nil, ErrMissing
	}
	d := &Daemon{opt: opt, socket: socketPath(opt.Name), up: up, stop: make(chan struct{}), done: make(chan struct{})}
	if err := ownDir(filepath.Dir(d.socket), opt.UID, opt.GID); err != nil {
		return nil, err
	}
	if opt.StateDir != "" {
		if err := ownDir(opt.StateDir, opt.UID, opt.GID); err != nil {
			return nil, err
		}
	}
	killStale(filepath.Join(filepath.Dir(d.socket), "pid"), d.socket)
	go d.supervise()
	go d.poll()
	return d, nil
}

// args builds the tailscaled command line.
func (d *Daemon) args() []string {
	a := []string{"--no-logs-no-support", "--socket=" + d.socket, "--tun=" + d.opt.Tun, "--port=" + strconv.Itoa(d.opt.Port)}
	if d.opt.StateDir != "" {
		a = append(a, "--statedir="+d.opt.StateDir)
	} else {
		a = append(a, "--state=mem:", "--statedir="+filepath.Dir(d.socket))
	}
	if d.opt.SOCKS != "" {
		a = append(a, "--socks5-server="+d.opt.SOCKS)
	}
	return a
}

func (d *Daemon) supervise() {
	defer close(d.done)
	backoff := time.Second
	for {
		started := time.Now()
		err := d.runOnce()
		select {
		case <-d.stop:
			return
		default:
		}
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		slog.Warn("tailscale: tailscaled ended – restarting", "instance", d.opt.Name, "error", err, "in", backoff, "last_output", d.lastLines(3))
		select {
		case <-d.stop:
			return
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (d *Daemon) runOnce() error {
	cmd := exec.Command(TailscaledPath, d.args()...)
	cmd.Env = childEnv(filepath.Dir(d.socket))
	// Pdeathsig: tailscaled goes when MPVPN dies (crash, SIGKILL); an orphan
	// would keep tailscale0 and the socket and block the next start.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	if d.opt.UID != 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: d.opt.UID, Gid: d.opt.GID}
	}
	runtime.LockOSThread() // Pdeathsig follows the thread that started the child
	defer runtime.UnlockOSThread()
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		pw.Close()
		return err
	}
	pidFile := filepath.Join(filepath.Dir(d.socket), "pid")
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600)
	defer os.Remove(pidFile)
	d.mu.Lock()
	d.cmd = cmd
	d.upDone = false
	d.mu.Unlock()
	go d.collect(pr)
	go d.bringUp()
	err := cmd.Wait()
	pw.Close()
	d.mu.Lock()
	d.cmd = nil
	d.status = Status{Error: fmt.Sprint(err), Updated: time.Now()}
	d.mu.Unlock()
	return err
}

// collect keeps the last lines of tailscaled's output (shown on errors; it
// is chatty, so nothing goes to the MPVPN log unless it fails).
func (d *Daemon) collect(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		d.mu.Lock()
		d.logTail = append(d.logTail, sc.Text())
		if len(d.logTail) > 400 {
			d.logTail = d.logTail[len(d.logTail)-400:]
		}
		d.mu.Unlock()
	}
}

// bringUp waits for the socket and runs "tailscale up".
func (d *Daemon) bringUp() {
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(d.socket); err == nil {
			break
		}
		select {
		case <-d.stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	d.mu.Lock()
	up := d.up
	d.mu.Unlock()
	if err := d.runUp(up); err != nil {
		slog.Warn("tailscale: login not finished", "instance", d.opt.Name, "error", err)
		return
	}
	d.mu.Lock()
	d.upDone = true
	d.mu.Unlock()
	slog.Info("tailscale: logged in", "instance", d.opt.Name, "server", orTailscale(up.LoginServer))
	d.selectExit(up)
}

// selectExit sets the exit node once the node is logged in, retrying while
// the exit node is not known yet (netmap still arriving, node offline).
func (d *Daemon) selectExit(up UpOptions) {
	if up.ExitNode == "" {
		return
	}
	for i := 0; ; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := d.cli(ctx, up.ExitArgs()...)
		cancel()
		if err == nil {
			slog.Info("tailscale: exit node selected", "instance", d.opt.Name, "exit_node", up.ExitNode)
			return
		}
		if i == 10 {
			slog.Warn("tailscale: exit node not usable yet – retrying", "instance", d.opt.Name, "exit_node", up.ExitNode, "error", strings.TrimSpace(out))
		}
		wait := 2 * time.Second
		if i >= 10 {
			wait = 15 * time.Second
		}
		select {
		case <-d.stop:
			return
		case <-time.After(wait):
		}
		d.mu.Lock()
		cur, running := d.up, d.cmd != nil
		d.mu.Unlock()
		if !running || !reflect.DeepEqual(cur, up) {
			return // restarted or reconfigured: that run selects it
		}
	}
}

func orTailscale(s string) string {
	if s == "" {
		return "Tailscale"
	}
	return s
}

// runUp runs "tailscale up" (auth key through a 0600 file in RunDir).
func (d *Daemon) runUp(up UpOptions) error {
	keyFile := ""
	if up.AuthKey != "" {
		keyFile = filepath.Join(RunDir, d.opt.Name, "authkey")
		if err := os.WriteFile(keyFile, []byte(up.AuthKey+"\n"), 0o600); err != nil {
			return err
		}
		defer os.Remove(keyFile)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := d.cli(ctx, up.Args(keyFile)...)
	if err != nil {
		return fmt.Errorf("%v: %s", err, redact(out, up.AuthKey))
	}
	return nil
}

func redact(s, secret string) string {
	s = strings.TrimSpace(s)
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "•••")
	}
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	return s
}

// cli runs the tailscale command against this instance.
func (d *Daemon) cli(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, TailscalePath, append([]string{"--socket=" + d.socket}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Reconfigure applies new login settings (runs "tailscale up" again).
func (d *Daemon) Reconfigure(up UpOptions) error {
	d.mu.Lock()
	d.up = up
	running := d.cmd != nil
	d.mu.Unlock()
	if !running {
		return nil // the next start uses it
	}
	err := d.runUp(up)
	d.mu.Lock()
	d.upDone = err == nil
	d.mu.Unlock()
	if err == nil {
		go d.selectExit(up)
	}
	return err
}

// poll refreshes the status every few seconds.
func (d *Daemon) poll() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		d.refresh()
		select {
		case <-d.stop:
			return
		case <-t.C:
		}
	}
}

func (d *Daemon) refresh() {
	d.mu.Lock()
	running := d.cmd != nil
	d.mu.Unlock()
	if !running {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, TailscalePath, "--socket="+d.socket, "status", "--json").Output()
	var st Status
	if err == nil {
		st, err = ParseStatus(out)
	}
	if err != nil {
		st.Error = err.Error()
	}
	st.Running = true
	st.Updated = time.Now()
	d.mu.Lock()
	if d.cmd != nil {
		d.status = st
	}
	d.mu.Unlock()
}

// Status returns the last known status.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.status
}

// LogTail returns the last lines tailscaled wrote.
func (d *Daemon) LogTail() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.logTail...)
}

// Logout logs the node out (it disappears from the tailnet unless the
// server keeps it) – used before removing an uplink or turning the exit
// node off for good.
func (d *Daemon) Logout() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := d.cli(ctx, "logout")
	if err != nil {
		return fmt.Errorf("tailscale logout: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// Close stops tailscaled.
func (d *Daemon) Close() error {
	select {
	case <-d.stop:
		return nil
	default:
	}
	close(d.stop)
	d.mu.Lock()
	cmd := d.cmd
	d.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-d.done:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-d.done
		}
	} else {
		<-d.done
	}
	_ = os.Remove(d.socket)
	return nil
}

// ownDir creates dir (0700, owned by uid/gid) below a traversable parent.
func ownDir(dir string, uid, gid uint32) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o711); err != nil {
		return err
	}
	_ = os.Chmod(parent, 0o711)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chown(dir, int(uid), int(gid))
}

// childEnv is the environment of tailscaled: no proxy variables (its packets
// go straight to the WAN, marked by the firewall), log uploads off.
func childEnv(home string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "HOME":
			continue
		}
		env = append(env, kv)
	}
	// no UPnP/NAT-PMP/PCP probes: they would be dropped by the firewall
	return append(env, "TS_NO_LOGS_NO_SUPPORT=true", "TS_DISABLE_PORTMAPPER=1", "HOME="+home)
}

type derpMapJSON struct {
	Regions map[string]struct {
		Nodes []struct {
			HostName string
			IPv4     string
		}
	}
}

// ParseDERPMap returns the IPv4 addresses of the DERP relays ("tailscale
// debug derp-map"); host names without an address are resolved with lookup.
func ParseDERPMap(b []byte, lookup func(string) []netip.Addr) ([]netip.Addr, error) {
	var m derpMapJSON
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("derp map: %w", err)
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) {
		if a.Is4() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, r := range m.Regions {
		for _, n := range r.Nodes {
			if n.IPv4 == "none" {
				continue
			}
			if a, err := netip.ParseAddr(n.IPv4); err == nil {
				add(a)
				continue
			}
			if n.HostName != "" && lookup != nil {
				for _, a := range lookup(n.HostName) {
					add(a)
				}
			}
		}
	}
	return out, nil
}

// DERPAddrs asks the running tailscaled for its DERP relays.
func (d *Daemon) DERPAddrs(lookup func(string) []netip.Addr) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, TailscalePath, "--socket="+d.socket, "debug", "derp-map").Output()
	if err != nil {
		return nil, err
	}
	return ParseDERPMap(out, lookup)
}

// Resolvers returns the IPv4 name servers of resolv.conf (tailscaled looks
// up the coordination server and the DERP relays there).
func Resolvers(path string) []netip.Addr {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() {
				out = append(out, a)
			}
		}
	}
	return out
}

// ControlHosts are the host names tailscaled must reach to log in.
func ControlHosts(loginServer string) []string {
	if loginServer == "" {
		return []string{"controlplane.tailscale.com", "login.tailscale.com"}
	}
	u, err := url.Parse(loginServer)
	if err != nil {
		return nil
	}
	return []string{u.Hostname()}
}

// lastLines joins the last n output lines of tailscaled (for the log).
func (d *Daemon) lastLines(n int) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.logTail
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

// killStale ends a tailscaled left over from an earlier MPVPN run (pid file
// of this instance, checked against its command line).
func killStale(pidFile, socket string) {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || !strings.Contains(string(cmdline), "tailscaled") || !strings.Contains(string(cmdline), socket) {
		_ = os.Remove(pidFile)
		return
	}
	slog.Warn("tailscale: ending a tailscaled left from an earlier run", "pid", pid)
	_ = syscall.Kill(pid, syscall.SIGTERM)
	for i := 0; i < 50; i++ {
		if syscall.Kill(pid, 0) != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	_ = os.Remove(pidFile)
}
