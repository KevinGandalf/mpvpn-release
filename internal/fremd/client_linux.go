//go:build linux

package fremd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// selfExe starts the wrapper (MPVPN's own binary; works after an update
// replaced the file, too).
var selfExe = "/proc/self/exe"

// planHook changes the plan of the next Start (tests).
var planHook func(*Plan)

// ErrMissing: the client is not installed.
var ErrMissing = errors.New("client not installed")

// Instance is one running client: namespace, supervised daemon, status.
type Instance struct {
	name  string
	cfg   *Config
	plan  Plan
	ns    *Namespace
	run   string // /run/mpvpn-fremd/<uplink>
	binds []Bind

	mu        sync.Mutex
	proc      *os.Process
	gen       int // counts daemon starts
	upDone    bool
	connected bool
	lastErr   string
	logTail   []string
	started   time.Time
	stop      chan struct{}
	done      chan struct{}
	kick      chan struct{} // restart the client now (after a login)
	needLogin bool
	login     *loginRun
	kx        string // key exchange the client reports (Plan.KeyExchange)
	pq        bool
}

// Status is what the admin UI and the shell show.
type Status struct {
	Running   bool      `json:"running"`
	Connected bool      `json:"connected"`
	Setup     bool      `json:"setup_done"`
	Error     string    `json:"error,omitempty"`
	Since     time.Time `json:"since,omitempty"`
	Namespace string    `json:"namespace"`
	Log       []string  `json:"log,omitempty"`
	// NeedsLogin: the client said it is not logged in (admin UI: "Anmelden").
	NeedsLogin bool        `json:"needs_login,omitempty"`
	CanLogin   bool        `json:"can_login,omitempty"`
	Login      *LoginState `json:"login,omitempty"`
	// KeyExchange: how the client's tunnel exchanges keys, where the client
	// tells (NordVPN status) or the protocol fixes it (Dausos); PQ: hybrid
	// post-quantum.
	KeyExchange string `json:"key_exchange,omitempty"`
	PQ          bool   `json:"pq,omitempty"`
}

// runSpec lets "mpvpn -client-run" start commands in a running client's
// namespace with the same mounts and environment.
type runSpec struct {
	NS    string   `json:"ns"`
	Binds []Bind   `json:"binds"`
	Env   []string `json:"env"`
	Path  []string `json:"path"`
}

// Start sets up the namespace of uplink name and starts its client.
// resolvers are the name servers the client uses before its tunnel is up
// (the host's upstream resolvers). onNS is called once the namespace exists
// and before the client starts (host firewall).
func Start(name string, c *Config, resolvers []netip.Addr, onNS func(*Namespace)) (*Instance, error) {
	p := PlanFor(name, c)
	if planHook != nil {
		planHook(&p)
	}
	if len(p.Daemon) == 0 {
		return nil, errors.New("client uplink: no command")
	}
	if _, err := os.Stat(p.Daemon[0]); err != nil {
		return nil, fmt.Errorf("%w: %s missing – install it in the admin UI (Verbindung → Anbieter-Client) or see docs/fremd-client.md", ErrMissing, p.Daemon[0])
	}
	if p.Glibc && isMusl() && !glibcLoader() {
		// gcompat (Alpine) – e.g. after a reboot of a system that lost it
		var pkgs []string
		if pk := Packages[c.Preset]; pk != nil {
			pkgs = pk.Apk
		}
		if len(pkgs) == 0 {
			pkgs = []string{"gcompat"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		err := apkAdd(ctx, pkgs...)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("%w: the client needs gcompat (%v)", ErrMissing, err)
		}
	}
	for _, b := range p.Binds {
		if strings.HasPrefix(b.Src, DataDir) {
			continue // created below
		}
		if _, err := os.Stat(b.Src); err != nil {
			return nil, fmt.Errorf("%w: %s missing", ErrMissing, b.Src)
		}
	}
	for _, l := range p.Links {
		if _, err := os.Lstat(l.Dst); err != nil {
			if err := os.Symlink(l.Src, l.Dst); err != nil {
				slog.Warn("client uplink: cannot create link", "uplink", name, "link", l.Dst, "error", err)
			}
		}
	}
	data := uplinkDir(name)
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	for _, sd := range p.Seed {
		if err := seedDir(sd.Src, sd.Dst); err != nil {
			slog.Warn("client uplink: cannot copy the client's data", "uplink", name, "from", sd.Src, "error", err)
		}
	}
	run := runDir(name)
	if err := os.MkdirAll(filepath.Join(run, "run"), 0o755); err != nil {
		return nil, err
	}
	for _, d := range p.RunDirs {
		if err := os.MkdirAll(filepath.Join(run, "run", d), 0o750); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(run, "resolv.conf"), []byte(resolvConf(resolvers)), 0o644); err != nil {
		return nil, err
	}
	ns, err := CreateNamespace(name)
	if err != nil {
		return nil, fmt.Errorf("client uplink %s: %w", name, err)
	}
	if p.Prepare != nil {
		if err := p.Prepare(ns.Peer); err != nil {
			_ = ns.Close()
			return nil, fmt.Errorf("client uplink %s: %w", name, err)
		}
	}
	i := &Instance{name: name, cfg: c, plan: p, ns: ns, run: run, stop: make(chan struct{}), done: make(chan struct{}), kick: make(chan struct{}, 1)}
	// /run first: /etc/resolv.conf may be a link into /run (systemd-resolved)
	i.binds = append([]Bind{
		{Src: filepath.Join(run, "run"), Dst: "/run"},
		{Src: filepath.Join(run, "resolv.conf"), Dst: "/etc/resolv.conf"},
	}, p.Binds...)
	spec, _ := json.Marshal(runSpec{NS: ns.Name, Binds: i.binds, Env: p.Env, Path: p.Path})
	_ = os.WriteFile(filepath.Join(run, "spec.json"), spec, 0o600)
	if onNS != nil {
		onNS(ns)
	}
	go i.supervise()
	go i.watch()
	return i, nil
}

// glibcLoader: a glibc program can start (gcompat installed on musl).
func glibcLoader() bool {
	for _, p := range []string{"/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1", "/lib/ld-linux-armhf.so.3"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// seedDir copies the files of src into dst when dst does not exist yet.
func seedDir(src, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		f, err := os.Open(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		err = writeAtomic(filepath.Join(dst, e.Name()), f, 0o644)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func resolvConf(rs []netip.Addr) string {
	var b strings.Builder
	b.WriteString("# written by MPVPN for a client namespace\n")
	n := 0
	for _, r := range rs {
		if r.Is4() && !r.IsLoopback() {
			fmt.Fprintf(&b, "nameserver %s\n", r)
			n++
		}
	}
	if n == 0 {
		b.WriteString("nameserver 9.9.9.9\nnameserver 149.112.112.112\n")
	}
	return b.String()
}

// Namespace of the client (for dials).
func (i *Instance) Namespace() *Namespace { return i.ns }

// Plan of the client.
func (i *Instance) Plan() Plan { return i.plan }

func baseEnv() []string {
	return []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=dumb", "LANG=C.UTF-8"}
}

// command builds a command that runs argv in the client's namespaces.
func command(name string, env []string, bindList []Bind, argv []string) (*exec.Cmd, error) {
	w, err := wrapCommand(bindList, argv)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(selfExe)
	cmd.Args = []string{"mpvpn-client[" + name + "]"}
	cmd.Env = append(append(baseEnv(), env...), w)
	// Pdeathsig: the client goes when MPVPN dies; an orphan would keep the
	// namespace busy and confuse the next start.
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS, Setpgid: true, Pdeathsig: syscall.SIGTERM}
	return cmd, nil
}

func (i *Instance) cmd(argv []string) (*exec.Cmd, error) {
	return command(i.name, i.plan.Env, i.binds, argv)
}

// step runs one control command (timeout 60 s) and returns its output.
func (i *Instance) step(argv []string, stdin ...string) (string, error) {
	cmd, err := i.cmd(argv)
	if err != nil {
		return "", err
	}
	var out limitedBuf
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Stdin = nil
	if len(stdin) > 0 && stdin[0] != "" {
		cmd.Stdin = strings.NewReader(stdin[0])
	}
	timer := time.AfterFunc(60*time.Second, func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	})
	defer timer.Stop()
	err = i.ns.Run(cmd, nil)
	return redact(out.String(), i.plan.Secret), err
}

func redact(s, secret string) string {
	s = strings.TrimSpace(s)
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "•••")
	}
	s = squeezeRepeats(s)
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	return s
}

func (i *Instance) supervise() {
	defer close(i.done)
	backoff := 2 * time.Second
	for {
		i.setup()
		started := time.Now()
		err := i.runDaemon()
		select {
		case <-i.stop:
			return
		default:
		}
		if time.Since(started) > 2*time.Minute {
			backoff = 2 * time.Second
		}
		last, l := i.lastLines(5), i.lastLines(1)
		i.mu.Lock()
		i.lastErr = fmt.Sprintf("client ended: %v", err)
		if l != "" {
			i.lastErr += ": " + l // the client's (or the wrapper's) last words
		}
		if i.plan.LoginNeeded != "" && strings.Contains(strings.ToLower(last), i.plan.LoginNeeded) {
			i.needLogin = true
			i.lastErr = "not logged in – log in in the admin UI (Anmelden)"
		}
		i.mu.Unlock()
		slog.Warn("client uplink: client ended – restarting", "uplink", i.name, "error", err, "in", backoff, "last_output", last)
		select {
		case <-i.stop:
			return
		case <-i.kick:
			backoff = 2 * time.Second
		case <-time.After(backoff):
		}
		if backoff < 2*time.Minute {
			backoff *= 2
		}
	}
}

func setupStamp(name string) string { return filepath.Join(uplinkDir(name), ".mpvpn-setup") }

// setup runs the plan's Setup steps – once per set of steps: they are
// settings the client keeps in its data directory, and some clients take
// long for every command when their servers are not reachable.
func (i *Instance) setup() {
	if len(i.plan.Setup) == 0 {
		return
	}
	var all []string
	for _, s := range i.plan.Setup {
		all = append(all, strings.Join(s.Args, "\x00"))
	}
	want := strings.Join(all, "\n")
	stamp := setupStamp(i.name)
	if b, err := os.ReadFile(stamp); err == nil && string(b) == want {
		return
	}
	ok := true
	for _, s := range i.plan.Setup {
		if out, err := i.step(s.Args, s.Stdin); err != nil && !(s.OKIf != "" && strings.Contains(out, s.OKIf)) {
			ok = false
			slog.Warn("client uplink: setup step failed", "uplink", i.name, "step", redact(strings.Join(s.Args[1:], " "), i.plan.Secret), "error", err, "out", out)
		}
	}
	if ok {
		_ = os.WriteFile(stamp, []byte(want), 0o600)
	}
}

func (i *Instance) runDaemon() error {
	cmd, err := i.cmd(i.plan.Daemon)
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	go i.collect(pr)
	err = i.ns.Run(cmd, func(p *os.Process) {
		i.mu.Lock()
		i.proc = p
		i.gen++
		gen := i.gen
		i.upDone, i.connected = false, false
		i.started = time.Now()
		i.mu.Unlock()
		_ = os.WriteFile(filepath.Join(i.run, "pid"), []byte(fmt.Sprintf("%d\n", p.Pid)), 0o600)
		slog.Info("client uplink: client started", "uplink", i.name, "preset", i.cfg.Preset, "namespace", i.ns.Name, "pid", p.Pid)
		go i.bringUp(gen)
	})
	pw.Close()
	i.mu.Lock()
	i.proc = nil
	i.upDone, i.connected = false, false
	i.mu.Unlock()
	return err
}

// collect keeps the last lines of the client's output.
func (i *Instance) collect(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := redact(sc.Text(), i.plan.Secret)
		i.mu.Lock()
		i.logTail = append(i.logTail, line)
		if len(i.logTail) > 300 {
			i.logTail = i.logTail[len(i.logTail)-300:]
		}
		i.mu.Unlock()
	}
	_, _ = io.Copy(io.Discard, r)
}

func (i *Instance) lastLines(n int) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.logTail) < n {
		n = len(i.logTail)
	}
	return strings.Join(i.logTail[len(i.logTail)-n:], " | ")
}

func (i *Instance) current(gen int) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.gen == gen && i.proc != nil
}

// bringUp runs the plan's Up steps once the daemon runs (login, settings,
// connect), retried with backoff until all succeed.
func (i *Instance) bringUp(gen int) {
	if len(i.plan.Up) == 0 {
		i.mu.Lock()
		i.upDone = true
		i.mu.Unlock()
		return
	}
	wait := 3 * time.Second
	for {
		select {
		case <-i.stop:
			return
		case <-time.After(wait):
		}
		if !i.current(gen) {
			return
		}
		var failed error
		for _, s := range i.plan.Up {
			out, err := i.step(s.Args, s.Stdin)
			if err != nil && !(s.OKIf != "" && strings.Contains(strings.ToLower(out), strings.ToLower(s.OKIf))) {
				failed = fmt.Errorf("%s: %v: %s", redact(strings.Join(s.Args[1:], " "), i.plan.Secret), err, out)
				break
			}
		}
		if failed == nil {
			i.mu.Lock()
			i.upDone = true
			i.lastErr = ""
			i.mu.Unlock()
			slog.Info("client uplink: client set up", "uplink", i.name)
			return
		}
		i.mu.Lock()
		i.lastErr = failed.Error()
		i.mu.Unlock()
		slog.Warn("client uplink: setting up the client failed – retrying", "uplink", i.name, "error", failed, "in", wait)
		if wait < 2*time.Minute {
			wait *= 2
		}
	}
}

// watch keeps the namespace's firewall loaded and asks the client whether
// it is connected (tun mode).
func (i *Instance) watch() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-i.stop:
			return
		case <-t.C:
		}
		if !i.ns.FirewallLoaded() {
			slog.Warn("client uplink: firewall of the namespace was removed – loading it again", "uplink", i.name)
			if err := i.ns.LoadFirewall(); err != nil {
				slog.Error("client uplink: namespace firewall", "uplink", i.name, "error", err)
			}
		}
		i.mu.Lock()
		running, up := i.proc != nil, i.upDone
		i.mu.Unlock()
		if !running || len(i.plan.Ready) == 0 {
			continue
		}
		out, err := i.step(i.plan.Ready)
		ok := err == nil && up && strings.Contains(out, i.plan.ReadyMatch)
		i.mu.Lock()
		if ok != i.connected {
			slog.Info("client uplink: client connection", "uplink", i.name, "connected", ok)
		}
		i.connected = ok
		if ok && i.plan.KeyExchange != nil {
			i.kx, i.pq = i.plan.KeyExchange(out)
		}
		i.mu.Unlock()
	}
}

// Ready returns nil when connections may go through the client: it runs,
// is set up and – where the preset can tell – connected.
func (i *Instance) Ready() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	switch {
	case i.proc == nil:
		if i.lastErr != "" {
			return fmt.Errorf("client not running (%s)", i.lastErr)
		}
		return errors.New("client not running")
	case !i.upDone:
		if i.lastErr != "" {
			return fmt.Errorf("client not set up yet (%s)", i.lastErr)
		}
		return errors.New("client not set up yet")
	case len(i.plan.Ready) > 0 && !i.connected:
		return errors.New("client not connected")
	}
	return nil
}

// Status for the admin UI and the shell.
func (i *Instance) Status() Status {
	i.mu.Lock()
	defer i.mu.Unlock()
	st := Status{Running: i.proc != nil, Setup: i.upDone, Error: i.lastErr, Namespace: i.ns.Name, NeedsLogin: i.needLogin, CanLogin: len(i.plan.Login) > 0}
	if i.login != nil {
		ls := i.login.state()
		st.Login = &ls
	}
	st.Connected = st.Running && st.Setup && (len(i.plan.Ready) == 0 || i.connected)
	switch {
	case !st.Connected:
	case i.plan.FixedKX != "":
		st.KeyExchange, st.PQ = i.plan.FixedKX, i.plan.FixedPQ
	case i.kx != "":
		st.KeyExchange, st.PQ = i.kx, i.pq
	}
	if st.Running {
		st.Since = i.started
	}
	n := len(i.logTail)
	if n > 5 {
		n = 5
	}
	st.Log = append([]string(nil), i.logTail[len(i.logTail)-n:]...)
	return st
}

// Dial opens a connection through the client (tun mode).
func (i *Instance) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return i.ns.Dial(ctx, network, addr, i.plan.DNS)
}

// Close stops the client and removes its namespace.
func (i *Instance) Close() error {
	select {
	case <-i.stop:
		return nil
	default:
	}
	close(i.stop)
	i.mu.Lock()
	p := i.proc
	i.mu.Unlock()
	if p != nil {
		_ = syscall.Kill(-p.Pid, syscall.SIGTERM)
		select {
		case <-i.done:
		case <-time.After(8 * time.Second):
			_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
			<-i.done
		}
	} else {
		<-i.done
	}
	_ = os.Remove(filepath.Join(i.run, "spec.json"))
	_ = os.Remove(filepath.Join(i.run, "pid"))
	return i.ns.Close()
}

// RunCLI runs argv in the namespace of a running client uplink, with the
// terminal attached (log in, ask the client for its status). argv[0] is
// looked up in the client's directories first.
func RunCLI(uplink string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return errors.New("no command")
	}
	b, err := os.ReadFile(filepath.Join(runDir(uplink), "spec.json"))
	if err != nil {
		return fmt.Errorf("client uplink %s is not running here (%v)", uplink, err)
	}
	var s runSpec
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if !strings.Contains(argv[0], "/") {
		found := ""
		for _, d := range append(append([]string(nil), s.Path...), BinDir) {
			if p := filepath.Join(d, argv[0]); fileExists(p) {
				found = p
				break
			}
		}
		if found == "" {
			if p, err := exec.LookPath(argv[0]); err == nil {
				found = p
			} else {
				return fmt.Errorf("%s not found", argv[0])
			}
		}
		argv = append([]string{found}, argv[1:]...)
	}
	fd, err := unix.Open(filepath.Join("/run/netns", s.NS), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("namespace %s: %w", s.NS, err)
	}
	ns := &Namespace{Name: s.NS, fd: fd}
	defer unix.Close(fd)
	cmd, err := command(uplink, s.Env, s.Binds, argv)
	if err != nil {
		return err
	}
	cmd.SysProcAttr.Setpgid = false // keep the terminal (Ctrl-C)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return ns.Run(cmd, nil)
}

// limitedBuf keeps at most 64 KiB of output.
type limitedBuf struct {
	mu sync.Mutex
	b  []byte
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := 64<<10 - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}

func (l *limitedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}

// squeezeRepeats folds a line repeated over and over (a client asking the
// same question in a loop) into one line and a count, so the error on the
// status card stays readable.
func squeezeRepeats(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	for k := 0; k < len(lines); {
		n := 1
		for k+n < len(lines) && lines[k+n] == lines[k] {
			n++
		}
		if n > 2 {
			out = append(out, fmt.Sprintf("%s (×%d)", lines[k], n))
		} else {
			out = append(out, lines[k:k+n]...)
		}
		k += n
	}
	return strings.Join(out, "\n")
}
