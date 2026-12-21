package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/web"
)

// Tailscale/Headscale (docs/tailscale.md): the exit node of the box (section
// tailscale, settings tailscale_*) and the firewall marks for it and for the
// Tailscale uplinks. The uplinks themselves are started by the uplink set.

// tailscaleKeySecret: the exit node's pre-auth key in the admin database.
const tailscaleKeySecret = web.TailscaleKeySecret

// ExitInterface is the kernel interface of the exit node's tailscaled.
const tsExitInterface = "tailscale0"

type tsRuntime struct {
	mu          sync.Mutex
	uplinkUID   uint32
	uplinkPorts []int
	uplinkAllow []netip.Addr
	uplinkDNS   []netip.Addr
	exit        *tailnet.Daemon
	exitOpt     tailnet.Options
	exitUp      tailnet.UpOptions
	fw          stack.TailnetFirewall
	lastErr     string
}

var tsRT = &tsRuntime{}

// initTailscale sets where the uplinks keep their state and lets the uplinks
// report their user to the firewall.
func initTailscale(cfg *config.Config) {
	uplink.TailscaleStateDir = tailnet.StateDir
	uplink.TailscaleEphemeral = cfg.Admin.Ramdisk
	uplink.OnTailscaleFirewall = tsRT.setUplinks
}

// setUplinks: what the tailscaled of the Tailscale uplinks may reach.
func (r *tsRuntime) setUplinks(uid uint32, ports []int, allow, dns []netip.Addr) {
	r.mu.Lock()
	r.uplinkUID, r.uplinkPorts, r.uplinkAllow, r.uplinkDNS = uid, ports, allow, dns
	r.mu.Unlock()
	r.applyFirewall()
}

func (r *tsRuntime) applyFirewall() {
	r.mu.Lock()
	f := r.fw
	f.UplinkUID, f.UplinkPorts, f.UplinkAllow, f.UplinkDNS = r.uplinkUID, r.uplinkPorts, r.uplinkAllow, r.uplinkDNS
	r.mu.Unlock()
	if err := stack.SetTailnet(f); err != nil {
		slog.Error("tailscale: firewall", "error", err)
	}
}

// tsAuthKey: from the config file, else the encrypted secret.
func tsAuthKey(c *config.Config, db *store.Store) string {
	if c.Tailscale.AuthKey != "" {
		return c.Tailscale.AuthKey
	}
	if db != nil {
		k, _ := db.GetSecret(tailscaleKeySecret)
		return k
	}
	return ""
}

// Apply starts, reconfigures or stops the exit node.
func (r *tsRuntime) Apply(c *config.Config, db *store.Store) {
	t := c.Tailscale.WithDefaults()
	stop := func() {
		r.mu.Lock()
		d := r.exit
		r.exit = nil
		r.fw = stack.TailnetFirewall{}
		r.mu.Unlock()
		if d != nil {
			_ = d.Close()
			slog.Info("tailscale: exit node stopped")
		}
		r.applyFirewall()
	}
	if !t.Enabled {
		r.setErr("")
		stop()
		return
	}
	if !c.TUN.CaptureDefault {
		// Without capture the devices' traffic would leave the box in clear.
		r.setErr("the exit node needs tun.capture_default_route: true (traffic of the tailnet must go into the tunnel)")
		slog.Error("tailscale: exit node not started", "reason", r.Err())
		stop()
		return
	}
	state := ""
	if !t.Ephemeral && !c.Admin.Ramdisk {
		state = filepath.Join(tailnet.StateDir, "exit")
	}
	opt := tailnet.Options{Name: "exit", StateDir: state, Tun: tsExitInterface, Port: t.Port}
	up := tailnet.UpOptions{
		LoginServer: t.LoginServer, AuthKey: tsAuthKey(c, db), Hostname: t.Hostname,
		AdvertiseExitNode: t.ExitNodeOn(), AdvertiseRoutes: t.Routes, NetfilterOff: true,
	}
	fw := stack.TailnetFirewall{ExitIface: tsExitInterface, SNAT: t.SNATOn() && len(t.Routes) > 0}
	if t.AdminAccess {
		ssh := 22
		if c.SSH.Managed && c.SSH.Port != 0 {
			ssh = c.SSH.Port
		}
		fw.AdminPorts = []int{adminPort(c), ssh}
	}
	// firewall first: tailscaled's packets must be allowed out before it starts
	r.mu.Lock()
	r.fw = fw
	d, sameOpt, sameUp := r.exit, reflect.DeepEqual(r.exitOpt, opt), reflect.DeepEqual(r.exitUp, up)
	r.mu.Unlock()
	r.applyFirewall()
	if d != nil && sameOpt {
		if !sameUp {
			r.mu.Lock()
			r.exitUp = up
			r.mu.Unlock()
			go func() {
				if err := d.Reconfigure(up); err != nil {
					r.setErr(err.Error())
					slog.Error("tailscale: exit node settings", "error", err)
				} else {
					r.setErr("")
				}
			}()
		}
		return
	}
	if d != nil {
		_ = d.Close()
	}
	nd, err := tailnet.Start(opt, up)
	r.mu.Lock()
	r.exit, r.exitOpt, r.exitUp = nd, opt, up
	r.mu.Unlock()
	if err != nil {
		r.setErr(err.Error())
		slog.Error("tailscale: exit node", "error", err)
		r.mu.Lock()
		r.fw = stack.TailnetFirewall{}
		r.mu.Unlock()
		r.applyFirewall()
		return
	}
	r.setErr("")
	slog.Info("tailscale: exit node starting", "server", orTailscale(t.LoginServer), "hostname", t.Hostname, "exit_node", t.ExitNodeOn(), "routes", strings.Join(t.Routes, ","), "ephemeral", state == "")
}

func orTailscale(s string) string {
	if s == "" {
		return "Tailscale"
	}
	return s
}

func (r *tsRuntime) setErr(s string) {
	r.mu.Lock()
	r.lastErr = s
	r.mu.Unlock()
}

// Err is the last error of the exit node ("" = none).
func (r *tsRuntime) Err() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

// Status of the exit node for the admin UI (nil: off).
func (r *tsRuntime) Status() (tailnet.Status, bool) {
	r.mu.Lock()
	d := r.exit
	r.mu.Unlock()
	if d == nil {
		return tailnet.Status{}, false
	}
	return d.Status(), true
}

// Logout logs the exit node out of the tailnet.
func (r *tsRuntime) Logout() error {
	r.mu.Lock()
	d := r.exit
	r.mu.Unlock()
	if d == nil {
		return fmt.Errorf("the exit node is not running")
	}
	return d.Logout()
}

// Close stops the exit node (service stop). The node stays registered.
func (r *tsRuntime) Close() {
	r.mu.Lock()
	d := r.exit
	r.exit = nil
	r.mu.Unlock()
	if d != nil {
		_ = d.Close()
	}
}

// runTailscaleCLI: mpvpn-pro -tailscale-key KEY|- | -tailscale-status
func runTailscaleCLI(cfgPath, key string, status bool) int {
	if status {
		return tailscaleStatusCLI()
	}
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	dbPath := adminDBPath(cfgPath, "")
	if dbPath == "" {
		dbPath = cfg.Admin.DBPath
	}
	db, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "admin database:", err)
		return 1
	}
	defer db.Close()
	mk, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "master key:", err)
		return 1
	}
	db.SetMasterKey(mk)
	if key == "-" {
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, 4096)).ReadString('\n')
		if err != nil && err != io.EOF {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		key = line
	}
	key = strings.TrimSpace(key)
	if key == "none" {
		key = ""
	} else if err := tailnet.ValidAuthKey(key); err != nil || key == "" {
		fmt.Fprintln(os.Stderr, "tailscale key: pre-auth key (Headscale: headscale preauthkeys create …; Tailscale: admin console → Settings → Keys), or none to remove it")
		return 2
	}
	if err := db.SetSecret(tailscaleKeySecret, key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = db.LogAudit("update", "tailscale", "auth_key", "exit node pre-auth key changed from the shell")
	if key == "" {
		fmt.Println("tailscale: pre-auth key removed")
	} else {
		fmt.Println("tailscale: pre-auth key stored (encrypted)")
	}
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	return 0
}

// tailscaleStatusCLI prints "tailscale status" of every running instance
// (exit node and Tailscale uplinks), found by their sockets.
func tailscaleStatusCLI() int {
	socks, _ := filepath.Glob(filepath.Join(tailnet.RunDir, "*", "tailscaled.sock"))
	sort.Strings(socks)
	if len(socks) == 0 {
		fmt.Println("tailscale: no tailscaled of MPVPN running (exit node off, no Tailscale uplink)")
		return 0
	}
	for _, s := range socks {
		name := filepath.Base(filepath.Dir(s))
		fmt.Printf("== %s\n", strings.Replace(name, "uplink-", "uplink ", 1))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, tailnet.TailscalePath, "--socket="+s, "status").CombinedOutput()
		cancel()
		fmt.Print(string(out))
		if err != nil {
			fmt.Println("  (", err, ")")
		}
		fmt.Println()
	}
	return 0
}
