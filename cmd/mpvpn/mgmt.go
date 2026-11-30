package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// mgmtLock: the admin UI answers only the management tunnel (set by
// applyMgmt, read by inputGuard).
var mgmtLock atomic.Bool

func adminPort(c *config.Config) int {
	_, p, err := net.SplitHostPort(c.Admin.Listen)
	if err != nil {
		return 8443
	}
	n, _ := strconv.Atoi(p)
	return n
}

// mgmtConfig builds the management tunnel config from the live settings.
func mgmtConfig(c *config.Config, db *store.Store) (mgmtwg.Config, error) {
	m := c.Admin.ManagementWG.WithDefaults()
	return mgmtwg.FromSettings(db, m.Enabled, m.Port, m.Address, m.Endpoint, adminPort(c), stack.PolicyMark)
}

// applyMgmt starts/updates/stops the management tunnel and the LAN lock of
// the admin UI. The lock needs at least one device: a box without devices
// would otherwise lock everyone out.
func applyMgmt(s *mgmtwg.Server, c *config.Config, db *store.Store) {
	if s == nil || db == nil {
		return
	}
	mc, err := mgmtConfig(c, db)
	if err == nil {
		err = s.Apply(mc)
	}
	if err != nil {
		slog.Error("management tunnel", "error", err)
	}
	lock := mc.Enabled && err == nil && !c.Admin.ManagementWG.LANOn() && len(mc.Peers) > 0
	if !c.Admin.ManagementWG.LANOn() && !lock {
		slog.Warn("admin UI stays reachable from the LAN: the LAN lock needs the management tunnel running with at least one device")
	}
	mgmtLock.Store(lock)
}

// runMgmtCLI: mpvpn-pro -mgmt-add NAME | -mgmt-list | -mgmt-remove NAME
func runMgmtCLI(cfgPath, add, remove string, list bool) int {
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
	key, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "master key:", err)
		return 1
	}
	db.SetMasterKey(key)
	applyStoredSettings(db, cfg)
	mc, err := mgmtConfig(cfg, db)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	changed := false
	switch {
	case add != "":
		p, file, err := mgmtwg.AddPeer(db, mc, add)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		_ = db.LogAudit("create", "mgmt_wg", p.Name, "management device added from the shell")
		fmt.Print(file)
		if !cfg.Admin.ManagementWG.Enabled {
			fmt.Fprintln(os.Stderr, "note: the management tunnel is off – mpvpn-pro -set mgmt_wg=yes")
		}
		changed = true
	case remove != "":
		if err := mgmtwg.RemovePeer(db, remove); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		_ = db.LogAudit("delete", "mgmt_wg", remove, "management device removed from the shell")
		fmt.Println("removed", remove)
		changed = true
	case list:
		m := cfg.Admin.ManagementWG.WithDefaults()
		pub, _ := mgmtwg.PublicKey(mc.PrivateKey)
		fmt.Printf("management tunnel: %v, UDP %d, %s, LAN access to the admin UI: %v\nbox key: %s\n", m.Enabled, m.Port, m.Address, m.LANOn(), pub)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DEVICE\tADDRESS\tADDED")
		for _, p := range mgmtwg.Peers(db) {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", p.Name, p.IP, p.Created.Format(time.DateOnly))
		}
		tw.Flush()
	}
	if changed {
		for _, pid := range runningMPVPN() {
			_ = syscall.Kill(pid, syscall.SIGHUP)
		}
	}
	return 0
}
