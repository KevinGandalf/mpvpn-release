package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// rwConfig builds the road-warrior server config from the live settings.
func rwConfig(c *config.Config, db *store.Store) (mgmtwg.Config, error) {
	r := c.RoadWarrior.WithDefaults()
	return mgmtwg.RWFromSettings(db, mgmtwg.RWOptions{Enabled: r.Enabled, Port: r.Port, Address: r.Address, Endpoint: r.Endpoint,
		MTU: r.MTU, DNS: r.DNS, Keepalive: r.Keepalive, Mark: stack.PolicyMark})
}

// applyRW starts/updates/stops the road-warrior access. Its devices get
// internet only through the tunnel, which needs capture mode: without it the
// firewall keeps them off the WAN, so they would have no internet at all.
func applyRW(s *mgmtwg.Server, c *config.Config, db *store.Store) {
	if s == nil || db == nil {
		return
	}
	rc, err := rwConfig(c, db)
	if m := c.Admin.ManagementWG.WithDefaults(); err == nil && rc.Enabled && m.Enabled {
		if mp, perr := netip.ParsePrefix(m.Address); perr == nil && mp.Masked().Overlaps(rc.Address.Masked()) {
			err = fmt.Errorf("network %s overlaps the management network %s", rc.Address, m.Address)
		} else if m.Port == rc.Port {
			err = fmt.Errorf("UDP port %d is used by the management tunnel", rc.Port)
		}
		if err != nil {
			_ = s.Apply(mgmtwg.Config{Interface: mgmtwg.RWInterface})
		}
	}
	if err == nil {
		err = s.Apply(rc)
	}
	if err != nil {
		slog.Error("road-warrior access", "error", err)
		return
	}
	if rc.Enabled && !c.TUN.CaptureDefault {
		slog.Warn("road-warrior access: tun.capture_default_route is off – its devices reach the box, but not the internet (the firewall never lets them out past the tunnel)")
	}
}

// guardRW adds the road-warrior parts of the input guard.
func guardRW(g *stack.InputGuard, c *config.Config) {
	if c.Admin.ManagementWG.Enabled {
		g.InboundUDP = append(g.InboundUDP, c.Admin.ManagementWG.WithDefaults().Port)
	}
	if r := c.RoadWarrior.WithDefaults(); r.Enabled {
		g.RoadWarrior, g.RoadWarriorLAN = mgmtwg.RWInterface, r.LANAccess
		g.InboundUDP = append(g.InboundUDP, r.Port)
	}
}

// runRWCLI: mpvpn-pro -rw-add NAME | -rw-list | -rw-remove NAME
func runRWCLI(cfgPath, add, remove string, list bool) int {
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
	rc, err := rwConfig(cfg, db)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	changed := false
	switch {
	case add != "":
		p, file, err := mgmtwg.RWAddPeer(db, rc, add)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		_ = db.LogAudit("create", "rw_wg", p.Name, "road-warrior device added from the shell")
		fmt.Print(file)
		if !cfg.RoadWarrior.Enabled {
			fmt.Fprintln(os.Stderr, "note: the road-warrior access is off – mpvpn-pro -set rw_wg=yes")
		}
		if cfg.RoadWarrior.Endpoint == "" {
			fmt.Fprintln(os.Stderr, "note: no public name set – mpvpn-pro -set rw_wg_endpoint=home.example.org, or edit Endpoint in the file")
		}
		changed = true
	case remove != "":
		if err := mgmtwg.RWRemovePeer(db, remove); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		_ = db.LogAudit("delete", "rw_wg", remove, "road-warrior device removed from the shell")
		fmt.Println("removed", remove)
		changed = true
	case list:
		r := cfg.RoadWarrior.WithDefaults()
		pub, _ := mgmtwg.PublicKey(rc.PrivateKey)
		fmt.Printf("road-warrior access: %v, UDP %d, %s, MTU %d, LAN access: %v\nbox key: %s\n", r.Enabled, r.Port, r.Address, r.MTU, r.LANAccess, pub)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DEVICE\tADDRESS\tPSK\tADDED")
		for _, p := range mgmtwg.RWPeers(db) {
			psk := "no"
			if p.PSK != "" {
				psk = "yes"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, p.IP, psk, p.Created.Format(time.DateOnly))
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
