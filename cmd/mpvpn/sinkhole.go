package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// sinkholeDir is where the downloaded block lists are cached.
func sinkholeDir(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Admin.DBPath), "sinkhole")
}

// uplinkDialer connects through the first healthy uplink that works, never
// through the WAN.
func uplinkDialer(ups *uplink.Set) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		err := sinkhole.ErrNoUplink
		for _, u := range ups.Snapshot() {
			if !u.Healthy() {
				continue
			}
			// a tunnel that does not answer must not use up the time of the others
			dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			c, e := u.DialContext(dctx, network, addr)
			cancel()
			if e == nil {
				return c, nil
			}
			err = fmt.Errorf("%s: %w", u.Name(), e)
			if ctx.Err() != nil {
				break
			}
		}
		return nil, err
	}
}

// runSinkholeCLI shows the blocker's lists and, with check (NAME or NAME@IP),
// whether a name is blocked. It reads the settings and the cached lists of the
// service; exit code 3 = blocked.
func runSinkholeCLI(cfgPath, check string) int {
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	if cfg.Admin.Enabled {
		dbPath := adminDBPath(cfgPath, "")
		if dbPath == "" {
			dbPath = cfg.Admin.DBPath
		}
		if _, err := os.Stat(dbPath); err == nil {
			db, err := store.Open(dbPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "admin database:", err)
				return 1
			}
			defer db.Close()
			if key, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey); err == nil {
				db.SetMasterKey(key)
			}
			applyStoredSettings(db, cfg)
		}
	}
	e := sinkhole.New(sinkholeDir(cfg), nil)
	e.Configure(cfg.DNS.Sinkhole)
	e.LoadCache()
	if check == "" {
		st := e.Status()
		if !st.Active {
			fmt.Println("DNS blocker: off (switch on: -set dns_sinkhole=yes)")
			return 0
		}
		fmt.Printf("DNS blocker: on (general: %s, own entries for %d devices/networks)\n", yesNoWord(cfg.DNS.Sinkhole.Enabled), len(cfg.DNS.Sinkhole.Targets))
		for _, l := range st.Lists {
			fmt.Printf("%-40s %8d names  %s %s\n", l.Name, l.Entries, l.FetchedAt, l.Error)
		}
		return 0
	}
	name, ip, hasIP := strings.Cut(check, "@")
	var src netip.Addr
	if hasIP {
		if src, err = netip.ParseAddr(ip); err != nil {
			fmt.Fprintln(os.Stderr, "-sinkhole-check NAME@IP:", err)
			return 2
		}
	}
	names, err := sinkhole.ParseNames(name)
	if err != nil || len(names) != 1 {
		fmt.Fprintln(os.Stderr, "-sinkhole-check: one domain name, e.g. ads.example.com")
		return 2
	}
	id := 0
	if v := vlan.NewPolicy(cfg.VLANs, dhcp.DefaultInterface).Lookup(src); v != nil {
		id = v.ID
	}
	p := e.Policy(src, id, false)
	if p == nil {
		fmt.Println("not blocked: the DNS blocker is off for this client")
		return 0
	}
	switch v := p.Check(names[0]); {
	case v.Allowed:
		fmt.Println("not blocked: exception", v.Rule)
	case v.Blocked && v.List == "":
		fmt.Println("blocked: own entry", v.Rule)
		return 3
	case v.Blocked:
		fmt.Printf("blocked: %s (%s)\n", v.Rule, v.List)
		return 3
	default:
		fmt.Println("not blocked: on no list")
	}
	return 0
}

func yesNoWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
