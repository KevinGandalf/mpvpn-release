package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/ipv6ra"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/KevinGandalf/mpvpn-Full/internal/web"
)

// ramdiskRelease exists only on the RAM-disk image.
const ramdiskRelease = "/etc/mpvpn-ramdisk-release"

// watchIPv6Routers starts the watch for routers that hand out IPv6 (nil: off).
// It matters only when the box is a gateway. The RAM-disk image does not have
// it yet. docs/leak-schutz.md.
func watchIPv6Routers(c *config.Config, n *netRuntime) web.IPv6Watch {
	if _, err := os.Stat(ramdiskRelease); err == nil || !c.TUN.CaptureDefault {
		return nil
	}
	w := ipv6ra.New(n.networks)
	go w.Run(context.Background())
	return w
}

// runIPv6Check: mpvpn-pro -ipv6-check – the shell side of the warning. Exit
// code 2 when a router hands out IPv6.
func runIPv6Check(cfgPath string) int {
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	if dbPath := cmp.Or(adminDBPath(cfgPath, ""), cfg.Admin.DBPath); dbPath != "" {
		if _, err := os.Stat(dbPath); err == nil {
			if db, err := store.Open(dbPath); err == nil { // VLANs set in the admin UI
				applyStoredSettings(db, cfg)
				db.Close()
			}
		}
	}
	slog.SetDefault(slog.New(slog.DiscardHandler)) // the table below says it
	vlan.Set(vlan.NewPolicy(cfg.VLANs, vlanParent))
	n := &netRuntime{links: vlan.NewManager(""), vdhcp: map[int]*dhcp.Manager{}, derr: map[int]string{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := ipv6ra.New(n.networks)
	go w.Run(ctx)
	for i := 0; ; i++ {
		time.Sleep(200 * time.Millisecond) // the socket opens in the background
		if err = w.Ask(); err == nil {
			break
		}
		if i == 5 {
			fmt.Fprintln(os.Stderr, "ipv6 check:", err)
			return 1
		}
	}
	time.Sleep(4 * time.Second)
	rs, _ := w.Routers()
	if len(rs) == 0 {
		fmt.Println("no router hands out IPv6")
		return 0
	}
	t := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "NETWORK\tIFACE\tROUTER\tINTERNET\tDNS\tPREFIXES")
	for _, r := range rs {
		fmt.Fprintf(t, "%s\t%s\t%s\t%v\t%v\t%s\n", r.Network, r.Iface, r.MAC, r.Internet, r.DNS, dash(strings.Join(r.Prefixes, ",")))
	}
	_ = t.Flush()
	fmt.Println("devices in these networks can go past MPVPN – switch IPv6 off in the router (docs/leak-schutz.md)")
	return 2
}
