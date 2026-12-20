package main

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// runDeviceUplinkCLI: the shell side of "Uplink für dieses Gerät" on the
// Netzwerk page.
//
//	mpvpn-pro -device-uplink list
//	mpvpn-pro -device-uplink 192.168.1.20=wg-de
//	mpvpn-pro -device-uplink 192.168.1.20=      (remove)
//
// It writes a rule with only src_ip to the admin database and tells the
// running service (SIGHUP) to apply it.
func runDeviceUplinkCLI(cfgPath, arg string) int {
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	if !cfg.Admin.Enabled {
		fmt.Fprintln(os.Stderr, "without the admin database put the rule into the config file: rules: - match: {src_ip: 192.168.1.20/32} uplink: wg-de")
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
	applyStoredSettings(db, cfg)

	if strings.TrimSpace(arg) == "list" {
		m, err := db.DeviceRules()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		ips := make([]netip.Addr, 0, len(m))
		for k := range m {
			ips = append(ips, netip.MustParseAddr(k))
		}
		sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
		for _, a := range ips {
			fmt.Printf("%s=%s\n", a, m[a.String()])
		}
		if len(ips) == 0 {
			fmt.Println("no device rules")
		}
		return 0
	}
	ip, up, ok := strings.Cut(arg, "=")
	a, okIP := store.DeviceHost(ip)
	if !ok || !okIP {
		fmt.Fprintf(os.Stderr, "-device-uplink %q: IP=UPLINK with one IPv4 address (IP= removes, list shows)\n", arg)
		return 2
	}
	up = strings.TrimSpace(up)
	if up != "" {
		known := up == config.DirectUplink
		if rows, err := db.ListUplinks(); err == nil {
			for _, u := range rows {
				known = known || u.Name == up
			}
		}
		if !known {
			fmt.Fprintf(os.Stderr, "unknown uplink %q\n", up)
			return 2
		}
		if e := vlan.NewPolicy(cfg.VLANs, vlanParent).Lookup(a); e != nil && !e.Allows(up) {
			fmt.Fprintf(os.Stderr, "device %s is in VLAN %d, whose uplinks do not include %q – add it to the VLAN first\n", a, e.ID, up)
			return 2
		}
	}
	action, err := db.SetDeviceRule(a.String(), up)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if action != "unchanged" {
		_ = db.LogAudit("update", "device_uplink", a.String(), "device "+a.String()+" -> "+dash(up)+" (shell)")
		for _, pid := range runningMPVPN() {
			_ = syscall.Kill(pid, syscall.SIGHUP)
		}
	}
	fmt.Printf("%s=%s (%s)\n", a, up, action)
	return 0
}

// runDeviceKnownCLI: mpvpn-pro -device-known MAC[,MAC…] – add devices to the
// known list of the new-device notification (-device-known list shows it).
func runDeviceKnownCLI(cfgPath, arg string) int {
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
	applyStoredSettings(db, cfg)
	if strings.TrimSpace(arg) == "list" {
		for _, m := range cfg.Clients.Known {
			fmt.Println(m)
		}
		return 0
	}
	add, err := config.NormKnown(strings.Split(arg, ","))
	if err != nil || len(add) == 0 {
		fmt.Fprintf(os.Stderr, "-device-known %q: MAC[,MAC…]\n", arg)
		return 2
	}
	list, _ := config.NormKnown(append(append([]string(nil), cfg.Clients.Known...), add...))
	if err := db.SetSetting("clients_known", strings.Join(list, ",")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = db.LogAudit("update", "clients", "known", fmt.Sprintf("known devices: %d (shell)", len(list)))
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	fmt.Printf("clients_known=%s\n", strings.Join(list, ","))
	return 0
}
