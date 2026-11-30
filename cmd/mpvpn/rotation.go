package main

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"github.com/KevinGandalf/mpvpn-Full/internal/rotation"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// rotationBackend: the admin database plus the live apply of the admin UI.
type rotationBackend struct {
	db    *store.Store
	apply func()
}

func (b *rotationBackend) Uplinks() ([]rotation.Uplink, error) {
	rows, err := b.db.ListUplinks()
	if err != nil {
		return nil, err
	}
	var out []rotation.Uplink
	for _, r := range rows {
		full, err := b.db.GetUplink(r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, rotation.Uplink{Name: r.Name, Enabled: r.Enabled, Conf: full.Conf, OpenVPN: openvpn.IsProfile(full.Conf) || ikev2conf.IsProfile(full.Conf)})
	}
	return out, nil
}

func (b *rotationBackend) Update(name string, enabled bool, conf string) error {
	rows, err := b.db.ListUplinks()
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.Name != name {
			continue
		}
		u, err := b.db.GetUplink(r.ID)
		if err != nil {
			return err
		}
		u.Enabled, u.Conf = enabled, conf
		return b.db.UpdateUplink(u)
	}
	return fmt.Errorf("uplink %s not found", name)
}

func (b *rotationBackend) Apply() {
	if b.apply != nil {
		go b.apply()
	}
}

func rotationConfig(c config.RotationConfig) rotation.Config {
	iv, _ := config.ParseLongDuration(c.Interval)
	if iv <= 0 {
		iv, _ = config.ParseLongDuration("6h")
	}
	return rotation.Config{Enabled: c.Enabled, Auto: c.Mode == "auto", Interval: iv, Pool: c.Pool, Active: c.ActiveN(),
		Order: c.Order, Endpoints: c.EndpointsOn(), Unit: c.Unit, Groups: c.Groups}
}

// runRotateCLI: mpvpn-pro -rotate – tell the running service to rotate now.
func runRotateCLI() int {
	pids := runningMPVPN()
	if len(pids) == 0 {
		fmt.Fprintln(os.Stderr, "no running MPVPN service found")
		return 1
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGWINCH)
	}
	fmt.Println("rotation requested – see the admin UI (Rotation) or the log for the result")
	return 0
}

// runRotationServersCLI: mpvpn-pro -rotation-servers NAME [< servers.txt]
// Interactive (stdin a terminal): print the servers. Otherwise stdin replaces
// them (empty input removes the [Rotation] section). Applied live (SIGHUP).
func runRotationServersCLI(cfgPath, name string) int {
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
	rows, err := db.ListUplinks()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var u *store.UplinkRow
	for _, r := range rows {
		if r.Name == name {
			u, err = db.GetUplink(r.ID)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
	}
	if u == nil {
		fmt.Fprintf(os.Stderr, "uplink %q not found\n", name)
		return 1
	}
	if openvpn.IsProfile(u.Conf) {
		fmt.Fprintln(os.Stderr, "OpenVPN uplink: put several remote lines with remote-random into the profile instead")
		return 2
	}
	if ikev2conf.IsProfile(u.Conf) {
		fmt.Fprintln(os.Stderr, "IPsec/IKEv2 uplink: server rotation is for WireGuard uplinks – change Server in the profile instead")
		return 2
	}
	peers, cur := rotation.Peers(u.Conf)
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		for i, p := range peers {
			mark := " "
			if i == cur {
				mark = "*"
			}
			fmt.Printf("%s %s, %s\n", mark, p.PublicKey, p.Endpoint)
		}
		if len(peers) == 0 {
			fmt.Println("no alternative servers – set them with: mpvpn-pro -rotation-servers " + name + " < servers.txt")
		}
		return 0
	}
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	np, err := rotation.ParsePeerLines(string(in))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if cur >= len(np) {
		cur = -1
	}
	u.Conf = rotation.SetPeers(u.Conf, np, cur)
	if err := db.UpdateUplink(u); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = db.LogAudit("update", "uplink", name, "rotation servers set from the shell")
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	fmt.Printf("%s: %d alternative servers\n", name, len(np))
	return 0
}
