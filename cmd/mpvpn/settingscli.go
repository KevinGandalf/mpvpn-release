package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/paranoid"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// runSettingsCLI: every admin-UI setting from the shell.
//
//	mpvpn-pro -get
//	mpvpn-pro -set deadman_days=7 -set paranoid=yes -set paranoid_interval=6h
//	mpvpn-pro -paranoid-new-key
//	mpvpn-pro -set rw_h3_dns_token=…   (DNS API token, stored encrypted)
//
// Values are checked like in the web UI, stored in the admin database and the
// running service is told (SIGHUP) to apply them live.
func runSettingsCLI(cfgPath string, sets []string, get, newKey bool) int {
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

	probe := *cfg
	applyStoredSettings(db, &probe)
	changed := false
	for _, kv := range sets {
		k, v, ok := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		if ok && k == h3TokenName {
			// API token of the DNS provider: an encrypted secret, never a
			// plain setting ("none" deletes it).
			v = strings.TrimSpace(v)
			if v == "none" {
				v = ""
			}
			if err := db.SetSecret(h3TokenName, v); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			_ = db.LogAudit("update", "setting", k, "DNS API token changed from the shell")
			fmt.Println(k + "=(stored encrypted)")
			changed = true
			continue
		}
		known := false
		for _, s := range config.SettingKeys {
			known = known || s == k
		}
		if !ok || !known {
			fmt.Fprintf(os.Stderr, "-set %q: KEY=VALUE with one of: %s\n", kv, strings.Join(config.SettingKeys, ", "))
			return 2
		}
		if err := config.ApplySetting(&probe, k, strings.TrimSpace(v)); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", k, err)
			return 2
		}
		if err := db.SetSetting(k, strings.TrimSpace(v)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = db.LogAudit("update", "setting", k, "changed from the shell")
		if config.SettingNeedsRestart(k) {
			fmt.Printf("%s=%s (applies after a service restart)\n", k, strings.TrimSpace(v))
		} else {
			fmt.Printf("%s=%s\n", k, strings.TrimSpace(v))
		}
		changed = true
	}
	if newKey {
		k := paranoid.NewKey()
		if err := db.SetSecret(paranoidKeyName, k); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = db.LogAudit("paranoid", "system", "0", "new knock key generated from the shell")
		fmt.Println(k)
		changed = true
	}
	if get {
		keys := append([]string(nil), config.SettingKeys...)
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s=%s\n", k, config.SettingValue(&probe, k))
		}
	}
	if changed {
		for _, pid := range runningMPVPN() {
			_ = syscall.Kill(pid, syscall.SIGHUP)
		}
	}
	return 0
}
