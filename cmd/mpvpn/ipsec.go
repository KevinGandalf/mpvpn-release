package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// runIPsecAddCLI adds (or replaces) the IPsec/IKEv2 uplink NAME from a
// profile on stdin ([IKEv2] section, docs/ipsec-ikev2.md). caFile, when set,
// is the provider's CA certificate (PEM or DER, e.g. AdGuard's comodo.crt)
// and replaces an inline CA. The running service picks it up live (SIGHUP).
//
//	mpvpn-pro -ipsec-add adguard-fra [-ipsec-ca comodo.crt] < adguard-fra.ikev2
func runIPsecAddCLI(cfgPath, name, caFile string) int {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, config.DirectUplink) {
		fmt.Fprintln(os.Stderr, "uplink name missing or reserved")
		return 2
	}
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintln(os.Stderr, "reading the [IKEv2] profile from stdin (end with Ctrl-D):")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	conf := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if caFile != "" {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "CA file:", err)
			return 1
		}
		if conf, err = ikev2conf.WithCA(conf, ca); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	c, err := ikev2conf.Parse(conf)
	if err != nil {
		fmt.Fprintln(os.Stderr, "IKEv2 profile:", err)
		return 2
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
	action := "created"
	var existing *store.UplinkRow
	for _, r := range rows {
		if strings.EqualFold(r.Name, name) {
			if existing, err = db.GetUplink(r.ID); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
	}
	if existing != nil {
		existing.Conf, existing.LocalIP = conf, "" // "PQ required" stays as it was
		if err := db.UpdateUplink(existing); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		action = "replaced"
	} else {
		if _, err := db.CreateUplink(&store.UplinkRow{Name: name, Weight: 1, Conf: conf, Enabled: true}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	_ = db.LogAudit(map[string]string{"created": "create", "replaced": "update"}[action], "uplink", name, "IPsec/IKEv2 profile from the shell")
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	ca := "system roots"
	if len(c.CAs) > 0 {
		ca = c.CAs[0].Subject.CommonName
	}
	auth := "EAP-MSCHAPv2 (" + c.Username + ")"
	if !c.EAP() {
		auth = "PSK"
	}
	fmt.Printf("IPsec/IKEv2 uplink %s %s: server %s, remote id %q, %s, CA %s\n", name, action, c.Server, c.RemoteID, auth, ca)
	return 0
}
