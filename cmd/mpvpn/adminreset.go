package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// adminDBPath is the live admin database: on the RAM-disk appliance it is the
// copy in /dev/shm (the persistent one is written by mpvpn-vault-sync).
func adminDBPath(cfgPath, override string) string {
	if override != "" {
		return override
	}
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err == nil && cfg.Admin.Ramdisk {
		return "/dev/shm/mpvpn/mpvpn.db"
	}
	if err == nil && cfg.Admin.DBPath != "" {
		return cfg.Admin.DBPath
	}
	return "/var/lib/mpvpn/mpvpn.db"
}

// resetAdminPassword sets a new admin password from the console (asked twice,
// not echoed) and ends every session. For the locked-out admin with root on
// the box; it needs no old password.
func resetAdminPassword(dbPath string) error {
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("admin database %s: %w", dbPath, err)
	}
	p1, err := readSecret("New admin password (min. 8 characters): ")
	if err != nil {
		return err
	}
	p2, err := readSecret("Repeat: ")
	if err != nil {
		return err
	}
	if p1 != p2 {
		return errors.New("the passwords do not match")
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := auth.New(db).SetPassword(p1); err != nil {
		return err
	}
	db.DeleteAllSessions()
	_ = db.LogAudit("update", "admin", "0", "password reset on the console (mpvpn-pro -reset-admin-password)")
	return nil
}

// resetTwoFactor removes TOTP and every security key (lost phone / key).
func resetTwoFactor(dbPath string) error {
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("admin database %s: %w", dbPath, err)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.SetTOTPSecret("", false); err != nil {
		return err
	}
	keys, err := db.WebAuthnCreds()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := db.DeleteWebAuthnCred(k.ID); err != nil {
			return err
		}
	}
	db.DeleteAllSessions()
	_ = db.LogAudit("disable", "2fa", "all", "two-factor sign-in reset on the console (mpvpn-pro -reset-2fa)")
	return nil
}

// stdin is shared: separate buffered readers would swallow the second line
// when the passwords are piped in.
var stdin = bufio.NewReader(os.Stdin)

// readSecret reads one line from the terminal without echo (plain line when
// stdin is not a terminal, e.g. piped in a script).
func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	restore := noEcho(int(os.Stdin.Fd()))
	line, err := stdin.ReadString('\n')
	restore()
	fmt.Fprintln(os.Stderr)
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
