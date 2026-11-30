package main

import (
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/control"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
)

// wipeTargets: everything MPVPN keeps on disk that says who you are or what
// you used – configuration (also the vault and its password), keys, admin
// database, license, backups, stamps and the log. The program itself stays.
func wipeTargets(cfgPath string, cfg *config.Config) []string {
	var t []string
	add := func(p string) {
		if safeWipeTarget(p) {
			t = append(t, filepath.Clean(p))
		}
	}
	add(cfgPath)
	if strings.HasSuffix(cfgPath, ".yaml") || strings.HasSuffix(cfgPath, ".yml") {
		add(strings.TrimSuffix(strings.TrimSuffix(cfgPath, ".yaml"), ".yml") + ".vault")
	}
	if cfg.Admin.DBPath != "" {
		add(cfg.Admin.DBPath)
		add(cfg.Admin.DBPath + "-wal")
		add(cfg.Admin.DBPath + "-shm")
	}
	add(statedir.Dir()) // /etc/mpvpn: vault, vault.env, TLS keys, stamps, backups
	if cfg.Admin.DBPath != "" && strings.Contains(filepath.Dir(cfg.Admin.DBPath), "mpvpn") {
		add(filepath.Dir(cfg.Admin.DBPath)) // /var/lib/mpvpn
	}
	add("/var/log/mpvpn.log")
	return t
}

// safeWipeTarget refuses anything that is not clearly MPVPN's own: relative
// paths, the root and system directories.
func safeWipeTarget(p string) bool {
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	c := filepath.Clean(p)
	switch c {
	case "/", "/etc", "/var", "/var/lib", "/var/log", "/usr", "/usr/local", "/usr/local/bin", "/root", "/home", "/run", "/dev", "/dev/shm", "/tmp", "/boot":
		return false
	}
	return strings.Count(c, "/") >= 2
}

// shredPath overwrites every regular file below p with random data, syncs and
// removes it (a directory is removed afterwards). Best effort; on flash media
// overwriting cannot reach every old copy – the RAM disk avoids that problem.
func shredPath(p string) {
	fi, err := os.Lstat(p)
	if err != nil {
		return
	}
	if fi.IsDir() {
		_ = filepath.Walk(p, func(f string, info os.FileInfo, err error) error {
			if err == nil && info.Mode().IsRegular() {
				shredFile(f, info.Size())
			}
			return nil
		})
		_ = os.RemoveAll(p)
		return
	}
	if fi.Mode().IsRegular() {
		shredFile(p, fi.Size())
	}
	_ = os.Remove(p)
}

func shredFile(f string, size int64) {
	w, err := os.OpenFile(f, os.O_WRONLY, 0)
	if err == nil {
		_, _ = io.CopyN(w, rand.Reader, size)
		_ = w.Sync()
		_ = w.Close()
	}
	_ = os.Remove(f)
}

// runWipe is the complete wipe of the paranoid mode: lockdown first, then
// every MPVPN file is destroyed and the box powers off. On the RAM disk the
// appliance script also destroys the USB key.
func runWipe(cfgPath string, cfg *config.Config, ctrl *control.Controller, poweroff bool) {
	slog.Warn("WIPE: complete wipe – lockdown, then configuration, keys, database, license and logs are destroyed")
	if err := runPanicOnly(cfg, ctrl); err != nil {
		slog.Error("wipe: lockdown error", "error", err)
	}
	if cfg.Admin.Ramdisk {
		if p, err := exec.LookPath("mpvpn-panic"); err == nil {
			args := []string{"--reason", "paranoid wipe", "--wipe-key"}
			if !poweroff {
				args = append(args, "--no-poweroff")
			}
			_ = exec.Command(p, args...).Run()
			return
		}
	}
	for _, p := range wipeTargets(cfgPath, cfg) {
		shredPath(p)
	}
	slog.Warn("wipe: done")
	if poweroff {
		_ = exec.Command("sync").Run()
		for _, c := range [][]string{{"poweroff"}, {"systemctl", "poweroff", "--force"}, {"halt", "-f"}} {
			if exec.Command(c[0], c[1:]...).Run() == nil {
				return
			}
		}
	}
	// No power-off: never come back up with a setup wizard on this box.
	os.Exit(0)
}
