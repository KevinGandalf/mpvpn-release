package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/updater"
)

func updaterConfig(u config.UpdatesConfig) updater.Config {
	return updater.Config{Check: u.CheckOn(), Auto: u.AutoApply, URL: u.URL, Interval: u.Interval}
}

// newUpdater wires the update client (signed releases, updates.url) and
// restarts the service after a binary update through main's normal shutdown
// (SIGTERM: routes, IPv6 and the database are restored/closed; supervise-daemon
// or systemd starts the new binary).
func newUpdater(cfg *config.Config) *updater.Updater {
	u := updater.New(version, updaterConfig(cfg.Updates))
	u.Watch = spawnUpdateWatch
	u.Restart = func() {
		slog.Info("update: restarting with the new binary")
		if p, err := os.FindProcess(os.Getpid()); err == nil && p.Signal(syscall.SIGTERM) == nil {
			return
		}
		os.Exit(1)
	}
	return u
}

// CLI: mpvpn-pro -update-check / -update-apply. Needs no config: releases come
// from updater.DefaultURL (MPVPN_UPDATE_URL or updates.url override it).
func runUpdateCLI(cfgPath string, apply bool) int {
	url := os.Getenv("MPVPN_UPDATE_URL")
	if url == "" {
		// updates.url from the configuration, when it can be read
		if cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath)); err == nil {
			url = cfg.Updates.URL
		}
	}
	u := updater.New(version, updater.Config{Check: true, URL: url})
	u.HintFile = "" // the service keeps the login hint
	u.Watch = spawnUpdateWatch
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	st, err := u.CheckNow(ctx)
	fmt.Printf("installed: %s\n", st.Current)
	if st.RolledBack != "" {
		fmt.Printf("note:      %s was installed but did not start and was rolled back (kept as %s.failed)\n", st.RolledBack, "mpvpn-pro")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "update check failed: %v\n", err)
		return 1
	}
	fmt.Printf("latest:    %s", st.Latest)
	if st.Published != "" {
		fmt.Printf(" (%s)", st.Published)
	}
	fmt.Println()
	if !st.Available {
		fmt.Println("up to date")
		return 0
	}
	fmt.Println("\nNEW VERSION AVAILABLE – changes:")
	fmt.Println(indent(st.Changelog))
	fmt.Printf("\ninstall:   %s", st.Mode)
	if st.Note != "" {
		fmt.Printf(" – %s", st.Note)
	}
	fmt.Println()
	if !apply {
		if st.Mode != updater.ModeManual {
			fmt.Println("run: mpvpn-pro -update-apply")
		}
		return 0
	}
	if st.Mode == updater.ModeManual {
		fmt.Fprintln(os.Stderr, "this box cannot install the update itself")
		return 2
	}
	done := make(chan error, 1)
	go func() { done <- u.Apply(ctx) }()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			fmt.Println()
			if err != nil {
				fmt.Fprintf(os.Stderr, "update failed: %v\n", err)
				return 1
			}
			st := u.State()
			if st.RebootNeeded {
				fmt.Printf("image %s written to %s – reboot to start it\n", st.Installed, st.Target)
				return 0
			}
			fmt.Printf("installed %s at %s\n", st.Installed, st.Target)
			restartService()
			return 0
		case <-tick.C:
			if s := u.State(); s.Total > 0 {
				fmt.Printf("\r%s %d%%   ", s.Busy, s.Done*100/s.Total)
			}
		}
	}
}

// restartService restarts a running MPVPN service so it uses the new binary.
func restartService() {
	for _, c := range [][]string{{"rc-service", "mpvpn", "status"}, {"systemctl", "is-active", "--quiet", "mpvpn"}} {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		if exec.Command(c[0], c[1:]...).Run() != nil {
			continue // not running under this service manager
		}
		var cmd *exec.Cmd
		if c[0] == "rc-service" {
			cmd = exec.Command("rc-service", "mpvpn", "restart")
		} else {
			cmd = exec.Command("systemctl", "restart", "mpvpn")
		}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				fmt.Fprintf(os.Stderr, "service restart failed – restart MPVPN yourself\n")
			}
			return
		}
		fmt.Println("service restarted")
		return
	}
	fmt.Println("restart MPVPN to use the new version")
}

func indent(s string) string {
	if s == "" {
		return "  (no changelog)"
	}
	return "  " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n  ")
}
