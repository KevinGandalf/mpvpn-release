package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/updater"
)

// Update watchdog: after a binary update the PREVIOUS binary (<exe>.old) is
// started as "mpvpn-pro -update-watch VERSION", outside the service. It
// waits until the service has run the new version without restarting for
// a minute. If that does not happen within the window, it puts the previous
// binary back and restarts the service. Unlike updater.CheckPending this also
// covers a new release that has no rollback code of its own.

const (
	watchWindow = 3 * time.Minute
	watchStable = 60 * time.Second
)

// spawnUpdateWatch starts the watchdog detached from the service (systemd:
// its own transient unit, otherwise a new session) so a service restart does
// not kill it.
func spawnUpdateWatch(exe, version string) {
	old := exe + ".old"
	if _, err := os.Stat(old); err != nil {
		slog.Warn("update: no previous binary – rollback watchdog not started")
		return
	}
	var cmd *exec.Cmd
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if p, err := exec.LookPath("systemd-run"); err == nil {
			cmd = exec.Command(p, "--unit=mpvpn-update-watch-"+fmt.Sprint(time.Now().Unix()), "--collect", "--quiet", old, "-update-watch", version)
		}
	}
	if cmd == nil {
		cmd = exec.Command(old, "-update-watch", version)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if f, err := os.OpenFile("/var/log/mpvpn-update.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640); err == nil {
			cmd.Stdout, cmd.Stderr = f, f
		}
	}
	if err := cmd.Start(); err != nil {
		slog.Warn("update: rollback watchdog not started", "error", err)
		return
	}
	_ = cmd.Process.Release()
	slog.Info("update: rollback watchdog started", "window", watchWindow)
}

// runUpdateWatch is the watchdog itself (running from <exe>.old).
func runUpdateWatch(version string) int {
	self, _ := os.Executable()
	exe := self
	if filepath.Ext(self) == ".old" {
		exe = self[:len(self)-len(".old")]
	}
	deadline := time.Now().Add(watchWindow)
	var pid int
	var since time.Time
	for time.Now().Before(deadline) {
		time.Sleep(3 * time.Second)
		pids := runningMPVPN()
		if len(pids) != 1 || !runsBinary(pids[0], exe) {
			pid, since = 0, time.Time{}
			continue
		}
		if pids[0] != pid {
			pid, since = pids[0], time.Now()
			continue
		}
		if time.Since(since) >= watchStable {
			updater.ConfirmPending(exe, version)
			fmt.Printf("update-watch: %s runs (pid %d, %s without restart) – kept\n", version, pid, watchStable)
			return 0
		}
	}
	fmt.Printf("update-watch: %s did not run stably within %s – rolling back\n", version, watchWindow)
	if err := updater.RollBack(exe, version); err != nil {
		if updater.LastRollback(exe) != version {
			fmt.Fprintln(os.Stderr, "update-watch: rollback failed:", err)
			return 1
		}
		// the new version already went back by itself (3 failed starts):
		// the service may have given up respawning meanwhile, so restart it
		fmt.Printf("update-watch: %s was already rolled back by the service\n", version)
	}
	// the service may be in its restart loop (not "active"): restart it anyway
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		_ = exec.Command("systemctl", "restart", "mpvpn").Run()
	} else if _, err := exec.LookPath("rc-service"); err == nil {
		_ = exec.Command("rc-service", "mpvpn", "restart").Run()
	}
	fmt.Println("update-watch: previous version restored, service restarted")
	return 0
}

func runsBinary(pid int, exe string) bool {
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return err == nil && (p == exe || p == exe+" (deleted)")
}
