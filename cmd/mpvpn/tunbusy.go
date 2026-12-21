package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"golang.org/x/sys/unix"
)

// newIngressRetry opens the TUN. "device or resource busy" means another
// process still holds an fd to it: the previous instance while it is being
// torn down, or a helper that inherited the fd from it. Versions up to
// 2026.12.21 opened the TUN without close-on-exec, so the rollback watchdog
// (mpvpn-pro -update-watch) that the old service started after an update kept
// mpvpn0 busy for its whole window and the new version could not start. Such
// helpers are stopped (they hold no state; the new version counts its own
// starts and rolls back by itself), then the open is retried for a while.
func newIngressRetry(cfg stack.IngressConfig) (*stack.Ingress, error) {
	deadline := time.Now().Add(30 * time.Second)
	for attempt := 0; ; attempt++ {
		ing, err := stack.NewIngress(cfg)
		if err == nil || !errors.Is(err, unix.EBUSY) || time.Now().After(deadline) {
			return ing, err
		}
		if attempt == 0 {
			slog.Warn("TUN busy – waiting for the previous instance to release it", "tun", cfg.Name)
		}
		for _, pid := range tunHelpers() {
			slog.Warn("stopping a helper that still holds the TUN (inherited fd)", "pid", pid)
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
		time.Sleep(time.Second)
	}
}

// tunHelpers: mpvpn-pro processes other than the service itself (e.g.
// -update-watch) that hold /dev/net/tun open.
func tunHelpers() []int {
	self := os.Getpid()
	service := map[int]bool{}
	for _, pid := range runningMPVPN() {
		service[pid] = true
	}
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self || service[pid] {
			continue
		}
		exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if err != nil || !strings.HasPrefix(filepath.Base(strings.TrimSuffix(exe, " (deleted)")), "mpvpn-pro") {
			continue
		}
		if holdsTUN(pid) {
			out = append(out, pid)
		}
	}
	return out
}

func holdsTUN(pid int) bool {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	fds, _ := os.ReadDir(dir)
	for _, fd := range fds {
		if l, err := os.Readlink(filepath.Join(dir, fd.Name())); err == nil && l == "/dev/net/tun" {
			return true
		}
	}
	return false
}
