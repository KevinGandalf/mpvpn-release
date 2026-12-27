package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
)

// runPanicCLI: mpvpn-pro -panic – signal the running service (SIGUSR2), which
// runs the same lockdown as the panic button.
func runPanicCLI() int {
	pids := runningMPVPN()
	if len(pids) == 0 {
		fmt.Fprintln(os.Stderr, "no running MPVPN service found")
		return 1
	}
	for _, pid := range pids {
		if err := syscall.Kill(pid, syscall.SIGUSR2); err != nil {
			fmt.Fprintf(os.Stderr, "pid %d: %v\n", pid, err)
			return 1
		}
	}
	fmt.Println("panic sent – uplinks are torn down, the kill switch is closed (recover: restart the service)")
	return 0
}

// runningMPVPN finds mpvpn-pro service processes (not this one).
func runningMPVPN() []int {
	self := os.Getpid()
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if err != nil || !strings.HasPrefix(filepath.Base(strings.TrimSuffix(exe, " (deleted)")), "mpvpn-pro") {
			continue
		}
		cmd, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		args := strings.Split(string(cmd), "\x00")
		svc := true
		for _, a := range args[1:] {
			if a == "-panic" || a == "-knock" || a == "-deadman-checkin" || a == "-update-check" || a == "-update-apply" || a == "-update-watch" || a == "-ipv6-check" || strings.HasPrefix(a, "-os-update-") {
				svc = false
			}
		}
		if svc {
			out = append(out, pid)
		}
	}
	return out
}

// runDeadmanCheckin: mpvpn-pro -deadman-checkin – reset the dead-man timer
// (the same stamp the admin UI and the RAM-disk timer use).
func runDeadmanCheckin() int {
	if _, err := os.Stat(filepath.Join(statedir.Dir(), "deadman.days")); err != nil {
		fmt.Println("dead-man switch is off – nothing to check in")
		return 0
	}
	if err := writeDeadmanStamp(time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println("checked in – dead-man timer reset")
	return 0
}
