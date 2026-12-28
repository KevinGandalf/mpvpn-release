//go:build linux

package main

import (
	"log/slog"
	"os"

	"golang.org/x/sys/unix"
)

// hardenProcess reduces the traces MPVPN leaves in the kernel's memory: it
// disables core dumps so a crash cannot spill key material to disk, and it
// locks the process memory so pages (including the WireGuard/OpenVPN keys and
// the admin DB master key) cannot be written to swap.
//
// The policy is default-ON with graceful degradation, mirroring the
// "hardening, not a safety guarantee" philosophy of applyFingerprint:
//   - RLIMIT_CORE=0 needs no privilege and is ALWAYS applied, even when the
//     memory lock below fails.
//   - Mlockall(MCL_CURRENT|MCL_FUTURE) locks the current pages and every page
//     mapped later. It needs CAP_IPC_LOCK (or a high enough RLIMIT_MEMLOCK);
//     without it the call fails and we log a warning and keep running rather
//     than crash. MCL_FUTURE keeps future allocations resident too, which can
//     raise the resident set size (RSS) under load - this is the deliberate
//     trade for never swapping secrets out.
//
// It only touches process rlimits and memory. It does NOT touch networking,
// sysctl or IPv6 state.
func hardenProcess() {
	// Disable core dumps. This needs no privilege, so it is always set first
	// and independently of the memory lock below.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		slog.Warn("harden: could not disable core dumps (RLIMIT_CORE)", "error", err)
	} else {
		slog.Info("harden: core dumps disabled (RLIMIT_CORE=0)")
	}

	// Without swap nothing can be written out, and locked pages cost RAM that
	// small routers do not have (openwrt/files/usr/libexec/mpvpn).
	if os.Getenv("MPVPN_MLOCK") == "0" {
		slog.Info("harden: memory not locked (MPVPN_MLOCK=0, no swap on this host)")
		return
	}

	// Lock memory so secrets cannot be swapped out. Best effort: without
	// CAP_IPC_LOCK or with a low RLIMIT_MEMLOCK this fails, and we continue.
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		slog.Warn("harden: could not lock memory (mlockall) – secrets may be swappable; grant CAP_IPC_LOCK or raise RLIMIT_MEMLOCK to fix",
			"error", err)
		return
	}
	slog.Info("harden: process memory locked (mlockall MCL_CURRENT|MCL_FUTURE)")
}
