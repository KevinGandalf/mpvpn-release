//go:build linux

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestHardenProcessDisablesCoreDumps asserts that hardenProcess always sets
// RLIMIT_CORE to 0 (it needs no privilege), independent of whether the memory
// lock succeeds. mlock itself needs CAP_IPC_LOCK, so it is not asserted here.
func TestHardenProcessDisablesCoreDumps(t *testing.T) {
	hardenProcess()

	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		t.Fatalf("Getrlimit(RLIMIT_CORE): %v", err)
	}
	if rl.Cur != 0 {
		t.Errorf("RLIMIT_CORE soft limit = %d, want 0", rl.Cur)
	}
	if rl.Max != 0 {
		t.Errorf("RLIMIT_CORE hard limit = %d, want 0", rl.Max)
	}
}
