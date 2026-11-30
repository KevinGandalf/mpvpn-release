package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeadmanLive(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MPVPN_STATE_DIR", dir)
	deadmanCheckEvery = 10 * time.Millisecond
	fired := make(chan struct{}, 2)

	// off: an old stamp from an earlier period is removed, nothing fires
	if err := writeDeadmanStamp(time.Now().Add(-100 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	d := newDeadman(0, false, func() { fired <- struct{}{} })
	time.Sleep(50 * time.Millisecond)
	if _, ok := readDeadmanStamp(); ok {
		t.Fatal("stale stamp kept while off")
	}
	if err := d.CheckIn(); err != nil {
		t.Fatal(err)
	}
	if _, ok := readDeadmanStamp(); ok {
		t.Fatal("check-in while off must not arm anything")
	}

	// switched on live: fresh period, does not fire
	d.SetDays(1)
	time.Sleep(50 * time.Millisecond)
	select {
	case <-fired:
		t.Fatal("fired right after arming")
	default:
	}
	if last := d.LastCheckIn(); time.Since(last) > time.Minute {
		t.Fatalf("arming did not start a fresh period: %v", last)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "deadman.days")); strings.TrimSpace(string(b)) != "1" {
		t.Fatalf("deadman.days %q", b)
	}

	// expired: fires exactly once
	if err := writeDeadmanStamp(time.Now().Add(-25 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	d.SetDays(1) // no change, no reset
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("expired dead-man switch did not fire")
	}
	time.Sleep(50 * time.Millisecond)
	select {
	case <-fired:
		t.Fatal("fired twice")
	default:
	}

	// check-in resets, switching off removes the stamp
	if err := d.CheckIn(); err != nil || time.Since(d.LastCheckIn()) > time.Minute {
		t.Fatal("check-in did not reset")
	}
	d.SetDays(0)
	if _, ok := readDeadmanStamp(); ok || d.LastCheckIn() != (time.Time{}) {
		t.Fatal("stamp left after switching off")
	}
}

// A stamp from the same armed period survives a restart (a reboot does not
// reset the switch) and fires at once when expired.
func TestDeadmanRestartKeepsPeriod(t *testing.T) {
	t.Setenv("MPVPN_STATE_DIR", t.TempDir())
	deadmanCheckEvery = 10 * time.Millisecond
	_ = writeDeadmanStamp(time.Now().Add(-49 * time.Hour))
	fired := make(chan struct{}, 1)
	newDeadman(2, false, func() { fired <- struct{}{} })
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("expired switch did not fire after restart")
	}
}

func TestSyncDeadmanDays(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MPVPN_STATE_DIR", dir)
	syncDeadmanDays(3)
	b, err := os.ReadFile(filepath.Join(dir, "deadman.days"))
	if err != nil || strings.TrimSpace(string(b)) != "3" {
		t.Fatalf("deadman.days: %q %v", b, err)
	}
	syncDeadmanDays(0)
	if _, err := os.Stat(filepath.Join(dir, "deadman.days")); err == nil {
		t.Fatal("deadman.days must be removed when the switch is off")
	}
}
