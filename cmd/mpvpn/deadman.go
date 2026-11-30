package main

import (
	"log/slog"
	"os"
	"sync"
	"time"
)

// deadman is the live dead-man switch: the interval can change at runtime
// (admin UI → Settings, emergency.dead_mans_switch_days); the last check-in is
// the persistent StateDir/deadman.lastseen shared with the RAM-disk timer.
//
// Switching it on always starts a fresh period (a stamp left from an earlier
// armed period must not fire at once); switching it off removes the stamp.
type deadman struct {
	mu      sync.Mutex
	days    int
	ramdisk bool // the RAM-disk periodic script is the timer there
	fire    func()
	fired   bool
	wake    chan struct{}
}

func newDeadman(days int, ramdisk bool, fire func()) *deadman {
	d := &deadman{ramdisk: ramdisk, fire: fire, wake: make(chan struct{}, 1)}
	syncDeadmanDays(days)
	if days <= 0 {
		_ = os.Remove(deadmanTimestamp())
	}
	d.days = days
	if days > 0 {
		slog.Info("dead-man switch armed", "days", days)
	}
	if !ramdisk {
		go d.loop()
	}
	return d
}

// SetDays applies a new interval (0 = off).
func (d *deadman) SetDays(days int) {
	if days < 0 {
		days = 0
	}
	d.mu.Lock()
	old := d.days
	d.days = days
	d.mu.Unlock()
	if old == days {
		return
	}
	syncDeadmanDays(days)
	switch {
	case days == 0:
		_ = os.Remove(deadmanTimestamp())
		slog.Info("dead-man switch off")
	case old == 0:
		_ = writeDeadmanStamp(time.Now())
		slog.Info("dead-man switch armed", "days", days)
	default:
		slog.Info("dead-man switch interval changed", "days", days)
	}
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Days is the current interval.
func (d *deadman) Days() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.days
}

// LastCheckIn is the last check-in (zero when the switch is off).
func (d *deadman) LastCheckIn() time.Time {
	if d.Days() <= 0 {
		return time.Time{}
	}
	t, _ := readDeadmanStamp()
	return t
}

// CheckIn resets the timer; a no-op while the switch is off.
func (d *deadman) CheckIn() error {
	days := d.Days()
	if days <= 0 {
		return nil
	}
	if err := writeDeadmanStamp(time.Now()); err != nil {
		return err
	}
	slog.Info("dead-man switch: checked in", "days", days)
	return nil
}

func (d *deadman) loop() {
	for {
		if d.check() {
			return
		}
		select {
		case <-time.After(deadmanCheckEvery):
		case <-d.wake:
		}
	}
}

// check fires once when the last check-in is older than the interval.
func (d *deadman) check() bool {
	days := d.Days()
	if days <= 0 {
		return false
	}
	last, ok := readDeadmanStamp()
	if !ok {
		_ = writeDeadmanStamp(time.Now())
		return false
	}
	if time.Since(last) < time.Duration(days)*24*time.Hour {
		return false
	}
	d.mu.Lock()
	if d.fired {
		d.mu.Unlock()
		return true
	}
	d.fired = true
	d.mu.Unlock()
	slog.Warn("dead-man switch: no check-in – emergency lockdown", "days", days, "last_check_in", last.UTC().Format(time.RFC3339))
	d.fire()
	return true
}
