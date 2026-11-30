package updater

import (
	"encoding/json"
	"log/slog"
	"os"
	"time"
)

// Rollback of a binary update that does not come up.
//
// applyBinary writes <exe>.pending before switching. Every start of the new
// binary counts an attempt (CheckPending, early in main); a start that reaches
// "running" and stays up confirms the update (ConfirmPending removes the
// file). After MaxAttempts failed starts the previous binary (<exe>.old) is
// put back and the process exits, so systemd/supervise-daemon starts the old
// version again – a release that does not work on this system cannot leave
// the box offline behind the kill switch.

// MaxAttempts: starts of a new binary before it is rolled back.
const MaxAttempts = 3

type pending struct {
	Version  string    `json:"version"`
	From     string    `json:"from"`
	Since    time.Time `json:"since"`
	Attempts int       `json:"attempts"`
}

func pendingPath(exe string) string { return exe + ".pending" }

func writePending(exe, version, from string) error {
	b, _ := json.Marshal(pending{Version: version, From: from, Since: time.Now().UTC()})
	return os.WriteFile(pendingPath(exe), b, 0o600)
}

// CheckPending counts a start of a freshly installed binary. It returns true
// when it rolled back to the previous binary – the caller must exit then.
func CheckPending(exe, running string) bool {
	b, err := os.ReadFile(pendingPath(exe))
	if err != nil {
		return false
	}
	var p pending
	if json.Unmarshal(b, &p) != nil || (p.Version != "" && p.Version != running) {
		// not the binary the marker is about (e.g. installed by hand since)
		_ = os.Remove(pendingPath(exe))
		return false
	}
	p.Attempts++
	if p.Attempts <= MaxAttempts {
		b, _ = json.Marshal(p)
		_ = os.WriteFile(pendingPath(exe), b, 0o600)
		slog.Info("update: new version starting", "version", p.Version, "attempt", p.Attempts, "of", MaxAttempts)
		return false
	}
	old := exe + ".old"
	if _, err := os.Stat(old); err != nil {
		slog.Error("update: new version does not start and there is no previous binary to go back to", "version", p.Version)
		_ = os.Remove(pendingPath(exe))
		return false
	}
	bad := exe + ".failed"
	_ = os.Remove(bad)
	_ = os.Rename(exe, bad)
	if err := os.Rename(old, exe); err != nil {
		_ = os.Rename(bad, exe)
		slog.Error("update: rollback failed", "error", err)
		return false
	}
	_ = os.Remove(pendingPath(exe))
	slog.Error("update: new version did not start – rolled back", "failed", p.Version, "back_to", p.From, "attempts", MaxAttempts, "kept_as", bad)
	writeRollbackNote(exe, p)
	return true
}

// ConfirmPending: the new version is up – keep it.
func ConfirmPending(exe, running string) {
	b, err := os.ReadFile(pendingPath(exe))
	if err != nil {
		return
	}
	var p pending
	_ = json.Unmarshal(b, &p)
	if p.Version == running {
		_ = os.Remove(pendingPath(exe))
		slog.Info("update: new version confirmed", "version", running)
	}
}

// LastRollback: version that was rolled back (for UI/CLI), "" if none.
func LastRollback(exe string) string {
	b, err := os.ReadFile(exe + ".rolledback")
	if err != nil {
		return ""
	}
	var p pending
	if json.Unmarshal(b, &p) != nil {
		return ""
	}
	return p.Version
}

func writeRollbackNote(exe string, p pending) {
	b, _ := json.Marshal(p)
	_ = os.WriteFile(exe+".rolledback", b, 0o644)
}

// RollBack puts <exe>.old back (the watchdog's way, see cmd/mpvpn/updatewatch.go).
func RollBack(exe, version string) error {
	old := exe + ".old"
	if _, err := os.Stat(old); err != nil {
		return err
	}
	bad := exe + ".failed"
	_ = os.Remove(bad)
	if err := os.Rename(exe, bad); err != nil {
		return err
	}
	if err := os.Link(old, exe); err != nil { // keep .old: the watchdog runs from it
		_ = os.Rename(bad, exe)
		return err
	}
	_ = os.Remove(pendingPath(exe))
	writeRollbackNote(exe, pending{Version: version, Since: time.Now().UTC(), Attempts: MaxAttempts})
	slog.Error("update: new version did not run stably – rolled back", "failed", version, "kept_as", bad)
	return nil
}
