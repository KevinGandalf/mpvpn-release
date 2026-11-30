package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRollbackAfterFailedStarts(t *testing.T) {
	d := t.TempDir()
	exe := filepath.Join(d, "mpvpn-pro")
	os.WriteFile(exe, []byte("new"), 0o755)
	os.WriteFile(exe+".old", []byte("old"), 0o755)
	if err := writePending(exe, "2026.11.08.40", "2026.11.08.30"); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= MaxAttempts; i++ {
		if CheckPending(exe, "2026.11.08.40") {
			t.Fatalf("rolled back after %d starts", i)
		}
	}
	if !CheckPending(exe, "2026.11.08.40") {
		t.Fatal("no rollback after the attempts")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatalf("binary now %q", b)
	}
	if b, _ := os.ReadFile(exe + ".failed"); string(b) != "new" {
		t.Fatal("failed binary not kept")
	}
	if _, err := os.Stat(pendingPath(exe)); err == nil {
		t.Fatal("marker left")
	}
	if LastRollback(exe) != "2026.11.08.40" {
		t.Fatal("rollback note")
	}
	// the old binary starts normally afterwards
	if CheckPending(exe, "2026.11.08.30") {
		t.Fatal("old binary rolled back again")
	}
}

func TestConfirmKeepsUpdate(t *testing.T) {
	d := t.TempDir()
	exe := filepath.Join(d, "mpvpn-pro")
	os.WriteFile(exe, []byte("new"), 0o755)
	os.WriteFile(exe+".old", []byte("old"), 0o755)
	writePending(exe, "2", "1")
	CheckPending(exe, "2")
	ConfirmPending(exe, "2")
	for i := 0; i < 10; i++ {
		if CheckPending(exe, "2") {
			t.Fatal("rolled back a confirmed update")
		}
	}
	// a marker for another version (binary replaced by hand) is dropped
	writePending(exe, "9", "2")
	if CheckPending(exe, "2") {
		t.Fatal("foreign marker caused a rollback")
	}
	if _, err := os.Stat(pendingPath(exe)); err == nil {
		t.Fatal("foreign marker kept")
	}
}
