package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

// The audit log lives in RAM: entries are listed newest first, bounded, and
// nothing reaches the database (so nothing reaches the vault or a backup).
func TestAuditLogInRAM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < auditMax+20; i++ {
		_ = s.LogAudit("update", "setting", fmt.Sprint(i), "")
	}
	e, _ := s.ListAudit(3)
	if len(e) != 3 || e[0].EntityID != fmt.Sprint(auditMax+19) || e[2].EntityID != fmt.Sprint(auditMax+17) {
		t.Fatalf("newest first: %+v", e)
	}
	all, _ := s.ListAudit(10000)
	if len(all) != auditMax {
		t.Fatalf("ring holds %d, want %d", len(all), auditMax)
	}
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d audit rows on disk", n)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if e, _ := s2.ListAudit(10); len(e) != 0 {
		t.Fatalf("audit survived a restart: %+v", e)
	}
}
