package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// SnapshotTo writes a consistent copy of the SQLite database at dbPath to dest
// using VACUUM INTO. VACUUM INTO reads a single consistent view even while the
// main process keeps writing in WAL mode, so the copy is never a half-written
// file (the risk when the raw .db/.db-wal are tar'd during a checkpoint). It is
// a standalone function so mpvpn-vault-sync can call `mpvpn-pro -db-snapshot`
// without disturbing the running server.
func SnapshotTo(dbPath, dest string) error {
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("database %s: %w", dbPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	_ = os.Remove(dest) // VACUUM INTO fails if the target exists
	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=10000")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, dest); err != nil {
		return fmt.Errorf("vacuum into %s: %w", dest, err)
	}
	return os.Chmod(dest, 0600)
}
