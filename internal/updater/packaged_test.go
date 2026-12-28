package updater

import (
	"os"
	"path/filepath"
	"testing"
)

// A binary that belongs to a package is never replaced by the updater.
func TestPackagedIsManual(t *testing.T) {
	dir := t.TempDir()
	u := New("1", Config{})
	u.exe, u.verify = filepath.Join(dir, "mpvpn-pro"), filepath.Join(dir, "none")
	u.packaged = filepath.Join(dir, "packaged")
	u.detectMode()
	if m := u.State().Mode; m != ModeBinary {
		t.Fatalf("without marker: mode %q", m)
	}
	if err := os.WriteFile(u.packaged, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	u.detectMode()
	if st := u.State(); st.Mode != ModeManual || st.Target != "" || st.Note == "" {
		t.Fatalf("with marker: %+v", st)
	}
}
