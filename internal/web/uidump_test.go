//go:build uidump

package web

import (
	"os"
	"path/filepath"
	"testing"
)

// TestUIDump writes the embedded admin pages for the jsdom checks in uitest/
// (make uitest). Built only with -tags uidump.
func TestUIDump(t *testing.T) {
	dir := os.Getenv("MPVPN_UI_DUMP")
	if dir == "" {
		t.Skip("MPVPN_UI_DUMP not set")
	}
	for name, page := range map[string]string{"login.html": loginPageHTML, "setup.html": setupPageHTML, "spa.html": spaHTML, "leaktest.html": leakPageHTML} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(page), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
