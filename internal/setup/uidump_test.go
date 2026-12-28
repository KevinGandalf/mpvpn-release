//go:build uidump

package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUIDump writes the first-run wizard page for the jsdom checks in uitest/.
func TestUIDump(t *testing.T) {
	dir := os.Getenv("MPVPN_UI_DUMP")
	if dir == "" {
		t.Skip("MPVPN_UI_DUMP not set")
	}
	p := strings.NewReplacer("{{PIN}}", "TESTPIN", "{{PASSWORD}}", "pw-pw-pw-pw", "{{ADMIN_PASSWORD}}", "apw-apw-apw", "{{DNS_LOCAL}}", defaultDNSLocal).Replace(pageHTML)
	if err := os.WriteFile(filepath.Join(dir, "wizard.html"), []byte(p), 0o644); err != nil {
		t.Fatal(err)
	}
}
