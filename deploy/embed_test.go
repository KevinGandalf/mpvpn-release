package deploy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExtract(t *testing.T) {
	dir := t.TempDir()
	if err := Extract(dir); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"install.sh", "mpvpn.initd", "mpvpn.service", "mpvpn-firewall.initd", "mpvpn-firewall.service", "mpvpn-fingerprint.initd", "mpvpn.confd", "90-mpvpn-disable-ipv6.conf", "mpvpn-hostcheck.sh"} {
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil || fi.Size() == 0 {
			t.Fatalf("%s missing: %v", n, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "install.sh")); fi.Mode()&0o111 == 0 {
		t.Fatal("install.sh not executable")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "mpvpn.service")); fi.Mode()&0o111 != 0 {
		t.Fatal("unit file executable")
	}
}
