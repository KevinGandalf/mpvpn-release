// Package deploy holds the install script and the service files. They are
// embedded into mpvpn-pro, so "mpvpn-pro -install" sets up a box with nothing
// but the downloaded binary (docs/anleitung/go-anwendung.md).
package deploy

import (
	"embed"
	"os"
	"path/filepath"
	"strings"
)

//go:embed install.sh 90-mpvpn-disable-ipv6.conf mpvpn-dhcp-hostname mpvpn-hostcheck.sh mpvpn-update.sh mpvpn.confd mpvpn.initd mpvpn.service mpvpn-firewall.initd mpvpn-firewall.service mpvpn-fingerprint.initd mpvpn-fingerprint.service
var Files embed.FS

// Extract writes every embedded file to dir; scripts and init files are
// executable, the rest is 0644.
func Extract(dir string) error {
	ents, err := Files.ReadDir(".")
	if err != nil {
		return err
	}
	for _, e := range ents {
		b, err := Files.ReadFile(e.Name())
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if n := e.Name(); strings.HasSuffix(n, ".sh") || strings.HasSuffix(n, ".initd") || n == "mpvpn-dhcp-hostname" {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, mode); err != nil {
			return err
		}
	}
	return nil
}
