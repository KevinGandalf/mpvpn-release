// Package statedir names the directory that holds MPVPN's persistent state
// (/etc/mpvpn: vault, TLS keys, backups, dead-man stamps, VLAN state).
package statedir

import "os"

// Default is used unless MPVPN_STATE_DIR is set.
const Default = "/etc/mpvpn"

// Dir returns the state directory (MPVPN_STATE_DIR overrides it).
func Dir() string {
	if d := os.Getenv("MPVPN_STATE_DIR"); d != "" {
		return d
	}
	return Default
}
