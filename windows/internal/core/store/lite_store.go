// Package store holds what the provider assistant needs from MPVPN's admin
// database. Lite keeps its tunnels in config.json (internal/app).
package store

// UplinkRow is a stored tunnel.
type UplinkRow struct {
	Name    string
	Weight  int
	Conf    string
	LocalIP string
	Enabled bool
}
