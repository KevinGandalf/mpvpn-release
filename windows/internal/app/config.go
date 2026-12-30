package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/KevinGandalf/mpvpn-win/internal/core/sinkhole"
	"github.com/KevinGandalf/mpvpn-win/internal/engine"
	"github.com/KevinGandalf/mpvpn-win/internal/split"
	"github.com/KevinGandalf/mpvpn-win/internal/wfp"
)

// Tunnel is a stored WireGuard file or OpenVPN profile.
type Tunnel struct {
	Name    string `json:"name"`
	Conf    string `json:"conf"` // with private key and password: never leaves the program
	Enabled bool   `json:"enabled"`
}

// Config is config.json.
type Config struct {
	Tunnels  []Tunnel `json:"tunnels"`
	Strategy string   `json:"strategy"`
	DNSGuard bool     `json:"dns_guard"`
	// KillSwitch: nothing leaves the PC except through a tunnel.
	KillSwitch bool `json:"kill_switch"`
	// LAN: with the kill switch, printer and NAS stay reachable.
	LAN bool `json:"lan"`
	// Connected: connect again when the program starts.
	Connected bool `json:"connected"`
	// Locked: the user cut the PC off by hand. Lock again after a restart.
	Locked bool `json:"locked"`
	// CheckUpdates looks for a newer version once a day, through a tunnel.
	CheckUpdates bool `json:"check_updates"`
	// Blocker is the ad blocker, off by default.
	Blocker sinkhole.Config `json:"blocker"`
	// Split are the exceptions from the usual spread, first match wins.
	Split []split.Rule `json:"split"`
	// Providers holds the logins at VPN providers and which tunnels were made
	// from them. Like Conf it never leaves the program.
	Providers map[string]string `json:"providers,omitempty"`
}

func (c Config) mode() wfp.Mode { return wfp.Mode{Kill: c.KillSwitch, LAN: c.LAN, DNS: c.DNSGuard} }

func loadConfig(path string) (Config, error) {
	c := Config{Strategy: engine.Sites, DNSGuard: true, KillSwitch: true, LAN: true, CheckUpdates: true}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if !engine.ValidStrategy(c.Strategy) {
		c.Strategy = engine.Sites
	}
	return c, nil
}

// save replaces the file in one step, so a crash cannot leave half of it.
func (c Config) save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "config.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
