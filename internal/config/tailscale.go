package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
)

// TailscaleConfig makes the box a node of a Headscale/Tailscale tailnet
// (docs/tailscale.md): exit node for the devices of the tailnet – their
// whole traffic then goes through MPVPN and its uplinks – and optionally a
// subnet router into the LAN. MPVPN runs tailscaled itself (interface
// tailscale0). Tailscale *uplinks* are uplinks with a [Tailscale] conf and
// have nothing to do with this section.
type TailscaleConfig struct {
	Enabled bool `yaml:"enabled"`
	// LoginServer: Headscale URL such as https://hs.example.org; empty is
	// Tailscale's own coordination server.
	LoginServer string `yaml:"login_server"`
	// AuthKey: pre-auth key. Better set with mpvpn-pro -tailscale-key, which
	// keeps it encrypted in the admin database instead of the config file.
	AuthKey  string `yaml:"auth_key,omitempty"`
	Hostname string `yaml:"hostname"` // default "mpvpn"
	// ExitNode offers the box as exit node (default on).
	ExitNode *bool `yaml:"exit_node"`
	// Routes: LAN networks routed into the tailnet (subnet router), IPv4.
	Routes []string `yaml:"advertise_routes"`
	// SNAT: tailnet traffic into the LAN carries the box's LAN address
	// (default on). Exit-node traffic is never rewritten: rules with src_ip
	// see the device's tailnet address.
	SNAT *bool `yaml:"snat_routes"`
	// Port: tailscaled's UDP port (default 41641); forwarding it on the
	// router allows direct connections, otherwise they go through DERP.
	Port int `yaml:"port"`
	// AdminAccess: admin UI and SSH also answer the tailnet.
	AdminAccess bool `yaml:"admin_access"`
	// Ephemeral: state only in memory, the node logs in again with the auth
	// key on every start. Always on in the RAM-disk image.
	Ephemeral bool `yaml:"ephemeral"`
}

// WithDefaults fills hostname and port.
func (t TailscaleConfig) WithDefaults() TailscaleConfig {
	if t.Hostname == "" {
		t.Hostname = "mpvpn"
	}
	if t.Port == 0 {
		t.Port = 41641
	}
	return t
}

// ExitNodeOn: offer the box as exit node (default true).
func (t TailscaleConfig) ExitNodeOn() bool { return t.ExitNode == nil || *t.ExitNode }

// SNATOn: masquerade subnet-routed traffic into the LAN (default true).
func (t TailscaleConfig) SNATOn() bool { return t.SNAT == nil || *t.SNAT }

// Validate checks the section (config file).
func (t TailscaleConfig) Validate() error {
	if err := tailnet.ValidLoginServer(t.LoginServer); err != nil {
		return fmt.Errorf("tailscale.login_server: %w", err)
	}
	if err := tailnet.ValidAuthKey(t.AuthKey); err != nil {
		return fmt.Errorf("tailscale.auth_key: %w", err)
	}
	if t.Hostname != "" {
		if err := tailnet.ValidHostname(t.Hostname); err != nil {
			return fmt.Errorf("tailscale.hostname: %w", err)
		}
	}
	if t.Port < 0 || t.Port > 65535 {
		return fmt.Errorf("tailscale.port: 1 to 65535")
	}
	for _, r := range t.Routes {
		if _, err := ParseTailnetRoute(r); err != nil {
			return err
		}
	}
	return nil
}

// ParseTailnetRoute accepts an IPv4 network (IPv6 stays off on MPVPN hosts);
// the default route is the exit node's job, not a subnet route.
func ParseTailnetRoute(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("tailscale route %q: IPv4 network such as 192.168.178.0/24", s)
	}
	return p.Masked(), nil
}

// TailscaleKeys are the settings of the section (all live).
var TailscaleKeys = []string{"tailscale", "tailscale_server", "tailscale_hostname", "tailscale_exit_node", "tailscale_routes", "tailscale_snat", "tailscale_port", "tailscale_admin", "tailscale_ephemeral"}

// applyTailscaleSetting handles the tailscale_* settings; ok is false for
// other keys. "tailscale_server=tailscale" and "tailscale_routes=none" clear
// the value (an empty value means "not set" for every setting).
func applyTailscaleSetting(c *Config, key, val string) (ok bool, err error) {
	t := &c.Tailscale
	yesno := func(set func(bool)) error {
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		set(val == "yes")
		return nil
	}
	switch key {
	case "tailscale":
		return true, yesno(func(b bool) { t.Enabled = b })
	case "tailscale_exit_node":
		return true, yesno(func(b bool) { t.ExitNode = &b })
	case "tailscale_snat":
		return true, yesno(func(b bool) { t.SNAT = &b })
	case "tailscale_admin":
		return true, yesno(func(b bool) { t.AdminAccess = b })
	case "tailscale_ephemeral":
		return true, yesno(func(b bool) { t.Ephemeral = b })
	case "tailscale_server":
		if val == "tailscale" {
			t.LoginServer = ""
			return true, nil
		}
		val = strings.TrimRight(val, "/")
		if err := tailnet.ValidLoginServer(val); err != nil {
			return true, fmt.Errorf("tailscale_server: %w", err)
		}
		t.LoginServer = val
	case "tailscale_hostname":
		if err := tailnet.ValidHostname(val); err != nil {
			return true, fmt.Errorf("tailscale_hostname: %w", err)
		}
		t.Hostname = val
	case "tailscale_port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return true, fmt.Errorf("tailscale_port: 1 to 65535")
		}
		t.Port = n
	case "tailscale_routes":
		if val == "none" {
			t.Routes = nil
			return true, nil
		}
		var rs []string
		for _, f := range strings.Split(val, ",") {
			if f = strings.TrimSpace(f); f == "" {
				continue
			}
			p, err := ParseTailnetRoute(f)
			if err != nil {
				return true, err
			}
			rs = append(rs, p.String())
		}
		t.Routes = rs
	default:
		return false, nil
	}
	return true, nil
}

// tailscaleSettingValue returns the value of a tailscale_* setting.
func tailscaleSettingValue(c *Config, key string) (string, bool) {
	t := c.Tailscale.WithDefaults()
	yn := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	switch key {
	case "tailscale":
		return yn(t.Enabled), true
	case "tailscale_exit_node":
		return yn(t.ExitNodeOn()), true
	case "tailscale_snat":
		return yn(t.SNATOn()), true
	case "tailscale_admin":
		return yn(t.AdminAccess), true
	case "tailscale_ephemeral":
		return yn(t.Ephemeral), true
	case "tailscale_server":
		if t.LoginServer == "" {
			return "tailscale", true
		}
		return t.LoginServer, true
	case "tailscale_hostname":
		return t.Hostname, true
	case "tailscale_port":
		return strconv.Itoa(t.Port), true
	case "tailscale_routes":
		if len(t.Routes) == 0 {
			return "none", true
		}
		return strings.Join(t.Routes, ","), true
	}
	return "", false
}
