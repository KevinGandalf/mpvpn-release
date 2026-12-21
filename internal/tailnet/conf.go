// Package tailnet runs tailscaled for MPVPN (docs/tailscale.md):
//
//   - Tailscale uplinks: one tailscaled per uplink in userspace mode, logged
//     in at a Headscale server or at Tailscale, with an exit node of the
//     tailnet; MPVPN reaches it through tailscaled's local SOCKS5 server.
//   - Exit node: one tailscaled with the kernel interface tailscale0, so the
//     devices of the tailnet can send all their traffic through the box (and
//     its uplinks), optionally also into the LAN (subnet router).
//
// tailscaled and tailscale come from the Alpine package "tailscale"
// (BSD-3-Clause); MPVPN only starts them, it does not link Tailscale code.
// Log uploads to Tailscale are always off (--no-logs-no-support).
package tailnet

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// UplinkConfig is a parsed [Tailscale] section (an uplink's conf):
//
//	[Tailscale]
//	LoginServer = https://hs.example.org   (empty: Tailscale)
//	AuthKey     = …                        (pre-auth key; optional once logged in)
//	ExitNode    = exit-fra                 (name or 100.x address of the exit node; required)
//	Hostname    = mpvpn-fra                (name of the box in the tailnet)
//	Ephemeral   = no                       (yes: state only in memory)
//	UDP         = auto                     (auto, proxy, off)
type UplinkConfig struct {
	LoginServer string
	AuthKey     string
	ExitNode    string
	Hostname    string
	Ephemeral   bool
	UDP         string
}

// IsUplink reports whether conf is a Tailscale uplink.
func IsUplink(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		if strings.EqualFold(strings.TrimSpace(l), "[tailscale]") {
			return true
		}
	}
	return false
}

var (
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// exit node: a host name in the tailnet, a 100.x address or auto:any
	exitNodeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$`)
	authKeyRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,256}$`)
)

// ValidLoginServer checks a coordination server URL ("" = Tailscale).
func ValidLoginServer(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return fmt.Errorf("LoginServer %q: URL such as https://hs.example.org (empty for Tailscale)", s)
	}
	return nil
}

// ValidHostname checks a node name.
func ValidHostname(s string) error {
	if !hostnameRe.MatchString(s) {
		return fmt.Errorf("Hostname %q: lower-case letters, digits and '-', at most 63", s)
	}
	return nil
}

// ValidAuthKey checks the characters of a pre-auth key (Tailscale tskey-…,
// Headscale hskey-… or hex). It is passed to tailscale as a file, never on
// the command line.
func ValidAuthKey(s string) error {
	if s != "" && !authKeyRe.MatchString(s) {
		return errors.New("AuthKey: letters, digits, '-' and '_' only")
	}
	return nil
}

// DefaultHostname derives the node name from the uplink name.
func DefaultHostname(uplink string) string {
	var b strings.Builder
	b.WriteString("mpvpn-")
	for _, r := range strings.ToLower(uplink) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	h := strings.Trim(b.String(), "-")
	if len(h) > 63 {
		h = strings.TrimRight(h[:63], "-")
	}
	return h
}

// ParseUplink reads the [Tailscale] section of an uplink.
func ParseUplink(conf string) (*UplinkConfig, error) {
	c := &UplinkConfig{UDP: "auto"}
	in := false
	for _, raw := range strings.Split(strings.ReplaceAll(conf, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			in = strings.EqualFold(l, "[tailscale]")
			if !in {
				return nil, fmt.Errorf("Tailscale uplink: unknown section %s", l)
			}
			continue
		}
		if !in {
			return nil, fmt.Errorf("Tailscale uplink: %q outside [Tailscale]", l)
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return nil, fmt.Errorf("Tailscale uplink: line without '=': %q", l)
		}
		k, v = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(k), "_", "")), strings.TrimSpace(v)
		switch k {
		case "loginserver", "server", "controlurl":
			c.LoginServer = strings.TrimRight(v, "/")
		case "authkey":
			c.AuthKey = v
		case "exitnode":
			c.ExitNode = v
		case "hostname":
			c.Hostname = strings.ToLower(v)
		case "ephemeral":
			switch strings.ToLower(v) {
			case "yes", "true", "1", "on":
				c.Ephemeral = true
			case "no", "false", "0", "off", "":
				c.Ephemeral = false
			default:
				return nil, fmt.Errorf("Tailscale uplink: Ephemeral = %q (yes or no)", v)
			}
		case "udp":
			c.UDP = strings.ToLower(v)
		default:
			return nil, fmt.Errorf("Tailscale uplink: unknown key %q (LoginServer, AuthKey, ExitNode, Hostname, Ephemeral, UDP)", k)
		}
	}
	if err := ValidLoginServer(c.LoginServer); err != nil {
		return nil, fmt.Errorf("Tailscale uplink: %w", err)
	}
	if err := ValidAuthKey(c.AuthKey); err != nil {
		return nil, fmt.Errorf("Tailscale uplink: %w", err)
	}
	if c.ExitNode == "" {
		// Without an exit node tailscaled would send non-tailnet traffic
		// straight out of the host – past every tunnel.
		return nil, errors.New("Tailscale uplink: ExitNode is missing (name or 100.x address of the exit node in the tailnet)")
	}
	if !exitNodeRe.MatchString(c.ExitNode) {
		return nil, fmt.Errorf("Tailscale uplink: ExitNode %q: name, 100.x address or auto:any", c.ExitNode)
	}
	if c.Hostname != "" {
		if err := ValidHostname(c.Hostname); err != nil {
			return nil, fmt.Errorf("Tailscale uplink: %w", err)
		}
	}
	switch c.UDP {
	case "auto", "proxy", "off":
	default:
		return nil, fmt.Errorf("Tailscale uplink: UDP = %q (auto, proxy, off)", c.UDP)
	}
	return c, nil
}
