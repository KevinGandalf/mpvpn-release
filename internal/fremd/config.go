// Package fremd runs the official Linux client of a VPN provider as an MPVPN
// uplink ("Fremd-Client-Uplink", docs/fremd-client.md).
//
// Some providers only offer their own protocols in their own apps (AdGuard
// VPN, NordVPN's NordWhisper). MPVPN does not re-implement them. Instead it
// starts the provider's unmodified Linux client in a network namespace of its
// own and sends the uplink's connections through that namespace:
//
//   - socks mode (AdGuard VPN): the client offers a SOCKS5 server inside the
//     namespace; MPVPN reaches it there.
//   - tun mode (NordVPN, custom clients): the client builds its tunnel inside
//     the namespace; MPVPN opens its sockets in the namespace, the client's
//     routes take them into the tunnel.
//
// The namespace reaches the WAN over a veth pair (the client talks to its
// servers); MPVPN's own sockets in it carry FlowMark, and a firewall table in
// the namespace drops every packet with that mark that would leave over the
// veth: user traffic never leaves outside the provider's tunnel.
package fremd

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Config is a parsed [Client] section (an uplink's conf):
//
//	[Client]
//	Preset   = adguard            (adguard | nordvpn | surfshark | custom)
//	Location = de                 (passed to the client: country, city or server)
//	Protocol = nordwhisper        (nordvpn: nordlynx, nordwhisper, openvpn_udp, openvpn_tcp; adguard: auto, http2, quic)
//	Token    = …                  (nordvpn: access token of the Nord account)
//	Username = …                  (surfshark: service credentials, my.surfshark.com → manual setup)
//	Password = …
//	Binary   = /path              (where the client is installed; default per preset)
//	DNS      = 103.86.96.100      (tun mode: resolver inside the tunnel)
//	UDP      = auto               (socks mode: auto, proxy, off)
//	# custom only:
//	Start    = /opt/x/client --foreground
//	Mode     = tun | socks
//	Socks    = 127.0.0.1:1080
type Config struct {
	Preset   string
	Location string
	Protocol string
	Token    string
	Username string
	Password string
	Binary   string
	DNS      string
	UDP      string
	Start    []string
	Mode     string
	Socks    string
}

// Presets are the clients MPVPN knows how to drive.
var Presets = []string{"adguard", "nordvpn", "surfshark", "custom"}

// IsClient reports whether conf is a [Client] uplink.
func IsClient(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		if strings.EqualFold(strings.TrimSpace(l), "[client]") {
			return true
		}
	}
	return false
}

var (
	locationRe = regexp.MustCompile(`^[\p{L}0-9][\p{L}0-9 ._,'()-]{0,63}$`)
	protocolRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	tokenRe    = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{8,512}$`)
	serverRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*$`)
)

// Parse reads the [Client] section.
func Parse(conf string) (*Config, error) {
	c := &Config{UDP: "auto"}
	in := false
	start := ""
	for _, raw := range strings.Split(strings.ReplaceAll(conf, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			in = strings.EqualFold(l, "[client]")
			if !in {
				return nil, fmt.Errorf("client uplink: unknown section %s", l)
			}
			continue
		}
		if !in {
			return nil, fmt.Errorf("client uplink: %q outside [Client]", l)
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return nil, fmt.Errorf("client uplink: line without '=': %q", l)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "preset":
			c.Preset = strings.ToLower(v)
		case "location":
			c.Location = v
		case "protocol":
			c.Protocol = strings.ToLower(v)
		case "token":
			c.Token = v
		case "username":
			c.Username = v
		case "password":
			c.Password = v
		case "binary":
			c.Binary = v
		case "dns":
			c.DNS = v
		case "udp":
			c.UDP = strings.ToLower(v)
		case "start":
			start = v
		case "mode":
			c.Mode = strings.ToLower(v)
		case "socks":
			c.Socks = v
		default:
			return nil, fmt.Errorf("client uplink: unknown key %q (Preset, Location, Protocol, Token, Username, Password, Binary, DNS, UDP, Start, Mode, Socks)", k)
		}
	}
	if c.Preset == "" {
		return nil, errors.New("client uplink: Preset is missing (adguard, nordvpn, surfshark, custom)")
	}
	if c.Location != "" && !locationRe.MatchString(c.Location) {
		return nil, fmt.Errorf("client uplink: Location %q: letters, digits, space and . _ , ' ( ) -", c.Location)
	}
	if c.Protocol != "" && !protocolRe.MatchString(c.Protocol) {
		return nil, fmt.Errorf("client uplink: Protocol %q", c.Protocol)
	}
	if c.Token != "" && !tokenRe.MatchString(c.Token) {
		return nil, errors.New("client uplink: Token has characters that are not allowed")
	}
	if c.Binary != "" && !strings.HasPrefix(c.Binary, "/") {
		return nil, fmt.Errorf("client uplink: Binary %q must be an absolute path", c.Binary)
	}
	if c.DNS != "" {
		if net.ParseIP(c.DNS).To4() == nil {
			return nil, fmt.Errorf("client uplink: DNS %q must be an IPv4 address", c.DNS)
		}
	}
	switch c.UDP {
	case "auto", "proxy", "off":
	default:
		return nil, fmt.Errorf("client uplink: UDP = %q (auto, proxy, off)", c.UDP)
	}
	if start != "" {
		args, err := splitArgs(start)
		if err != nil {
			return nil, fmt.Errorf("client uplink: Start: %w", err)
		}
		c.Start = args
	}
	switch c.Preset {
	case "adguard":
		if c.Protocol != "" && c.Protocol != "auto" && c.Protocol != "http2" && c.Protocol != "quic" {
			return nil, fmt.Errorf("client uplink: AdGuard Protocol %q (auto, http2, quic)", c.Protocol)
		}
		if c.Token != "" {
			return nil, errors.New("client uplink: AdGuard has no Token – log in once with: mpvpn -client-run <uplink> -- adguardvpn-cli login")
		}
	case "nordvpn":
		switch c.Protocol {
		case "", "nordlynx", "nordwhisper", "openvpn_udp", "openvpn_tcp":
		default:
			return nil, fmt.Errorf("client uplink: NordVPN Protocol %q (nordlynx, nordwhisper, openvpn_udp, openvpn_tcp)", c.Protocol)
		}
	case "surfshark":
		c.Location = strings.ToLower(c.Location)
		if c.Location == "" {
			return nil, errors.New("client uplink: Surfshark needs Location = <server>, e.g. de-fra or de-fra.prod.surfshark.com")
		}
		if !serverRe.MatchString(c.Location) {
			return nil, fmt.Errorf("client uplink: Surfshark Location %q: a server name such as de-fra", c.Location)
		}
		if c.Username == "" || c.Password == "" {
			return nil, errors.New("client uplink: Surfshark needs Username and Password (service credentials: my.surfshark.com → VPN → Manual setup)")
		}
		if c.Protocol != "" && c.Protocol != "dausos" {
			return nil, fmt.Errorf("client uplink: Surfshark Protocol %q (dausos)", c.Protocol)
		}
		if c.Token != "" {
			return nil, errors.New("client uplink: Surfshark has no Token – use Username and Password")
		}
	case "custom":
		if len(c.Start) == 0 {
			return nil, errors.New("client uplink: custom needs Start = <command that runs the client in the foreground>")
		}
		if !strings.HasPrefix(c.Start[0], "/") {
			return nil, fmt.Errorf("client uplink: Start %q: the program needs an absolute path", c.Start[0])
		}
		switch c.Mode {
		case "tun":
		case "socks":
			if c.Socks == "" {
				c.Socks = "127.0.0.1:1080"
			}
		default:
			return nil, errors.New("client uplink: custom needs Mode = tun or socks")
		}
	default:
		return nil, fmt.Errorf("client uplink: unknown Preset %q (adguard, nordvpn, surfshark, custom)", c.Preset)
	}
	if c.Preset != "custom" && (len(c.Start) > 0 || c.Mode != "" || c.Socks != "") {
		return nil, errors.New("client uplink: Start, Mode and Socks are only for Preset = custom")
	}
	if c.Preset != "surfshark" && (c.Username != "" || c.Password != "") {
		return nil, errors.New("client uplink: Username and Password are only for Preset = surfshark")
	}
	if strings.ContainsAny(c.Username+c.Password, "\x00\r\n") || len(c.Username) > 256 || len(c.Password) > 256 {
		return nil, errors.New("client uplink: Username/Password too long or with line breaks")
	}
	if c.Socks != "" {
		h, p, err := net.SplitHostPort(c.Socks)
		if err != nil || net.ParseIP(h).To4() == nil || p == "" {
			return nil, fmt.Errorf("client uplink: Socks %q must be IPv4:port", c.Socks)
		}
	}
	return c, nil
}

// splitArgs splits a command line at spaces; '…' and "…" keep spaces.
func splitArgs(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	have := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, have = r, true
		case r == ' ' || r == '\t':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote")
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}
