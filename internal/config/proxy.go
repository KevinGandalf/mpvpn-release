package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ProxyConfig is the web proxy for the devices of the LAN and the VLANs
// (docs/proxy.md): HTTP is forwarded (with a cache in RAM), HTTPS is passed
// through as a tunnel and never decrypted.
type ProxyConfig struct {
	Enabled bool `yaml:"enabled"`
	// Port the proxy listens on (default 3128).
	Port int `yaml:"port,omitempty"`
	// DHCP: MPVPN's DHCP servers hand out the address of the PAC file
	// (option 252, WPAD) in the networks that may use the proxy.
	DHCP bool `yaml:"dhcp,omitempty"`
	// Networks that may use the proxy: "lan" and VLAN IDs. Empty = all.
	Networks []string `yaml:"networks,omitempty"`
	// CacheMB is the size of the HTTP cache in RAM (default 64, 0 = off).
	// logging.no_log switches the cache off.
	CacheMB *int `yaml:"cache_mb,omitempty"`
	// Ports devices may reach through the proxy (default
	// "80,443,1024-65535").
	Ports string `yaml:"ports,omitempty"`
}

const (
	ProxyDefaultPort    = 3128
	ProxyDefaultCacheMB = 64
	ProxyDefaultPorts   = "80,443,1024-65535"
	proxyMaxCacheMB     = 4096
)

// PortRange is an inclusive range of TCP ports.
type PortRange struct{ From, To uint16 }

// WithDefaults fills in the port and the port list.
func (p ProxyConfig) WithDefaults() ProxyConfig {
	if p.Port == 0 {
		p.Port = ProxyDefaultPort
	}
	if strings.TrimSpace(p.Ports) == "" {
		p.Ports = ProxyDefaultPorts
	}
	return p
}

// CacheSizeMB is the configured cache size; 0 with noLog (the cache would
// remember which pages were loaded).
func (p ProxyConfig) CacheSizeMB(noLog bool) int {
	if noLog {
		return 0
	}
	if p.CacheMB == nil {
		return ProxyDefaultCacheMB
	}
	return *p.CacheMB
}

// Serves reports whether the network ("lan" or a VLAN ID) may use the proxy.
func (p ProxyConfig) Serves(network string) bool {
	if !p.Enabled {
		return false
	}
	nets, _ := ParseProxyNetworks(strings.Join(p.Networks, ",")) // "LAN", "all" in the file
	if len(nets) == 0 {
		return true
	}
	for _, n := range nets {
		if n == network {
			return true
		}
	}
	return false
}

// WPADPort is the port announced by DHCP in network, 0 = not announced.
func (p ProxyConfig) WPADPort(network string) int {
	if !p.DHCP || !p.Serves(network) {
		return 0
	}
	return p.WithDefaults().Port
}

// ProxyPortUsedBy names the service of this host whose TCP port the proxy is
// set to, "" if there is none. The proxy starts before most of them and would
// otherwise lock the admin out after a reboot.
func (c *Config) ProxyPortUsedBy() string {
	port := c.Proxy.WithDefaults().Port
	if t := c.Telegram.WithDefaults(); t.SOCKS() && t.Port == port {
		return "the Telegram proxy"
	}
	return c.tcpPortUsedBy(port)
}

// tcpPortUsedBy names the service of this host on a TCP port.
func (c *Config) tcpPortUsedBy(want int) string {
	at := func(addr string) int {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			return 0
		}
		n, _ := strconv.Atoi(p)
		return n
	}
	ssh := 22
	if c.SSH.Managed && c.SSH.Port != 0 {
		ssh = c.SSH.Port
	}
	h3 := 0
	if h := c.RoadWarrior.HTTP3; h.Enabled {
		if h3 = h.Port; h3 == 0 {
			h3 = 443
		}
	}
	obfs := 0
	if c.Obfuscation.Enabled {
		obfs = at(c.Obfuscation.Listen)
	}
	for _, s := range []struct {
		name string
		port int
	}{{"the admin interface", at(c.Admin.Listen)}, {"SSH", ssh}, {"DNS", 53}, {"DNS", at(c.DNS.Local)},
		{"the status API", at(c.Listen)}, {"the HTTPS access", h3}, {"obfuscation", obfs}} {
		if s.port == want {
			return s.name
		}
	}
	return ""
}

// Validate checks the section.
func (p ProxyConfig) Validate() error {
	if p.Port < 0 || p.Port > 65535 {
		return fmt.Errorf("proxy_port: 1 to 65535")
	}
	if p.CacheMB != nil && (*p.CacheMB < 0 || *p.CacheMB > proxyMaxCacheMB) {
		return fmt.Errorf("proxy_cache_mb: 0 (off) to %d", proxyMaxCacheMB)
	}
	if _, err := ParseProxyNetworks(strings.Join(p.Networks, ",")); err != nil {
		return err
	}
	_, err := ParsePortRanges(p.WithDefaults().Ports)
	return err
}

// ParseProxyNetworks reads "lan,10,20"; "all" or "" is the empty list (all).
func ParseProxyNetworks(val string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(strings.ToLower(val), func(r rune) bool { return r == ',' || r == ' ' }) {
		if f == "all" {
			return nil, nil
		}
		if f != "lan" {
			n, err := strconv.Atoi(f)
			if err != nil || n < 1 || n > 4094 {
				return nil, fmt.Errorf("proxy_networks: all, or a list of lan and VLAN IDs, e.g. lan,10 (got %q)", f)
			}
			f = strconv.Itoa(n)
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, nil
}

// ParsePortRanges reads "80,443,1024-65535".
func ParsePortRanges(val string) ([]PortRange, error) {
	var out []PortRange
	for _, f := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' }) {
		a, b, isRange := strings.Cut(f, "-")
		if !isRange {
			b = a
		}
		from, err1 := strconv.ParseUint(a, 10, 16)
		to, err2 := strconv.ParseUint(b, 10, 16)
		if err1 != nil || err2 != nil || from == 0 || to < from {
			return nil, fmt.Errorf("proxy_ports: ports and ranges like 80,443,1024-65535 (got %q)", f)
		}
		out = append(out, PortRange{uint16(from), uint16(to)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("proxy_ports: at least one port")
	}
	return out, nil
}

// proxySettings are the admin settings of this section.
var proxySettings = []string{"proxy", "proxy_port", "proxy_dhcp", "proxy_networks", "proxy_cache_mb", "proxy_ports"}

func init() {
	for _, k := range proxySettings {
		settingNeedsRestart[k] = false
	}
	SettingKeys = append(SettingKeys, proxySettings...)
}

// applyProxySetting handles the proxy_* settings; ok = key was one of them.
func applyProxySetting(c *Config, key, val string) (ok bool, err error) {
	p := c.Proxy
	switch key {
	case "proxy", "proxy_dhcp":
		if val != "yes" && val != "no" {
			return true, fmt.Errorf("%s: yes or no", key)
		}
		if key == "proxy" {
			p.Enabled = val == "yes"
		} else {
			p.DHCP = val == "yes"
		}
	case "proxy_port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return true, fmt.Errorf("proxy_port: 1 to 65535")
		}
		p.Port = n
	case "proxy_networks":
		if p.Networks, err = ParseProxyNetworks(val); err != nil {
			return true, err
		}
	case "proxy_cache_mb":
		n, err := strconv.Atoi(val)
		if err != nil {
			return true, fmt.Errorf("proxy_cache_mb: 0 (off) to %d", proxyMaxCacheMB)
		}
		p.CacheMB = &n
	case "proxy_ports":
		p.Ports = val
	default:
		return false, nil
	}
	if err := p.Validate(); err != nil {
		return true, err
	}
	c.Proxy = p
	return true, nil
}

func proxySettingValue(c *Config, key string) (string, bool) {
	p := c.Proxy.WithDefaults()
	switch key {
	case "proxy":
		return yesNo(p.Enabled), true
	case "proxy_dhcp":
		return yesNo(p.DHCP), true
	case "proxy_port":
		return strconv.Itoa(p.Port), true
	case "proxy_networks":
		if len(p.Networks) == 0 {
			return "all", true
		}
		return strings.Join(p.Networks, ","), true
	case "proxy_cache_mb":
		return strconv.Itoa(p.CacheSizeMB(false)), true
	case "proxy_ports":
		return p.Ports, true
	}
	return "", false
}
