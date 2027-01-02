package config

import (
	"fmt"
	"strconv"
	"strings"
)

// TelegramConfig is the built-in Telegram proxy (docs/telegram-proxy.md).
type TelegramConfig struct {
	// Mode: off (default) | vpn (SOCKS5, only through the road-warrior
	// tunnel) | web (Telegram's WEB proxy behind the HTTPS camouflage) | both.
	Mode string `yaml:"mode,omitempty"`
	// Port of the SOCKS5 proxy (default 1080).
	Port int `yaml:"port,omitempty"`
	// LAN: devices of the local networks may use the SOCKS5 proxy as well.
	LAN bool `yaml:"lan,omitempty"`
	// VPN and Web: the tunnels each mode uses.
	VPN TelegramPool `yaml:"vpn,omitempty"`
	Web TelegramPool `yaml:"web,omitempty"`
}

// TelegramPool selects the tunnels of one mode. "direct" is never allowed.
type TelegramPool struct {
	// Uplinks by name; empty = all VPN uplinks.
	Uplinks []string `yaml:"uplinks,omitempty"`
	// Ordered: always the first healthy one of the list instead of balancing.
	Ordered bool `yaml:"ordered,omitempty"`
	// Fallback: with all of them down another VPN uplink may step in
	// (default: the proxy stops).
	Fallback bool `yaml:"fallback,omitempty"`
}

const TelegramDefaultPort = 1080

// WithDefaults fills in mode and port.
func (t TelegramConfig) WithDefaults() TelegramConfig {
	if t.Mode == "" {
		t.Mode = "off"
	}
	if t.Port == 0 {
		t.Port = TelegramDefaultPort
	}
	return t
}

// SOCKS reports whether the SOCKS5 side is on, WebOn the WEB side.
func (t TelegramConfig) SOCKS() bool { return t.Mode == "vpn" || t.Mode == "both" }
func (t TelegramConfig) WebOn() bool { return t.Mode == "web" || t.Mode == "both" }

// Validate checks the section.
func (t TelegramConfig) Validate() error {
	switch t.Mode {
	case "", "off", "vpn", "web", "both":
	default:
		return fmt.Errorf("tg_mode: off, vpn, web or both")
	}
	if t.Port < 0 || t.Port > 65535 {
		return fmt.Errorf("tg_port: 1 to 65535")
	}
	for _, p := range []TelegramPool{t.VPN, t.Web} {
		for _, u := range p.Uplinks {
			if strings.EqualFold(strings.TrimSpace(u), "direct") {
				return fmt.Errorf("tg_uplinks: the Telegram proxy never goes out directly, only through VPN tunnels")
			}
		}
	}
	return nil
}

// TelegramPortUsedBy names the service of this host that owns the SOCKS5
// port ("" = free).
func (c *Config) TelegramPortUsedBy() string {
	port := c.Telegram.WithDefaults().Port
	if c.Proxy.Enabled && c.Proxy.WithDefaults().Port == port {
		return "the web proxy"
	}
	if r := c.RoadWarrior.WithDefaults(); r.Enabled && r.PSKServiceOn() && r.Port == port {
		return "the preshared-key service"
	}
	return c.tcpPortUsedBy(port)
}

// telegramSettings are the admin settings of this section.
var telegramSettings = []string{"tg_mode", "tg_port", "tg_lan",
	"tg_vpn_uplinks", "tg_vpn_ordered", "tg_vpn_fallback",
	"tg_web_uplinks", "tg_web_ordered", "tg_web_fallback"}

// TelegramSettings lists the admin settings of the Telegram proxy.
func TelegramSettings() []string { return append([]string(nil), telegramSettings...) }

func init() {
	for _, k := range telegramSettings {
		settingNeedsRestart[k] = false
	}
	SettingKeys = append(SettingKeys, telegramSettings...)
}

func applyTelegramSetting(c *Config, key, val string) (ok bool, err error) {
	t := c.Telegram
	pool := &t.VPN
	if strings.HasPrefix(key, "tg_web_") {
		pool = &t.Web
	}
	yes := func(dst *bool) error {
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		*dst = val == "yes"
		return nil
	}
	switch key {
	case "tg_mode":
		t.Mode = strings.ToLower(val)
	case "tg_port":
		n, e := strconv.Atoi(val)
		if e != nil || n < 1 || n > 65535 {
			return true, fmt.Errorf("tg_port: 1 to 65535")
		}
		t.Port = n
	case "tg_lan":
		err = yes(&t.LAN)
	case "tg_vpn_ordered", "tg_web_ordered":
		err = yes(&pool.Ordered)
	case "tg_vpn_fallback", "tg_web_fallback":
		err = yes(&pool.Fallback)
	case "tg_vpn_uplinks", "tg_web_uplinks":
		pool.Uplinks = nil
		if !strings.EqualFold(val, "all") {
			seen := map[string]bool{}
			for _, f := range strings.Split(val, ",") {
				if f = strings.TrimSpace(f); f != "" && !seen[f] {
					seen[f] = true
					pool.Uplinks = append(pool.Uplinks, f)
				}
			}
			if len(pool.Uplinks) == 0 {
				err = fmt.Errorf("%s: all, or names of uplinks separated by commas", key)
			}
		}
	default:
		return false, nil
	}
	if err == nil {
		err = t.Validate()
	}
	if err == nil {
		c.Telegram = t
	}
	return true, err
}

func telegramSettingValue(c *Config, key string) (string, bool) {
	t := c.Telegram.WithDefaults()
	pool := t.VPN
	if strings.HasPrefix(key, "tg_web_") {
		pool = t.Web
	}
	switch key {
	case "tg_mode":
		return t.Mode, true
	case "tg_port":
		return strconv.Itoa(t.Port), true
	case "tg_lan":
		return yesNo(t.LAN), true
	case "tg_vpn_ordered", "tg_web_ordered":
		return yesNo(pool.Ordered), true
	case "tg_vpn_fallback", "tg_web_fallback":
		return yesNo(pool.Fallback), true
	case "tg_vpn_uplinks", "tg_web_uplinks":
		if len(pool.Uplinks) == 0 {
			return "all", true
		}
		return strings.Join(pool.Uplinks, ","), true
	}
	return "", false
}

// TelegramWebProblem says why the WEB side cannot run with these settings
// ("" = it can): rw, h3, https, port or domain.
func (c *Config) TelegramWebProblem() string {
	h := c.RoadWarrior.HTTP3.WithDefaults()
	switch {
	case !c.RoadWarrior.Enabled:
		return "rw"
	case !h.Enabled:
		return "h3"
	case !h.HTTPSOn():
		return "https"
	case h.Port != 443:
		return "port" // Telegram knows no other
	case h.Domain == "":
		return "domain" // Telegram refuses addresses and self-signed certificates
	}
	return ""
}
