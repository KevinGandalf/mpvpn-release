// Package transport carries the UDP datagrams of a WireGuard (or AmneziaWG)
// uplink over a different path than plain UDP: a Shadowsocks server (AEAD UDP
// relay) or a SOCKS5 proxy (UDP ASSOCIATE). The uplink can list several
// transports; it uses the first that gets an answer (auto-fallback).
//
// Configuration is a [Transport] section in the wg-quick file of the uplink:
//
//	[Transport]
//	Order       = udp, shadowsocks, socks5, https
//	Shadowsocks = ss://chacha20-ietf-poly1305:secret@203.0.113.7:8388
//	SOCKS5      = socks5://user:pass@198.51.100.2:1080
//	SwitchAfter = 15s
//	ProbeEvery  = 60s
//
// Order is the fallback order: "udp" is plain WireGuard, "https" is the
// TLS/WebSocket wrapper configured in the [Obfuscation] section (builds
// with -tags obfs). A single entry pins the uplink to that transport.
// Without Order the uplink tries udp first, then every transport configured
// in this section in the order shadowsocks, socks5.
package transport

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Names of the transports.
const (
	UDP         = "udp"
	Shadowsocks = "shadowsocks"
	SOCKS5      = "socks5"
	HTTPS       = "https"
)

// Defaults for the fallback timers.
const (
	DefaultSwitchAfter = 15 * time.Second
	DefaultProbeEvery  = 60 * time.Second
)

// Config is a parsed [Transport] section.
type Config struct {
	Order       []string
	Shadowsocks *SSConfig
	SOCKS5      *SOCKS5Config
	SwitchAfter time.Duration // unanswered handshake initiations for this long: next transport
	ProbeEvery  time.Duration // while on a fallback: retry the preferred ones this often
}

// SSConfig is a Shadowsocks server (AEAD ciphers, UDP relay).
type SSConfig struct {
	Method   string
	Password string
	Server   string // host:port
}

// SOCKS5Config is a SOCKS5 proxy that supports UDP ASSOCIATE.
type SOCKS5Config struct {
	Server   string // host:port
	User     string
	Password string
}

// Has reports whether conf carries a [Transport] section.
func Has(conf string) bool {
	for _, line := range strings.Split(conf, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), "[transport]") {
			return true
		}
	}
	return false
}

// Parse reads the [Transport] section of a wg-quick text (nil when absent).
func Parse(conf string) (*Config, error) {
	conf = strings.ReplaceAll(conf, "\r\n", "\n")
	in, found := false, false
	c := &Config{}
	for _, raw := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.EqualFold(line, "[transport]")
			found = found || in
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("[Transport]: line without '=': %q", line)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch k {
		case "order":
			c.Order = nil
			for _, f := range strings.Split(v, ",") {
				if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
					c.Order = append(c.Order, f)
				}
			}
		case "shadowsocks", "ss":
			c.Shadowsocks, err = ParseSSURL(v)
		case "socks5", "socks":
			c.SOCKS5, err = ParseSOCKS5URL(v)
		case "switchafter":
			c.SwitchAfter, err = parseDur(v)
		case "probeevery":
			c.ProbeEvery, err = parseDur(v)
		default:
			return nil, fmt.Errorf("[Transport]: unknown key %q", k)
		}
		if err != nil {
			return nil, fmt.Errorf("[Transport] %s: %w", k, err)
		}
	}
	if !found {
		return nil, nil
	}
	if c.SwitchAfter <= 0 {
		c.SwitchAfter = DefaultSwitchAfter
	}
	if c.ProbeEvery <= 0 {
		c.ProbeEvery = DefaultProbeEvery
	}
	if len(c.Order) == 0 {
		c.Order = []string{UDP}
		if c.Shadowsocks != nil {
			c.Order = append(c.Order, Shadowsocks)
		}
		if c.SOCKS5 != nil {
			c.Order = append(c.Order, SOCKS5)
		}
	}
	seen := map[string]bool{}
	for _, n := range c.Order {
		if seen[n] {
			return nil, fmt.Errorf("[Transport] Order: %s listed twice", n)
		}
		seen[n] = true
		switch n {
		case UDP, HTTPS:
		case Shadowsocks:
			if c.Shadowsocks == nil {
				return nil, fmt.Errorf("[Transport] Order: shadowsocks needs a Shadowsocks = ss://… line")
			}
		case SOCKS5:
			if c.SOCKS5 == nil {
				return nil, fmt.Errorf("[Transport] Order: socks5 needs a SOCKS5 = socks5://… line")
			}
		default:
			return nil, fmt.Errorf("[Transport] Order: unknown transport %q (udp, shadowsocks, socks5, https)", n)
		}
	}
	return c, nil
}

// Uses reports whether the order contains transport n.
func (c *Config) Uses(n string) bool {
	for _, o := range c.Order {
		if o == n {
			return true
		}
	}
	return false
}

func parseDur(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if n, aerr := strconv.Atoi(v); aerr == nil {
		d, err = time.Duration(n)*time.Second, nil
	}
	if err != nil {
		return 0, err
	}
	if d < time.Second || d > time.Hour {
		return 0, fmt.Errorf("%s: between 1s and 1h", v)
	}
	return d, nil
}

// ParseSSURL reads ss://method:password@host:port, also in the SIP002 form
// ss://BASE64URL(method:password)@host:port. Plugins are not supported.
func ParseSSURL(s string) (*SSConfig, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "ss" || u.Host == "" || u.User == nil {
		return nil, fmt.Errorf("expected ss://method:password@host:port")
	}
	if u.Query().Get("plugin") != "" {
		return nil, fmt.Errorf("Shadowsocks plugins are not supported")
	}
	method, pass := u.User.Username(), ""
	if p, ok := u.User.Password(); ok {
		pass = p
	} else {
		// SIP002: user info is base64url("method:password"), padding optional
		raw := strings.TrimRight(method, "=")
		b, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			if b, err = base64.RawStdEncoding.DecodeString(raw); err != nil {
				return nil, fmt.Errorf("user info is neither method:password nor base64")
			}
		}
		m, p, ok := strings.Cut(string(b), ":")
		if !ok {
			return nil, fmt.Errorf("user info is neither method:password nor base64")
		}
		method, pass = m, p
	}
	method = strings.ToLower(method)
	if _, err := cipherFor(method); err != nil {
		return nil, err
	}
	if pass == "" {
		return nil, fmt.Errorf("empty password")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("server %q: %v", u.Host, err)
	}
	return &SSConfig{Method: method, Password: pass, Server: u.Host}, nil
}

// ParseSOCKS5URL reads socks5://[user[:password]@]host:port.
func ParseSOCKS5URL(s string) (*SOCKS5Config, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" {
		return nil, fmt.Errorf("expected socks5://[user:password@]host:port")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("server %q: %v", u.Host, err)
	}
	c := &SOCKS5Config{Server: u.Host}
	if u.User != nil {
		c.User = u.User.Username()
		c.Password, _ = u.User.Password()
		if len(c.User) > 255 || len(c.Password) > 255 {
			return nil, fmt.Errorf("user name and password: at most 255 bytes each")
		}
	}
	return c, nil
}
