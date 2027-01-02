package config

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/hostcfg"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Settings the admin UI can change. They are stored in the admin database and
// override the config file. Live settings take effect immediately; the others
// (TUN device, DNS listener address) on the next restart.
var settingNeedsRestart = map[string]bool{
	"strategy":             false,
	"dns_tunnel":           false,
	"dns_direct":           false,
	"admin_listen":         false,
	"ssh_port":             false,
	"ssh_password":         false,
	"ssh_user":             false,
	"ssh_keys":             false,
	"health_probe":         false,
	"health_interval":      false,
	"no_log":               false,
	"dns_top_domains":      false,
	"dns_sinkhole":         false,
	"dns_sinkhole_custom":  false,
	"dns_sinkhole_lists":   false,
	"dns_sinkhole_allow":   false,
	"dns_sinkhole_deny":    false,
	"dns_sinkhole_targets": false,
	"dns_sinkhole_host":    false,
	"update_check":         false,
	"deadman_days":         false,
	"obfs_enabled":         true,
	"obfs_mode":            true,
	"obfs_listen":          true,
	"obfs_target":          true,
	"obfs_path":            true,
	"obfs_domain":          true,
	"obfs_decoy":           true,
	"paranoid":             false,
	"paranoid_interval":    false,
	"paranoid_grace":       false,
	"paranoid_protocols":   false,
	"paranoid_bind":        false,
	"paranoid_action":      false,
	"rotation":             false,
	"rotation_mode":        false,
	"rotation_interval":    false,
	"rotation_pool":        false,
	"rotation_active":      false,
	"rotation_order":       false,
	"rotation_endpoints":   false,
	"rotation_unit":        false,
	"rotation_groups":      false,
	"pq_auto":              true,
	"mullvad_api":          false,
	"mgmt_wg":              false,
	"mgmt_wg_port":         false,
	"mgmt_wg_address":      false,
	"rw_wg":                false,
	"rw_wg_port":           false,
	"rw_wg_address":        false,
	"rw_wg_endpoint":       false,
	"rw_wg_mtu":            false,
	"rw_wg_dns":            false,
	"rw_wg_keepalive":      false,
	"rw_wg_lan":            false,
	"rw_wg_psk":            false,
	"rw_h3":                false,
	"rw_h3_port":           false,
	"rw_h3_domain":         false,
	"rw_h3_masquerade":     false,
	"rw_h3_https":          false,
	"rw_h3_acme":           false,
	"rw_h3_email":          false,
	"rw_h3_staging":        false,
	"rw_h3_dns":            false,
	"rw_h3_dns_hook":       false,
	"rw_h3_cert":           false,
	"rw_h3_key":            false,
	"rw_h3_error_page":     false,
	"rw_h3_server":         false,
	"mgmt_wg_endpoint":     false,
	"mgmt_wg_lan":          false,
	"update_auto":          false,
	"update_url":           false,
	"os_update":            false,
	"os_update_days":       false,
	"os_update_time":       false,
	"os_update_scope":      false,
	"os_update_reboot":     false,
	"dns_local":            true,
	"tun_name":             true,
	"tun_mtu":              true,
	"tun_address":          true,
	"vlans":                false,
	"clients_discovery":    false,
	"clients_scan":         false,
	"clients_log":          false,
	// tailnet: the box as exit node / subnet router (docs/tailscale.md)
	"tailscale":           false,
	"tailscale_server":    false,
	"tailscale_hostname":  false,
	"tailscale_exit_node": false,
	"tailscale_routes":    false,
	"tailscale_snat":      false,
	"tailscale_port":      false,
	"tailscale_admin":     false,
	"tailscale_ephemeral": false,
	"clients_notify":      false,
	"clients_known":       false,
	"clients_notify_url":  false,
}

var hostnameRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// SettingKeys lists the admin-editable settings in display order.
var SettingKeys = []string{"strategy", "tun_name", "tun_mtu", "tun_address", "dns_local", "dns_tunnel", "dns_direct", "dns_top_domains", "dns_sinkhole", "dns_sinkhole_custom", "dns_sinkhole_lists", "dns_sinkhole_allow", "dns_sinkhole_deny", "dns_sinkhole_targets", "dns_sinkhole_host", "no_log", "health_interval", "health_probe", "admin_listen", "ssh_port", "ssh_password", "ssh_user", "ssh_keys", "update_check", "update_auto", "update_url", "os_update", "os_update_days", "os_update_time", "os_update_scope", "os_update_reboot", "deadman_days", "obfs_enabled", "obfs_mode", "obfs_listen", "obfs_target", "obfs_path", "obfs_domain", "obfs_decoy", "paranoid", "paranoid_interval", "paranoid_grace", "paranoid_protocols", "paranoid_bind", "paranoid_action", "rotation", "rotation_mode", "rotation_interval", "rotation_pool", "rotation_active", "rotation_order", "rotation_endpoints", "rotation_unit", "rotation_groups", "pq_auto", "mullvad_api", "mgmt_wg", "mgmt_wg_port", "mgmt_wg_address", "mgmt_wg_endpoint", "mgmt_wg_lan", "rw_wg", "rw_wg_port", "rw_wg_address", "rw_wg_endpoint", "rw_wg_mtu", "rw_wg_dns", "rw_wg_keepalive", "rw_wg_lan", "rw_wg_psk", "rw_h3", "rw_h3_port", "rw_h3_domain", "rw_h3_masquerade", "rw_h3_https", "rw_h3_acme", "rw_h3_email", "rw_h3_staging", "rw_h3_dns", "rw_h3_dns_hook", "rw_h3_cert", "rw_h3_key", "rw_h3_error_page", "rw_h3_server", "vlans", "clients_discovery", "clients_scan", "clients_log", "clients_notify", "clients_known", "clients_notify_url", "tailscale", "tailscale_server", "tailscale_hostname", "tailscale_exit_node", "tailscale_routes", "tailscale_snat", "tailscale_port", "tailscale_admin", "tailscale_ephemeral"}

// HostSettings change services of the host (admin UI listener, sshd); they
// are applied right away and rejected when that fails.
var HostSettings = map[string]bool{"admin_listen": true, "ssh_port": true, "ssh_password": true, "ssh_user": true, "ssh_keys": true}

var unixUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// SettingNeedsRestart reports whether a setting only applies after a restart.
func SettingNeedsRestart(key string) bool { return settingNeedsRestart[key] }

var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// ValidStrategy reports whether name is a known balancing strategy.
func ValidStrategy(name string) bool {
	switch name {
	case "sticky", "wrr", "leastconn", "lowest-rtt", "failover", "bandwidth":
		return true
	}
	return false
}

// ApplySetting validates one stored setting and writes it into c. An empty
// value means "use the config file" and leaves c unchanged.
func ApplySetting(c *Config, key, val string) error {
	if _, ok := settingNeedsRestart[key]; !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return nil
	}
	if ok, err := applyTailscaleSetting(c, key, val); ok {
		return err
	}
	if ok, err := applyProxySetting(c, key, val); ok {
		return err
	}
	if ok, err := applyTelegramSetting(c, key, val); ok {
		return err
	}
	if strings.HasPrefix(key, "dns_sinkhole") {
		return applySinkholeSetting(&c.DNS.Sinkhole, key, val)
	}
	hostPort := func() error {
		if _, _, err := net.SplitHostPort(val); err != nil {
			return fmt.Errorf("%s: want host:port, got %q", key, val)
		}
		return nil
	}
	switch key {
	case "strategy":
		if !ValidStrategy(val) {
			return fmt.Errorf("invalid strategy %q (valid: sticky, wrr, leastconn, lowest-rtt, failover, bandwidth)", val)
		}
		c.Strategy = val
	case "tun_name":
		if !ifaceName.MatchString(val) {
			return fmt.Errorf("tun_name: 1-15 characters of A-Z a-z 0-9 _ . -")
		}
		c.TUN.Name = val
	case "tun_mtu":
		mtu, err := strconv.Atoi(val)
		if err != nil || mtu < 576 || mtu > 9000 {
			return fmt.Errorf("tun_mtu: number between 576 and 9000")
		}
		c.TUN.MTU = mtu
	case "tun_address":
		p, err := netip.ParsePrefix(val)
		if err != nil {
			return fmt.Errorf("tun_address: CIDR like 10.99.0.1/24")
		}
		c.TUN.Address = p
	case "dns_local":
		if err := hostPort(); err != nil {
			return err
		}
		c.DNS.Local = val
	case "dns_tunnel":
		if err := hostPort(); err != nil {
			return err
		}
		c.DNS.TunnelDNS = val
	case "admin_listen":
		if err := hostPort(); err != nil {
			return err
		}
		if _, p, _ := net.SplitHostPort(val); p == "" || p == "0" {
			return fmt.Errorf("admin_listen: needs a port, e.g. :8443")
		}
		c.Admin.Listen = val
	case "ssh_port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("ssh_port: number between 1 and 65535")
		}
		c.SSH.Managed, c.SSH.Port = true, n
	case "ssh_password":
		switch val {
		case "yes":
			c.SSH.PasswordAuth = true
		case "no":
			c.SSH.PasswordAuth = false
		default:
			return fmt.Errorf("ssh_password: yes or no")
		}
		c.SSH.Managed = true
	case "ssh_user":
		if !unixUser.MatchString(val) {
			return fmt.Errorf("ssh_user: a Unix user name like root or admin")
		}
		c.SSH.Managed, c.SSH.User = true, val
	case "ssh_keys":
		keys, err := hostcfg.CheckKeys(strings.Split(val, "\n"))
		if err != nil {
			return fmt.Errorf("ssh_keys: %w", err)
		}
		c.SSH.Managed, c.SSH.Keys = true, keys
	case "dns_direct":
		list, err := ParseDNSList(val)
		if err != nil {
			return err
		}
		c.DNS.DirectServers = list
	case "dns_top_domains":
		switch val {
		case "yes":
			on := true
			c.DNS.TopDomains = &on
		case "no":
			off := false
			c.DNS.TopDomains = &off
		default:
			return fmt.Errorf("dns_top_domains: yes or no")
		}
	case "obfs_enabled":
		switch val {
		case "yes", "no":
			c.Obfuscation.Enabled = val == "yes"
		default:
			return fmt.Errorf("obfs_enabled: yes or no")
		}
	case "obfs_mode":
		switch val {
		case "websocket", "tls":
			c.Obfuscation.Mode = val
		default:
			return fmt.Errorf("obfs_mode: websocket or tls")
		}
	case "obfs_listen":
		c.Obfuscation.Listen = strings.TrimSpace(val)
	case "obfs_target":
		c.Obfuscation.Target = strings.TrimSpace(val)
	case "obfs_path":
		v := strings.TrimSpace(val)
		if !strings.HasPrefix(v, "/") {
			return fmt.Errorf("obfs_path must start with /")
		}
		c.Obfuscation.Path = v
	case "obfs_domain":
		c.Obfuscation.Domain = strings.TrimSpace(val)
	case "obfs_decoy":
		c.Obfuscation.Decoy = strings.TrimSpace(val)
	case "paranoid":
		switch val {
		case "yes", "no":
			c.Emergency.Paranoid.Enabled = val == "yes"
		default:
			return fmt.Errorf("paranoid: yes or no")
		}
	case "paranoid_interval":
		c.Emergency.Paranoid.Interval = strings.TrimSpace(val)
	case "paranoid_grace":
		c.Emergency.Paranoid.StartGrace = strings.TrimSpace(val)
	case "paranoid_protocols":
		var ps []string
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p != "" {
				ps = append(ps, p)
			}
		}
		c.Emergency.Paranoid.Protocols = ps
	case "paranoid_bind":
		c.Emergency.Paranoid.Bind = strings.TrimSpace(val)
	case "rotation", "rotation_endpoints":
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		if key == "rotation" {
			c.Rotation.Enabled = val == "yes"
		} else {
			on := val == "yes"
			c.Rotation.Endpoints = &on
		}
	case "rotation_mode":
		if val != "manual" && val != "auto" {
			return fmt.Errorf("rotation_mode: manual or auto")
		}
		c.Rotation.Mode = val
	case "rotation_interval":
		if d, err := ParseLongDuration(val); err != nil || d < 5*time.Minute {
			return fmt.Errorf("rotation_interval: at least 5m (e.g. 30m, 6h, 1d)")
		}
		c.Rotation.Interval = strings.TrimSpace(val)
	case "rotation_pool":
		var ps []string
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p != "" {
				ps = append(ps, p)
			}
		}
		c.Rotation.Pool = ps
	case "rotation_active":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 || n > 64 {
			return fmt.Errorf("rotation_active: 0 (all) to 64")
		}
		c.Rotation.Active = &n
	case "mgmt_wg", "mgmt_wg_lan":
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		if key == "mgmt_wg" {
			c.Admin.ManagementWG.Enabled = val == "yes"
		} else {
			on := val == "yes"
			c.Admin.ManagementWG.LANAccess = &on
		}
	case "mgmt_wg_port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("mgmt_wg_port: 1 to 65535")
		}
		c.Admin.ManagementWG.Port = n
	case "mgmt_wg_address":
		pfx, err := netip.ParsePrefix(val)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() > 30 || pfx.Bits() < 16 || pfx.Addr() == pfx.Masked().Addr() {
			return fmt.Errorf("mgmt_wg_address: box address with network, e.g. 10.255.77.1/24")
		}
		c.Admin.ManagementWG.Address = pfx.String()
	case "mgmt_wg_endpoint":
		if strings.ContainsAny(val, " /\t") {
			return fmt.Errorf("mgmt_wg_endpoint: public name or address, optionally :port")
		}
		c.Admin.ManagementWG.Endpoint = val
	case "rw_wg", "rw_wg_lan", "rw_wg_psk":
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		switch on := val == "yes"; key {
		case "rw_wg":
			c.RoadWarrior.Enabled = on
		case "rw_wg_psk":
			c.RoadWarrior.PSKService = &on
		default:
			c.RoadWarrior.LANAccess = on
		}
	case "rw_h3", "rw_h3_https", "rw_h3_staging":
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		if key == "rw_h3" {
			c.RoadWarrior.HTTP3.Enabled = val == "yes"
		} else if key == "rw_h3_staging" {
			c.RoadWarrior.HTTP3.Staging = val == "yes"
		} else {
			on := val == "yes"
			c.RoadWarrior.HTTP3.HTTPS = &on
		}
	case "rw_h3_acme":
		switch val {
		case "auto":
			val = ""
		case "tls-alpn", "http", "dns":
		default:
			return fmt.Errorf("rw_h3_acme: auto, tls-alpn, http or dns")
		}
		c.RoadWarrior.HTTP3.ACME = val
	case "rw_h3_email":
		if val == "none" {
			val = ""
		}
		if val != "" && (!strings.Contains(val, "@") || strings.ContainsAny(val, " \t\n<>,;")) {
			return fmt.Errorf("rw_h3_email: an e-mail address (none = without)")
		}
		c.RoadWarrior.HTTP3.Email = val
	case "rw_h3_dns":
		switch val {
		case "none":
			val = ""
		case "cloudflare", "desec", "duckdns", "hook":
		default:
			return fmt.Errorf("rw_h3_dns: cloudflare, desec, duckdns, hook or none")
		}
		c.RoadWarrior.HTTP3.DNSProvider = val
	case "rw_h3_dns_hook", "rw_h3_cert", "rw_h3_key", "rw_h3_error_page":
		if val == "none" {
			val = ""
		}
		if val != "" && (!strings.HasPrefix(val, "/") || strings.ContainsAny(val, " \t\n")) {
			return fmt.Errorf("%s: an absolute path without spaces (none = off)", key)
		}
		switch key {
		case "rw_h3_dns_hook":
			c.RoadWarrior.HTTP3.DNSHook = val
		case "rw_h3_cert":
			c.RoadWarrior.HTTP3.CertFile = val
		case "rw_h3_key":
			c.RoadWarrior.HTTP3.KeyFile = val
		default:
			c.RoadWarrior.HTTP3.ErrorPage = val
		}
	case "rw_h3_server":
		if val == "nginx" {
			val = ""
		}
		if len(val) > 64 || strings.ContainsAny(val, "\r\n") {
			return fmt.Errorf("rw_h3_server: at most 64 characters on one line (- = no header)")
		}
		c.RoadWarrior.HTTP3.ServerHeader = val
	case "rw_h3_port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("rw_h3_port: 1 to 65535")
		}
		c.RoadWarrior.HTTP3.Port = n
	case "rw_h3_domain":
		if val == "none" {
			val = ""
		}
		if val != "" && !hostnameRE.MatchString(val) {
			return fmt.Errorf("rw_h3_domain: a DNS name such as home.example.org (none = self-signed)")
		}
		c.RoadWarrior.HTTP3.Domain = strings.ToLower(val)
	case "rw_h3_masquerade":
		if val == "builtin" {
			val = ""
		}
		if val != "" && !strings.HasPrefix(val, "https://") && !strings.HasPrefix(val, "http://") && !strings.HasPrefix(val, "/") {
			return fmt.Errorf("rw_h3_masquerade: an https:// URL, a directory (/…) or builtin")
		}
		if strings.ContainsAny(val, " \t\n") {
			return fmt.Errorf("rw_h3_masquerade: no spaces")
		}
		c.RoadWarrior.HTTP3.Masquerade = val
	case "rw_wg_port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("rw_wg_port: 1 to 65535")
		}
		c.RoadWarrior.Port = n
	case "rw_wg_address":
		pfx, err := netip.ParsePrefix(val)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() > 30 || pfx.Bits() < 16 || pfx.Addr() == pfx.Masked().Addr() || !pfx.Addr().IsPrivate() {
			return fmt.Errorf("rw_wg_address: private box address with network, e.g. 10.255.78.1/24")
		}
		c.RoadWarrior.Address = pfx.String()
	case "rw_wg_endpoint":
		if strings.ContainsAny(val, " /\t") {
			return fmt.Errorf("rw_wg_endpoint: public name or address, optionally :port")
		}
		c.RoadWarrior.Endpoint = val
	case "rw_wg_mtu":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1280 || n > 1420 {
			return fmt.Errorf("rw_wg_mtu: 1280 to 1420")
		}
		c.RoadWarrior.MTU = n
	case "rw_wg_dns":
		if val == "box" {
			val = ""
		}
		if val != "" {
			if a, err := netip.ParseAddr(val); err != nil || !a.Is4() {
				return fmt.Errorf("rw_wg_dns: an IPv4 address, or box for MPVPN's resolver")
			}
		}
		c.RoadWarrior.DNS = val
	case "rw_wg_keepalive":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 3600 {
			return fmt.Errorf("rw_wg_keepalive: seconds, 0 = off")
		}
		if n == 0 {
			n = -1
		}
		c.RoadWarrior.Keepalive = n
	case "pq_auto":
		if val != "yes" && val != "no" {
			return fmt.Errorf("pq_auto: yes or no")
		}
		on := val == "yes"
		c.PQAuto = &on
	case "mullvad_api":
		if val != "yes" && val != "no" {
			return fmt.Errorf("mullvad_api: yes or no")
		}
		on := val == "yes"
		c.MullvadAPI = &on
	case "rotation_unit":
		if val != "uplink" && val != "provider" {
			return fmt.Errorf("rotation_unit: uplink or provider")
		}
		c.Rotation.Unit = val
	case "rotation_groups":
		g := map[string]string{}
		for _, kv := range strings.Split(val, ",") {
			if kv = strings.TrimSpace(kv); kv == "" {
				continue
			}
			k, v, ok := strings.Cut(kv, "=")
			if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				return fmt.Errorf("rotation_groups: UPLINK=GROUP,… (e.g. vps-1=own)")
			}
			g[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		c.Rotation.Groups = g
	case "rotation_order":
		if val != "random" && val != "sequential" {
			return fmt.Errorf("rotation_order: random or sequential")
		}
		c.Rotation.Order = val
	case "paranoid_action":
		switch val {
		case "lockdown", "wipe":
			c.Emergency.Paranoid.Action = val
		default:
			return fmt.Errorf("paranoid_action: lockdown or wipe")
		}
	case "deadman_days":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 || n > 3650 {
			return fmt.Errorf("deadman_days: 0 (off) to 3650 days")
		}
		c.Emergency.DeadMansSwitchDays = n
	case "update_check":
		switch val {
		case "yes", "no":
			on := val == "yes"
			c.Updates.Enabled = &on
		default:
			return fmt.Errorf("update_check: yes or no")
		}
	case "update_auto":
		switch val {
		case "yes", "no":
			c.Updates.AutoApply = val == "yes"
		default:
			return fmt.Errorf("update_auto: yes or no")
		}
	case "update_url":
		u := strings.TrimRight(strings.TrimSpace(val), "/")
		if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("update_url: an http(s) URL of the release directory, or empty for the default")
		}
		c.Updates.URL = u
	case "os_update", "os_update_days", "os_update_time", "os_update_scope", "os_update_reboot":
		next := c.Updates.OS
		switch key {
		case "os_update":
			next.Mode = val
		case "os_update_days":
			next.Days = val
		case "os_update_time":
			next.Time = val
		case "os_update_scope":
			next.Scope = val
		case "os_update_reboot":
			next.Reboot = val
		}
		if err := next.Validate(); err != nil {
			return err
		}
		c.Updates.OS = next
	case "vlans":
		vs, err := ParseVLANs(val)
		if err != nil {
			return err
		}
		if err := ValidateVLANs(vs, c.TUN.Address); err != nil {
			return err
		}
		c.VLANs = vs
	case "clients_known":
		if val == "-" { // none (an empty value keeps the configured list)
			c.Clients.Known = nil
			return nil
		}
		k, err := NormKnown(strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }))
		if err != nil {
			return fmt.Errorf("clients_known: %v", err)
		}
		c.Clients.Known = k
	case "clients_notify_url":
		if val == "-" {
			c.Clients.NotifyURL = ""
			return nil
		}
		if err := ValidNotifyURL(val); err != nil {
			return err
		}
		c.Clients.NotifyURL = val
	case "clients_discovery", "clients_scan", "clients_log", "clients_notify":
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		on := val == "yes"
		switch key {
		case "clients_discovery":
			c.Clients.Discovery = &on
		case "clients_scan":
			c.Clients.Scan = &on
		case "clients_notify":
			c.Clients.Notify = &on
		default:
			c.Clients.Log = &on
		}
	case "no_log":
		switch val {
		case "yes":
			c.Logging.NoLog = true
		case "no":
			c.Logging.NoLog = false
		default:
			return fmt.Errorf("no_log: yes or no")
		}
	case "health_probe":
		if err := hostPort(); err != nil {
			return err
		}
		c.Health.Probe = val
	case "health_interval":
		d, err := time.ParseDuration(val)
		if err != nil || d < time.Second {
			return fmt.Errorf("health_interval: duration of at least 1s, e.g. 5s")
		}
		if c.Health.Timeout >= d {
			return fmt.Errorf("health_interval must be longer than the health timeout (%s)", c.Health.Timeout)
		}
		c.Health.Interval = d
	}
	return nil
}

// SettingValue returns the effective value of a setting in c, as text.
func SettingValue(c *Config, key string) string {
	if v, ok := tailscaleSettingValue(c, key); ok {
		return v
	}
	if v, ok := telegramSettingValue(c, key); ok {
		return v
	}
	if v, ok := proxySettingValue(c, key); ok {
		return v
	}
	if strings.HasPrefix(key, "dns_sinkhole") {
		return sinkholeSettingValue(&c.DNS.Sinkhole, key)
	}
	switch key {
	case "strategy":
		return c.Strategy
	case "tun_name":
		return c.TUN.Name
	case "tun_mtu":
		return strconv.Itoa(c.TUN.MTU)
	case "tun_address":
		return c.TUN.Address.String()
	case "dns_local":
		return c.DNS.Local
	case "dns_tunnel":
		return c.DNS.TunnelDNS
	case "dns_direct":
		return strings.Join(c.DNS.DirectServers, ", ")
	case "dns_top_domains":
		if c.DNS.TopDomains != nil && !*c.DNS.TopDomains {
			return "no"
		}
		return "yes"
	case "vlans":
		return VLANsJSON(c.VLANs)
	case "clients_discovery":
		return yesNo(boolOr(c.Clients.Discovery, true))
	case "clients_scan":
		return yesNo(boolOr(c.Clients.Scan, true))
	case "clients_log":
		return yesNo(boolOr(c.Clients.Log, true))
	case "clients_notify":
		return yesNo(boolOr(c.Clients.Notify, false))
	case "clients_known":
		return strings.Join(c.Clients.Known, ",")
	case "clients_notify_url":
		return c.Clients.NotifyURL
	case "no_log":
		if c.Logging.NoLog {
			return "yes"
		}
		return "no"
	case "deadman_days":
		return strconv.Itoa(c.Emergency.DeadMansSwitchDays)
	case "obfs_enabled":
		if c.Obfuscation.Enabled {
			return "yes"
		}
		return "no"
	case "obfs_mode":
		if c.Obfuscation.Mode == "" {
			return "websocket"
		}
		return c.Obfuscation.Mode
	case "obfs_listen":
		return c.Obfuscation.Listen
	case "obfs_target":
		return c.Obfuscation.Target
	case "obfs_path":
		return c.Obfuscation.Path
	case "obfs_domain":
		return c.Obfuscation.Domain
	case "obfs_decoy":
		return c.Obfuscation.Decoy
	case "paranoid":
		if c.Emergency.Paranoid.Enabled {
			return "yes"
		}
		return "no"
	case "paranoid_interval":
		return c.Emergency.Paranoid.WithDefaults().Interval
	case "paranoid_grace":
		return c.Emergency.Paranoid.WithDefaults().StartGrace
	case "paranoid_protocols":
		return strings.Join(c.Emergency.Paranoid.WithDefaults().Protocols, ",")
	case "paranoid_bind":
		return c.Emergency.Paranoid.Bind
	case "paranoid_action":
		return c.Emergency.Paranoid.WithDefaults().Action
	case "rotation":
		if c.Rotation.Enabled {
			return "yes"
		}
		return "no"
	case "rotation_mode":
		if c.Rotation.Mode == "" {
			return "manual"
		}
		return c.Rotation.Mode
	case "rotation_interval":
		if c.Rotation.Interval == "" {
			return "6h"
		}
		return c.Rotation.Interval
	case "rotation_pool":
		return strings.Join(c.Rotation.Pool, ",")
	case "rotation_active":
		return strconv.Itoa(c.Rotation.ActiveN())
	case "mgmt_wg":
		if c.Admin.ManagementWG.Enabled {
			return "yes"
		}
		return "no"
	case "mgmt_wg_port":
		return strconv.Itoa(c.Admin.ManagementWG.WithDefaults().Port)
	case "mgmt_wg_address":
		return c.Admin.ManagementWG.WithDefaults().Address
	case "mgmt_wg_endpoint":
		return c.Admin.ManagementWG.Endpoint
	case "mgmt_wg_lan":
		if c.Admin.ManagementWG.LANOn() {
			return "yes"
		}
		return "no"
	case "rw_wg":
		if c.RoadWarrior.Enabled {
			return "yes"
		}
		return "no"
	case "rw_wg_psk":
		if c.RoadWarrior.PSKServiceOn() {
			return "yes"
		}
		return "no"
	case "rw_wg_lan":
		if c.RoadWarrior.LANAccess {
			return "yes"
		}
		return "no"
	case "rw_h3":
		if c.RoadWarrior.HTTP3.Enabled {
			return "yes"
		}
		return "no"
	case "rw_h3_https":
		if c.RoadWarrior.HTTP3.HTTPSOn() {
			return "yes"
		}
		return "no"
	case "rw_h3_port":
		return strconv.Itoa(c.RoadWarrior.HTTP3.WithDefaults().Port)
	case "rw_h3_domain":
		return c.RoadWarrior.HTTP3.Domain
	case "rw_h3_masquerade":
		return c.RoadWarrior.HTTP3.Masquerade
	case "rw_h3_acme":
		if c.RoadWarrior.HTTP3.ACME == "" {
			return "auto"
		}
		return c.RoadWarrior.HTTP3.ACME
	case "rw_h3_email":
		return c.RoadWarrior.HTTP3.Email
	case "rw_h3_staging":
		if c.RoadWarrior.HTTP3.Staging {
			return "yes"
		}
		return "no"
	case "rw_h3_dns":
		return c.RoadWarrior.HTTP3.DNSProvider
	case "rw_h3_dns_hook":
		return c.RoadWarrior.HTTP3.DNSHook
	case "rw_h3_cert":
		return c.RoadWarrior.HTTP3.CertFile
	case "rw_h3_key":
		return c.RoadWarrior.HTTP3.KeyFile
	case "rw_h3_error_page":
		return c.RoadWarrior.HTTP3.ErrorPage
	case "rw_h3_server":
		if c.RoadWarrior.HTTP3.ServerHeader == "" {
			return "nginx"
		}
		return c.RoadWarrior.HTTP3.ServerHeader
	case "rw_wg_port":
		return strconv.Itoa(c.RoadWarrior.WithDefaults().Port)
	case "rw_wg_address":
		return c.RoadWarrior.WithDefaults().Address
	case "rw_wg_endpoint":
		return c.RoadWarrior.Endpoint
	case "rw_wg_mtu":
		return strconv.Itoa(c.RoadWarrior.WithDefaults().MTU)
	case "rw_wg_dns":
		return c.RoadWarrior.DNS
	case "rw_wg_keepalive":
		return strconv.Itoa(c.RoadWarrior.WithDefaults().Keepalive)
	case "pq_auto":
		if c.PQAutoOn() {
			return "yes"
		}
		return "no"
	case "mullvad_api":
		if c.MullvadAPIOn() {
			return "yes"
		}
		return "no"
	case "rotation_unit":
		if c.Rotation.Unit == "" {
			return "uplink"
		}
		return c.Rotation.Unit
	case "rotation_groups":
		var ks []string
		for k := range c.Rotation.Groups {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for i, k := range ks {
			ks[i] = k + "=" + c.Rotation.Groups[k]
		}
		return strings.Join(ks, ",")
	case "rotation_order":
		if c.Rotation.Order == "" {
			return "random"
		}
		return c.Rotation.Order
	case "rotation_endpoints":
		if c.Rotation.EndpointsOn() {
			return "yes"
		}
		return "no"
	case "update_check":
		if c.Updates.CheckOn() {
			return "yes"
		}
		return "no"
	case "update_auto":
		if c.Updates.AutoApply {
			return "yes"
		}
		return "no"
	case "update_url":
		return c.Updates.URL
	case "os_update":
		return c.Updates.OS.WithDefaults().Mode
	case "os_update_days":
		return c.Updates.OS.WithDefaults().Days
	case "os_update_time":
		return c.Updates.OS.WithDefaults().Time
	case "os_update_scope":
		return c.Updates.OS.WithDefaults().Scope
	case "os_update_reboot":
		return c.Updates.OS.WithDefaults().Reboot
	case "admin_listen":
		return c.Admin.Listen
	case "ssh_port":
		if c.SSH.Port == 0 {
			return ""
		}
		return strconv.Itoa(c.SSH.Port)
	case "ssh_password":
		if !c.SSH.Managed {
			return ""
		}
		if c.SSH.PasswordAuth {
			return "yes"
		}
		return "no"
	case "ssh_user":
		return c.SSH.User
	case "ssh_keys":
		return strings.Join(c.SSH.Keys, "\n")
	case "health_probe":
		return c.Health.Probe
	case "health_interval":
		return c.Health.Interval.String()
	}
	return ""
}

// ParseDNSList reads the DNS upstreams of the direct (WAN) target, separated
// by commas, spaces or new lines: 9.9.9.9 (UDP), tls://9.9.9.9#dns.quad9.net
// (DNS over TLS) or https://dns.quad9.net/dns-query (DNS over HTTPS).
func ParseDNSList(val string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' }) {
		u, err := uplink.ParseUpstream(f)
		if err != nil {
			return nil, fmt.Errorf("dns_direct: %w", err)
		}
		out = append(out, u)
	}
	if len(out) > 4 {
		return nil, fmt.Errorf("dns_direct: at most 4 servers")
	}
	return out, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
