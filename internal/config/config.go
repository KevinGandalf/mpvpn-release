package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/osupdate"
	"github.com/KevinGandalf/mpvpn-Full/internal/presets"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"

	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

type Config struct {
	TUN         TUNConfig         `yaml:"tun"`
	Strategy    string            `yaml:"strategy"`
	Listen      string            `yaml:"listen"`
	ListenToken string            `yaml:"listen_token"`
	Admin       AdminConfig       `yaml:"admin"`
	DNS         DNSConfig         `yaml:"dns"`
	Health      HealthConfig      `yaml:"health"`
	Limits      LimitsConfig      `yaml:"limits"`
	Logging     LoggingConfig     `yaml:"logging"`
	Obfuscation ObfuscationConfig `yaml:"obfuscation"`
	Updates     UpdatesConfig     `yaml:"updates"`
	Templates   TemplatesConfig   `yaml:"templates"`
	Geo         GeoConfig         `yaml:"geo"`
	// SSH of the host, managed from the admin UI (only when set there).
	SSH         SSHConfig         `yaml:"-"`
	Fingerprint FingerprintConfig `yaml:"fingerprint"`
	Rotation    RotationConfig    `yaml:"rotation"`
	// PQAuto: negotiate the post-quantum key automatically on WireGuard
	// uplinks whose server offers it (Mullvad), without the per-uplink
	// switch. Default on.
	PQAuto *bool `yaml:"pq_auto"`
	// MullvadAPI: the provider assistant may use Mullvad's API (relay list,
	// key registration, multihop, SOCKS5 list). Default on; off shows only
	// a note for Mullvad (docs/anbieter-assistent.md).
	MullvadAPI *bool           `yaml:"mullvad_api"`
	Emergency  EmergencyConfig `yaml:"emergency"`
	Rules      []RuleConfig    `yaml:"rules"`
	Lists      []ListConfig    `yaml:"lists"`
	// SplitDNS is the same as Lists (the UI calls them Split DNS); both
	// keys may be used, entries are merged into Lists on load.
	SplitDNS []ListConfig   `yaml:"split_dns,omitempty"`
	Uplinks  []UplinkConfig `yaml:"uplinks"`
	// VLANs MPVPN creates and routes (docs/vlan.md).
	VLANs []VLANConfig `yaml:"vlans,omitempty"`
	// Clients: device discovery of the Netzwerk page.
	Clients ClientsConfig `yaml:"clients,omitempty"`
	// Proxy: web proxy for the devices of the LAN and the VLANs
	// (docs/proxy.md).
	Proxy ProxyConfig `yaml:"proxy,omitempty"`
	// Telegram is the built-in Telegram proxy (docs/telegram-proxy.md).
	Telegram TelegramConfig `yaml:"telegram,omitempty"`
	// Tailscale: the box as exit node / subnet router of a Headscale or
	// Tailscale tailnet (docs/tailscale.md).
	Tailscale TailscaleConfig `yaml:"tailscale,omitempty"`
	// RoadWarrior: WireGuard access for own devices on the move (phone,
	// laptop over 4G/5G); their traffic leaves over the uplinks. Keys and
	// devices live in the admin database.
	RoadWarrior RoadWarriorConfig `yaml:"roadwarrior,omitempty"`
}

// TemplatesConfig: where the Split DNS templates are loaded from (the central
// repository github.com/KevinGandalf/mpvpn-lists by default).
// SSHConfig is the host's SSH server as set in the admin UI. Managed is
// false until one of the ssh_* settings is stored: MPVPN never touches sshd
// on its own.
type SSHConfig struct {
	Managed      bool
	Port         int
	PasswordAuth bool
	User         string
	Keys         []string
}

// GeoConfig: locations of the exits for the map in the admin UI. Each exit is
// looked up through its own tunnel (the WAN through the WAN), so the service
// only sees the address it is asked about.
type GeoConfig struct {
	Disabled bool   `yaml:"disabled"`
	URL      string `yaml:"url"` // default https://ipinfo.io/json
}

// DirectUplink is the target name for traffic that bypasses the VPN (WAN).
// It is never balanced and never falls back to a tunnel.
const DirectUplink = "direct"

type TemplatesConfig struct {
	URL      string        `yaml:"url"`
	Interval time.Duration `yaml:"interval"`
	// Disabled uses only the built-in copy (no download).
	Disabled bool `yaml:"disabled"`
}

type AdminConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Listen       string `yaml:"listen"`
	TLS          bool   `yaml:"tls"`
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	DBPath       string `yaml:"db_path"`
	MasterKey    string `yaml:"master_key"`
	Ramdisk      bool   `yaml:"ramdisk"`
	PasswordHash string `yaml:"password_hash,omitempty"` // bcrypt from first-run wizard
	// ManagementWG: admin access from outside only through an own WireGuard
	// tunnel (optional). Keys and devices live in the admin database.
	ManagementWG ManagementWGConfig `yaml:"management_wg"`
}

// ManagementWGConfig is the optional management WireGuard (admin UI and SSH
// from outside through an own tunnel, internal/mgmtwg).
type ManagementWGConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Port     int    `yaml:"port"`     // UDP, default 51830 (forward it on the router)
	Address  string `yaml:"address"`  // box address/network, default 10.255.77.1/24
	Endpoint string `yaml:"endpoint"` // public name[:port] written into the device files
	// LANAccess: the admin UI also answers the LAN (default). false: only
	// through the management tunnel (and from the box itself).
	LANAccess *bool `yaml:"lan_access"`
}

// WithDefaults fills port and address.
func (m ManagementWGConfig) WithDefaults() ManagementWGConfig {
	if m.Port == 0 {
		m.Port = 51830
	}
	if m.Address == "" {
		m.Address = "10.255.77.1/24"
	}
	return m
}

// LANOn: admin UI reachable from the LAN (default true).
func (m ManagementWGConfig) LANOn() bool { return m.LANAccess == nil || *m.LANAccess }

// RoadWarriorConfig is the WireGuard access for own devices on the move
// (internal/mgmtwg, interface mpvpn-rw): full tunnel, preshared key per
// device, small MTU for mobile networks.
type RoadWarriorConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Port     int    `yaml:"port,omitempty"`     // UDP, default 51831 (forward it on the router)
	Address  string `yaml:"address,omitempty"`  // box address/network, default 10.255.78.1/24
	Endpoint string `yaml:"endpoint,omitempty"` // public name[:port] written into the device files
	MTU      int    `yaml:"mtu,omitempty"`      // default 1280 (fits 4G/5G, also behind DS-Lite/PPPoE)
	DNS      string `yaml:"dns,omitempty"`      // DNS for the devices, default: the box address (MPVPN's resolver)
	// Keepalive: PersistentKeepalive in the device files, seconds (default
	// 25; -1 = off, saves battery but the device is unreachable behind NAT).
	Keepalive int `yaml:"keepalive,omitempty"`
	// LANAccess: devices may also reach the LAN (default false: only the
	// tunnel and DNS on the box).
	LANAccess bool `yaml:"lan_access,omitempty"`
	// PSKService: devices running MPVPN or MPVPN Lite fetch a fresh
	// preshared key inside the tunnel (TLS 1.3, X25519MLKEM768) every hour;
	// the WireGuard apps keep the one of their file. Default true.
	PSKService *bool `yaml:"psk_service,omitempty"`
	// HTTP3: the same devices hidden as HTTPS (QUIC on UDP 443, Hysteria-2
	// compatible) with a real certificate and a masquerade website.
	HTTP3 HTTP3Config `yaml:"http3,omitempty"`
}

// HTTP3Config is the road-warrior access hidden as HTTP/3 (internal/hy2).
type HTTP3Config struct {
	Enabled bool `yaml:"enabled"`
	Port    int  `yaml:"port,omitempty"` // UDP (QUIC) and TCP (HTTPS), default 443
	// Domain for the Let's Encrypt certificate (DynDNS name pointing at the
	// box; TCP 443 must reach the box for the ACME check). Empty: self-signed,
	// the links then carry the certificate pin.
	Domain string `yaml:"domain,omitempty"`
	// Masquerade: website for everyone without a login – empty (built-in
	// page), a directory, or an https:// URL that is reverse-proxied.
	Masquerade string `yaml:"masquerade,omitempty"`
	// HTTPS: also serve the website over TCP (default true; ACME needs it).
	HTTPS *bool `yaml:"https,omitempty"`
	// ACME is how Let's Encrypt checks the domain: tls-alpn (TCP 443),
	// http (TCP 80) or dns (a TXT record – works behind CGNAT and without
	// any open TCP port). Empty: tls-alpn on port 443, otherwise http.
	ACME string `yaml:"acme,omitempty"`
	// Email for the Let's Encrypt account, optional.
	Email string `yaml:"email,omitempty"`
	// Staging uses the Let's Encrypt test CA (untrusted test certificates,
	// generous limits) – for trying out the setup.
	Staging bool `yaml:"staging,omitempty"`
	// DNSProvider for acme: dns – cloudflare, desec, duckdns or hook.
	DNSProvider string `yaml:"dns_provider,omitempty"`
	// DNSTokenFile holds the API token of the DNS provider. Alternatively
	// set it encrypted in the admin database (web UI or
	// -set rw_h3_dns_token=…), which wins.
	DNSTokenFile string `yaml:"dns_token_file,omitempty"`
	// DNSHook: script for dns_provider hook, called as
	// "script present|cleanup _acme-challenge.<domain> <value>".
	DNSHook string `yaml:"dns_hook,omitempty"`
	// CertFile/KeyFile: own certificate (e.g. from certbot or the router),
	// reloaded when the file changes; replaces ACME and self-signed.
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`
	// ErrorPage: an HTML file shown for every error (404, 405, 502 …) of the
	// website; {{status}} is replaced by the code. Empty: nginx-style pages.
	ErrorPage string `yaml:"error_page,omitempty"`
	// ServerHeader: the "Server:" header (default nginx; "-" = none).
	ServerHeader string `yaml:"server_header,omitempty"`
}

// Challenge is the ACME challenge in use (see ACME).
func (h HTTP3Config) Challenge() string {
	if h.ACME != "" {
		return h.ACME
	}
	if h.WithDefaults().Port == 443 && h.HTTPSOn() {
		return "tls-alpn"
	}
	return "http"
}

// WithDefaults fills the port.
func (h HTTP3Config) WithDefaults() HTTP3Config {
	if h.Port == 0 {
		h.Port = 443
	}
	return h
}

// HTTPSOn: the website is also served over TCP (default true).
func (h HTTP3Config) HTTPSOn() bool { return h.HTTPS == nil || *h.HTTPS }

// PSKServiceOn: the preshared-key service (default true).
func (r RoadWarriorConfig) PSKServiceOn() bool { return r.PSKService == nil || *r.PSKService }

// WithDefaults fills port, address, MTU and keepalive.
func (r RoadWarriorConfig) WithDefaults() RoadWarriorConfig {
	if r.Port == 0 {
		r.Port = 51831
	}
	if r.Address == "" {
		r.Address = "10.255.78.1/24"
	}
	if r.MTU == 0 {
		r.MTU = 1280
	}
	if r.Keepalive == 0 {
		r.Keepalive = 25
	}
	if r.Keepalive < 0 {
		r.Keepalive = 0
	}
	return r
}

// FingerprintConfig reduces how recognisable the MPVPN host is on its WAN
// (upstream) network. Every item is off by default so existing deployments
// are unchanged. All of it is IPv4-only hardening: nothing here ever touches
// or re-enables IPv6 (which stays disabled on MPVPN hosts).
//
//   - Interface is the WAN NIC the host uses to reach the internet (e.g.
//     "eth0"). It is required when RandomizeMAC or NormalizeTTL is on.
//   - RandomizeMAC assigns a random locally-administered unicast MAC to the
//     WAN NIC at startup and restores the original MAC on shutdown.
//   - NeutralHostname sets a neutral transient hostname and makes the WAN
//     DHCP client send it (instead of a recognisable real host name). Empty
//     with SendHostname=false means "send no hostname at all".
//   - SendHostname lets the DHCP client send NeutralHostname; when false the
//     client is told to send no hostname (udhcpc -C).
//   - DHCPClientID sets the WAN DHCP client's client-identifier (option 61);
//     "none" sends no client-ID, "" leaves the client's default.
//   - NormalizeTTL rewrites the IPv4 TTL of all outbound packets to a fixed
//     value (0 = off; typical 64 or 128) so hop counts and OS defaults no
//     longer leak. Implemented as an nftables rule, IPv4-only.
type FingerprintConfig struct {
	Interface       string `yaml:"interface"`
	RandomizeMAC    bool   `yaml:"randomize_mac"`
	NeutralHostname string `yaml:"neutral_hostname"`
	SendHostname    bool   `yaml:"send_hostname"`
	DHCPClientID    string `yaml:"dhcp_client_id"`
	// DHCPVendorClass replaces udhcpc's vendor class (option 60, which names
	// the client and its version, "udhcp 1.37.0") with one word; "" keeps it.
	DHCPVendorClass string `yaml:"dhcp_vendor_class"`
	NormalizeTTL    int    `yaml:"normalize_ttl"`
}

// Enabled reports whether any fingerprint-reduction item is switched on.
func (f FingerprintConfig) Enabled() bool {
	return f.RandomizeMAC || f.NormalizeTTL > 0 || f.manageDHCP()
}

// manageDHCP reports whether the DHCP-client identity should be managed
// (neutral hostname or client-ID set).
func (f FingerprintConfig) manageDHCP() bool {
	return strings.TrimSpace(f.NeutralHostname) != "" || strings.TrimSpace(f.DHCPClientID) != "" ||
		strings.TrimSpace(f.DHCPVendorClass) != ""
}

// ManageDHCP is the exported form of manageDHCP for wiring in cmd/mpvpn.
func (f FingerprintConfig) ManageDHCP() bool { return f.manageDHCP() }

// EmergencyConfig is the roadmap "Notfall" (emergency) group. Everything here
// is OFF by default so existing deployments never arm a destructive action by
// accident. It controls the panic/lockdown surfaces of the Go process and, on
// the RAM-disk appliance, the dead-man-switch timer. None of it ever touches
// or re-enables IPv6 (which stays disabled on MPVPN hosts).
//
//   - DeadMansSwitchDays arms the dead-man-switch: if the system is not
//     "checked in" within that many days, the emergency/lockdown action is
//     triggered. 0 (default) means the switch is OFF and MUST never fire.
//     The authoritative timer on the appliance is a timestamp on the RAM-disk
//     (see ramdisk periodic/mpvpn-deadman); the admin UI only arms it and
//     checks in (which resets the timestamp).
type EmergencyConfig struct {
	DeadMansSwitchDays int            `yaml:"dead_mans_switch_days"`
	Paranoid           ParanoidConfig `yaml:"paranoid"`
}

// RotationConfig: VPN connection rotation (Netz-Fingerprint). From a
// pool of uplinks only Active are on at a time; a rotation (by hand or every
// Interval) picks another set and, with Endpoints, moves WireGuard uplinks to
// another server from their [Rotation] section.
type RotationConfig struct {
	Enabled   bool     `yaml:"enabled"`
	Mode      string   `yaml:"mode"`      // manual (default) | auto
	Interval  string   `yaml:"interval"`  // auto: e.g. 30m, 6h, 1d (default 6h)
	Pool      []string `yaml:"pool"`      // uplink names (empty: all)
	Active    *int     `yaml:"active"`    // units on at a time (default 1; 0 = all, only servers change)
	Order     string   `yaml:"order"`     // random (default) | sequential
	Endpoints *bool    `yaml:"endpoints"` // rotate WireGuard servers too (default on)
	Unit      string   `yaml:"unit"`      // uplink (default) | provider: whole provider groups switch together
	// Groups: uplink name → provider group (default: name before the first "-")
	Groups map[string]string `yaml:"groups"`
}

// PQAutoOn: automatic post-quantum for WireGuard (default on).
func (c *Config) PQAutoOn() bool { return c.PQAuto == nil || *c.PQAuto }

// MullvadAPIOn: the provider assistant may use Mullvad's API (default on).
func (c *Config) MullvadAPIOn() bool { return c.MullvadAPI == nil || *c.MullvadAPI }

// ActiveN: units active at a time (default 1, 0 = all).
func (r RotationConfig) ActiveN() int {
	if r.Active == nil {
		return 1
	}
	return *r.Active
}

// EndpointsOn: endpoint rotation default on.
func (r RotationConfig) EndpointsOn() bool { return r.Endpoints == nil || *r.Endpoints }

func (r RotationConfig) validate() error {
	if !r.Enabled {
		return nil
	}
	if r.Mode != "" && r.Mode != "manual" && r.Mode != "auto" {
		return fmt.Errorf("rotation.mode %q: manual or auto", r.Mode)
	}
	if r.Order != "" && r.Order != "random" && r.Order != "sequential" {
		return fmt.Errorf("rotation.order %q: random or sequential", r.Order)
	}
	if r.Interval != "" {
		if d, err := ParseLongDuration(r.Interval); err != nil || d < 5*time.Minute {
			return fmt.Errorf("rotation.interval %q: at least 5m (e.g. 30m, 6h, 1d)", r.Interval)
		}
	}
	if r.ActiveN() < 0 || r.ActiveN() > 64 {
		return fmt.Errorf("rotation.active: 0 (all) to 64")
	}
	if r.Unit != "" && r.Unit != "uplink" && r.Unit != "provider" {
		return fmt.Errorf("rotation.unit %q: uplink or provider", r.Unit)
	}
	return nil
}

// ParanoidConfig: paranoid mode – a dead-man switch with a short interval
// (minutes to days) kept alive by "knocks": a login attempt on an ordinary
// mail/DNS port carrying an HMAC token (mpvpn-pro -knock). No valid knock in
// time → the emergency action. Off by default.
type ParanoidConfig struct {
	Enabled bool `yaml:"enabled"`
	// Interval: a valid knock is needed at least this often ("15m", "6h", "2d").
	Interval string `yaml:"interval"`
	// StartGrace: after a (re)start the owner has this long to knock (default
	// 10m); a reboot never resets a running period otherwise.
	StartGrace string `yaml:"start_grace"`
	// Protocols to listen on: imaps (993), imap (143), submission (587),
	// smtp (25), dns (53/udp). Default: imaps, submission.
	Protocols []string `yaml:"protocols"`
	// Ports overrides the standard port per protocol (e.g. behind a NAT).
	Ports map[string]int `yaml:"ports"`
	// Bind: IPv4 address to listen on (default all).
	Bind string `yaml:"bind"`
	// Key: the shared knock key (base64, 32 bytes); the admin UI keeps its
	// own (encrypted in the database) when this is empty.
	Key string `yaml:"key"`
	// Action when no knock arrives in time:
	//   lockdown (default) – like the panic button / dead-man switch: kill
	//     switch closed, uplinks down (RAM disk: RAM keys wiped, power off);
	//   wipe – complete wipe: lockdown, then the configuration, keys, admin
	//     database, license, backups and logs are overwritten and deleted and
	//     the box powers off; on the RAM disk the USB key is destroyed too.
	Action string `yaml:"action"`
}

// DeadMansSwitchOn reports whether the dead-man-switch is armed (days > 0).
func (e EmergencyConfig) DeadMansSwitchOn() bool { return e.DeadMansSwitchDays > 0 }

type TUNConfig struct {
	Name           string       `yaml:"name"`
	MTU            int          `yaml:"mtu"`
	Address        netip.Prefix `yaml:"address"`
	SkipHostConfig bool         `yaml:"skip_host_config"`
	CaptureDefault bool         `yaml:"capture_default_route"`
	// KillSwitch (default true) keeps non-LAN traffic blocked whenever the
	// tunnel is down, including after a stop. Only used with capture.
	KillSwitch *bool `yaml:"kill_switch,omitempty"`
}

// KillSwitchOn reports whether the kill switch is enabled (default: yes).
func (t TUNConfig) KillSwitchOn() bool { return t.KillSwitch == nil || *t.KillSwitch }

type DNSConfig struct {
	Local     string        `yaml:"local"`
	TunnelDNS string        `yaml:"tunnel_dns"`
	CacheSize int           `yaml:"cache_size"`
	CacheTTL  time.Duration `yaml:"cache_ttl"`
	// DirectServers resolve names whose rule or list target is "direct"
	// (the WAN, past the VPN), e.g. [9.9.9.9]. Empty: the system's resolvers
	// (non-loopback entries of /etc/resolv.conf, else the default gateway).
	DirectServers []string `yaml:"direct_servers"`
	// AllowDoT lets LAN clients use DNS over TLS/QUIC (port 853) through the
	// tunnel. Off by default: such clients would bypass MPVPN's resolver, so
	// Split DNS could not see their names.
	AllowDoT bool `yaml:"allow_dot"`
	// AllowDoH lets LAN clients use public DNS-over-HTTPS resolvers. Off by
	// default: their names are answered with NXDOMAIN (plus the Firefox and
	// iCloud Private Relay canaries) and HTTPS to their addresses is rejected,
	// so devices fall back to MPVPN's resolver and Split DNS sees every name.
	AllowDoH bool `yaml:"allow_doh"`
	// ServeLAN (default true): as a gateway (capture mode) the resolver
	// also answers LAN clients that use this host as their DNS server, i.e.
	// a loopback "local" address is opened on all interfaces.
	ServeLAN *bool `yaml:"serve_lan,omitempty"`
	// TopDomains (default true) keeps the in-memory Top-Domains statistics
	// (the "most asked sites" overview). Set it to false to stop counting
	// queries per site entirely. Pointer so an unset value means default-on,
	// matching the KillSwitch/ServeLAN pattern. The No-Log switch
	// (logging.no_log) forces it OFF regardless of this value.
	TopDomains *bool `yaml:"top_domains,omitempty"`
	// Sinkhole blocks ads, trackers and malware by name (docs/dns-sinkhole.md).
	Sinkhole sinkhole.Config `yaml:"sinkhole,omitempty"`
}

// TopDomainsOn reports whether the Top-Domains statistics should be kept. It
// is on by default (TopDomains unset) and only off when explicitly disabled or
// when the master No-Log switch is set. noLog is config.Logging.NoLog.
func (d DNSConfig) TopDomainsOn(noLog bool) bool {
	if noLog {
		return false
	}
	return d.TopDomains == nil || *d.TopDomains
}

// ListenAddr is the address the local resolver binds to. In gateway mode
// (capture) clients send their queries to this host's LAN address; a
// resolver on 127.0.0.1 would refuse them, so it listens on all addresses.
func (d DNSConfig) ListenAddr(capture bool) string {
	if !capture || (d.ServeLAN != nil && !*d.ServeLAN) {
		return d.Local
	}
	host, port, err := net.SplitHostPort(d.Local)
	if err != nil {
		return d.Local
	}
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return net.JoinHostPort("0.0.0.0", port)
	}
	return d.Local
}

type HealthConfig struct {
	Interval      time.Duration `yaml:"interval"`
	Timeout       time.Duration `yaml:"timeout"`
	FailThreshold int           `yaml:"fail_threshold"`
	Probe         string        `yaml:"probe"`
}

type LimitsConfig struct {
	MaxConnsGlobal    int64         `yaml:"max_conns_global"`
	MaxConnsPerUplink int64         `yaml:"max_conns_per_uplink"`
	TCPIdleTimeout    time.Duration `yaml:"tcp_idle_timeout"`
	UDPIdleTimeout    time.Duration `yaml:"udp_idle_timeout"`
}

type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	// NoLog is the master privacy switch ("No-Log mode"). Off by default so
	// existing deployments are unchanged. When on it (a) forces the DNS
	// Top-Domains statistics OFF regardless of dns.top_domains and (b)
	// suppresses the per-query identifying log lines (cache hits and similar)
	// while error/warn logs are kept. It never touches the RAM ring buffer,
	// which is memory-only by design.
	NoLog bool `yaml:"no_log"`
	// RingSize is the capacity of the in-memory log ring buffer (number of
	// recent records kept in RAM for the admin UI, nothing on disk). 0 uses
	// the default (ringSizeDefault). Bounded by validate() so a typo cannot
	// reserve an absurd amount of memory.
	RingSize int `yaml:"ring_size"`
}

// Logging ring-buffer sizing. ringSizeDefault mirrors the audit ring precedent
// in internal/store (auditMax=500); ringSizeMax caps RAM use.
const (
	ringSizeDefault = 500
	ringSizeMax     = 100000
)

// RingSizeOrDefault returns the effective ring-buffer capacity (the default
// when unset).
func (l LoggingConfig) RingSizeOrDefault() int {
	if l.RingSize <= 0 {
		return ringSizeDefault
	}
	return l.RingSize
}

// validate checks the logging ring-buffer settings. RingSize must be >= 0 and
// bounded so a typo cannot reserve an absurd amount of RAM. NoLog is a plain
// boolean and needs no validation.
func (l LoggingConfig) validate() error {
	if l.RingSize < 0 {
		return fmt.Errorf("logging.ring_size %d: 0 uses the default (%d), otherwise a positive number of entries", l.RingSize, ringSizeDefault)
	}
	if l.RingSize > ringSizeMax {
		return fmt.Errorf("logging.ring_size %d: at most %d entries", l.RingSize, ringSizeMax)
	}
	return nil
}

type ObfuscationConfig struct {
	Enabled bool   `yaml:"enabled"`
	Mode    string `yaml:"mode"`
	Listen  string `yaml:"listen"`
	Target  string `yaml:"target"`
	Token   string `yaml:"token"`
	Path    string `yaml:"path"`   // secret WebSocket tunnel path (default /tunnel)
	Domain  string `yaml:"domain"` // ACME certificate for this name; empty = self-signed
	Cache   string `yaml:"cache"`  // ACME cache directory
	Decoy   string `yaml:"decoy"`  // directory served on every other path
}

// UpdatesConfig: look for new signed releases (GitHub releases of the
// open-source project, or a mirror) and optionally install them.
type UpdatesConfig struct {
	// Enabled: check for new versions (default on; false = never ask).
	Enabled *bool `yaml:"enabled"`
	// URL of the release directory ("" = updater.DefaultURL, the latest GitHub release).
	URL string `yaml:"url"`
	// AutoApply installs new versions without asking (binary: replace and
	// restart; RAM-disk on a USB stick/qcow2: write the image, active after
	// the next reboot).
	AutoApply bool `yaml:"auto_apply"`
	// Interval between checks (default 6h).
	Interval time.Duration `yaml:"interval"`
	// OS: updates of the operating system (docs/os-updates.md).
	OS OSUpdatesConfig `yaml:"os"`
}

// OSUpdatesConfig: updates of the operating system's packages, with a planned
// maintenance window in the box's local time.
type OSUpdatesConfig struct {
	// Mode: off | notify (default: look once a day, show what waits) | auto
	// (install at Days/Time).
	Mode string `yaml:"mode"`
	// Days: daily | weekdays (mon,thu) | days of the month (1,15). Default sun.
	Days string `yaml:"days"`
	// Time HH:MM (default 04:00).
	Time string `yaml:"time"`
	// Scope: all (default) | security (Debian/Ubuntu, RHEL family, openSUSE).
	Scope string `yaml:"scope"`
	// Reboot after a planned update: never (default) | if-needed.
	Reboot string `yaml:"reboot"`
}

// WithDefaults fills in what is not set.
func (o OSUpdatesConfig) WithDefaults() OSUpdatesConfig {
	for _, d := range []struct {
		v   *string
		def string
	}{{&o.Mode, osupdate.ModeNotify}, {&o.Days, "sun"}, {&o.Time, "04:00"}, {&o.Scope, "all"}, {&o.Reboot, "never"}} {
		if *d.v = strings.ToLower(strings.TrimSpace(*d.v)); *d.v == "" {
			*d.v = d.def
		}
	}
	return o
}

// Validate checks the values (empty ones are defaults).
func (o OSUpdatesConfig) Validate() error {
	o = o.WithDefaults()
	switch o.Mode {
	case osupdate.ModeOff, osupdate.ModeNotify, osupdate.ModeAuto:
	default:
		return fmt.Errorf("os_update: off, notify or auto")
	}
	if o.Scope != "all" && o.Scope != "security" {
		return fmt.Errorf("os_update_scope: all or security")
	}
	if o.Reboot != "never" && o.Reboot != "if-needed" {
		return fmt.Errorf("os_update_reboot: never or if-needed")
	}
	if _, err := osupdate.ParseSchedule(o.Days, o.Time); err != nil {
		return fmt.Errorf("os_update_%w", err)
	}
	return nil
}

// CheckOn reports whether update checks are on (default true).
func (u UpdatesConfig) CheckOn() bool { return u.Enabled == nil || *u.Enabled }

type RuleConfig struct {
	Match  MatchConfig `yaml:"match"`
	Uplink string      `yaml:"uplink"`
}

type MatchConfig struct {
	// SrcIP: the client (address or CIDR, e.g. a VLAN's network).
	SrcIP   string `yaml:"src_ip,omitempty"`
	DstIP   string `yaml:"dst_ip"`
	Domain  string `yaml:"domain"`
	DstPort uint16 `yaml:"dst_port"`
	Proto   uint8  `yaml:"proto"`
}

type ListConfig struct {
	Name   string `yaml:"name"`
	Uplink string `yaml:"uplink"`
	// Template includes every service of a Split DNS template (streaming,
	// banking, …) as it is in the central repository at the time – new
	// services and domains there apply without editing the list.
	Template string `yaml:"template,omitempty"`
	// Services includes single services by key ("streaming/netflix").
	Services []string `yaml:"services,omitempty"`
	// Overrides sends a service ("streaming/netflix": wg-de) or a single
	// pattern ("**.netflix.com": wg-de) of this list through another uplink.
	Overrides map[string]string `yaml:"overrides,omitempty"`
	Domains   []string          `yaml:"domains"`
	IPs       []string          `yaml:"ips"`
	Priority  int               `yaml:"priority"`
}

type UplinkConfig struct {
	Name    string     `yaml:"name"`
	Weight  int        `yaml:"weight"`
	Conf    string     `yaml:"conf"`
	LocalIP netip.Addr `yaml:"local_ip"`
	MTU     int        `yaml:"mtu"`
	// PQ requires a post-quantum key exchange (OpenVPN uplinks).
	PQ bool `yaml:"pq"`
}

func Load(path string) (*Config, error) {
	return LoadWithPassword(path, os.Getenv("MPVPN_VAULT_PASSWORD"))
}

func Parse(data []byte) (*Config, error) {
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	c.applyDefaults()
	if err := c.expandTemplates(); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// expandTemplates merges split_dns into lists. Templates and services stay
// references (resolved at runtime by ResolveLists); an unknown template or
// service is skipped there, so a change in the central repository never
// stops MPVPN from starting.
func (c *Config) expandTemplates() error {
	if len(c.SplitDNS) > 0 {
		c.Lists = append(c.Lists, c.SplitDNS...)
		c.SplitDNS = nil
	}
	for i := range c.Lists {
		l := &c.Lists[i]
		l.Template = strings.TrimSpace(l.Template)
		if l.Template != "" {
			if t, ok := presets.Get(l.Template); ok && l.Priority == 0 {
				l.Priority = t.Priority
			}
		}
	}
	return nil
}

// ServiceKeyRe matches a service key "<template>/<service>".
var ServiceKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9-]*$`)

// ServiceKeys are the services a list includes: its template's and its own.
func (l ListConfig) ServiceKeys() []string {
	var keys []string
	seen := map[string]bool{}
	add := func(k string) {
		if k = strings.TrimSpace(k); k != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if l.Template != "" {
		for _, k := range presets.ServiceKeys(l.Template) {
			add(k)
		}
	}
	for _, k := range l.Services {
		for _, e := range presets.ExpandService(strings.TrimSpace(k)) {
			add(e)
		}
	}
	return keys
}

// ResolveLists turns service references into patterns with the templates
// currently installed: Domains gets the services' patterns (then the list's
// own), Overrides keyed by a service apply to all its patterns. An override
// for a single pattern wins over one for its service.
func ResolveLists(in []ListConfig) []ListConfig {
	out := make([]ListConfig, 0, len(in))
	for _, l := range in {
		r := l
		r.Template, r.Services = "", nil
		seen := map[string]bool{}
		var doms []string
		add := func(d string) {
			k := strings.ToLower(strings.TrimSpace(d))
			if k != "" && !seen[k] {
				seen[k] = true
				doms = append(doms, k)
			}
		}
		for _, k := range l.ServiceKeys() {
			if sv, ok := presets.LookupService(k); ok {
				for _, d := range sv.Domains {
					add(d)
				}
			}
		}
		for _, d := range l.Domains {
			add(d)
		}
		r.Domains = doms
		r.Overrides = nil
		if len(l.Overrides) > 0 {
			r.Overrides = map[string]string{}
			for k, up := range l.Overrides { // services first ...
				if ServiceKeyRe.MatchString(k) {
					for _, e := range presets.ExpandService(k) {
						if sv, ok := presets.LookupService(e); ok {
							for _, d := range sv.Domains {
								r.Overrides[d] = up
							}
						}
					}
				}
			}
			for k, up := range l.Overrides { // ... single patterns win
				if !ServiceKeyRe.MatchString(k) {
					r.Overrides[strings.ToLower(strings.TrimSpace(k))] = up
				}
			}
		}
		out = append(out, r)
	}
	return out
}

func (c *Config) applyDefaults() {
	if c.TUN.Name == "" {
		c.TUN.Name = "mpvpn0"
	}
	if c.TUN.MTU == 0 {
		c.TUN.MTU = 1420
	}
	if c.Strategy == "" {
		c.Strategy = "sticky"
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.DNS.Local == "" {
		c.DNS.Local = "127.0.0.1:53"
	}
	if c.DNS.TunnelDNS == "" {
		c.DNS.TunnelDNS = "1.1.1.1:53"
	}
	if c.DNS.CacheSize == 0 {
		c.DNS.CacheSize = 1024
	}
	if c.DNS.CacheTTL == 0 {
		c.DNS.CacheTTL = 5 * time.Minute
	}
	if c.Health.Interval == 0 {
		c.Health.Interval = 5 * time.Second
	}
	if c.Health.Timeout == 0 {
		c.Health.Timeout = 3 * time.Second
	}
	if c.Health.FailThreshold == 0 {
		c.Health.FailThreshold = 3
	}
	if c.Health.Probe == "" {
		c.Health.Probe = "1.1.1.1:443"
	}
	if c.Limits.MaxConnsGlobal == 0 {
		c.Limits.MaxConnsGlobal = 65536
	}
	if c.Limits.MaxConnsPerUplink == 0 {
		c.Limits.MaxConnsPerUplink = 16384
	}
	if c.Limits.TCPIdleTimeout == 0 {
		c.Limits.TCPIdleTimeout = 5 * time.Minute
	}
	if c.Limits.UDPIdleTimeout == 0 {
		c.Limits.UDPIdleTimeout = 60 * time.Second
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "text"
	}
	if c.Logging.RingSize == 0 {
		c.Logging.RingSize = ringSizeDefault
	}
	if c.Admin.Listen == "" {
		c.Admin.Listen = ":8443"
	}
	if c.Admin.DBPath == "" {
		c.Admin.DBPath = "/var/lib/mpvpn/mpvpn.db"
	}
	if c.Admin.MasterKey == "" {
		c.Admin.MasterKey = "/etc/mpvpn/master.key"
	}
	if c.Obfuscation.Mode == "" {
		c.Obfuscation.Mode = "websocket"
	}
	if c.Obfuscation.Listen == "" {
		c.Obfuscation.Listen = ":443"
	}
	if c.Templates.URL == "" {
		c.Templates.URL = presets.DefaultURL
	}
	if c.Templates.Interval <= 0 {
		c.Templates.Interval = 24 * time.Hour
	}
	if c.Updates.Interval <= 0 {
		c.Updates.Interval = 6 * time.Hour
	}
	// Old configs carry the former placeholder URL: use the default.
	if strings.HasSuffix(c.Updates.URL, "/latest.json") {
		c.Updates.URL = ""
	}
}

// LoadRulesOnly re-reads only rules from the config file (for hot-reload).
// It resolves the file and password the same way LoadWithPassword does at
// startup, so a reload works with -vault-password and the .vault fallback.
func LoadRulesOnly(path, password string) ([]RuleConfig, []ListConfig, *DNSConfig, *HealthConfig, error) {
	if password == "" {
		password = os.Getenv("MPVPN_VAULT_PASSWORD")
	}
	data, err := readMaybeVault(path, password)
	if err != nil && os.IsNotExist(err) {
		if alt := VaultPath(path); alt != path {
			data, err = readMaybeVault(alt, password)
		}
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, nil, nil, nil, err
	}
	// Same defaults as at startup: an omitted dns.tunnel_dns must not turn into
	// "" on reload (that dropped every DNS query).
	c.applyDefaults()
	return c.Rules, c.Lists, &c.DNS, &c.Health, nil
}

// ParseDstIP accepts a CIDR ("10.0.0.0/8") or a single address ("8.8.8.8",
// treated as /32 or /128), as rules and lists both allow.
func ParseDstIP(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP address or CIDR: %q", s)
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// ValidateMatch checks a rule's match criteria: at least one criterion, a
// parseable dst_ip and a protocol the engine understands (0 = any).
func ValidateMatch(m MatchConfig) error {
	if m.SrcIP == "" && m.DstIP == "" && m.Domain == "" && m.DstPort == 0 && m.Proto == 0 {
		return fmt.Errorf("rule needs at least one of src_ip, domain, dst_ip, dst_port, proto")
	}
	if m.SrcIP != "" {
		if _, err := ParseDstIP(m.SrcIP); err != nil {
			return fmt.Errorf("invalid src_ip: %w", err)
		}
	}
	if m.DstIP != "" {
		if _, err := ParseDstIP(m.DstIP); err != nil {
			return fmt.Errorf("invalid dst_ip: %w", err)
		}
	}
	switch m.Proto {
	case 0, 1, 6, 17:
	default:
		return fmt.Errorf("invalid proto %d (use 6 = TCP, 17 = UDP, 1 = ICMP or 0 = any)", m.Proto)
	}
	return nil
}

func (c *Config) validate() error {
	validStrategies := map[string]bool{
		"sticky": true, "wrr": true, "leastconn": true,
		"lowest-rtt": true, "failover": true, "bandwidth": true,
	}
	if err := c.Tailscale.Validate(); err != nil {
		return err
	}
	if !validStrategies[c.Strategy] {
		return fmt.Errorf("invalid strategy %q (valid: sticky, wrr, leastconn, lowest-rtt, failover, bandwidth)", c.Strategy)
	}

	if c.TUN.MTU < 576 || c.TUN.MTU > 9000 {
		return fmt.Errorf("invalid MTU %d (valid range: 576-9000)", c.TUN.MTU)
	}

	if !c.TUN.Address.IsValid() {
		return fmt.Errorf("invalid TUN address: must be a valid CIDR prefix")
	}

	if len(c.Uplinks) == 0 {
		return fmt.Errorf("at least one uplink must be configured")
	}

	if len(c.DNS.DirectServers) > 0 {
		list, err := ParseDNSList(strings.Join(c.DNS.DirectServers, ","))
		if err != nil {
			return fmt.Errorf("dns.direct_servers: %w", err)
		}
		c.DNS.DirectServers = list
	}

	if err := c.DNS.Sinkhole.Normalize(); err != nil {
		return fmt.Errorf("dns.sinkhole: %w", err)
	}

	// "direct" is the WAN target (past the VPN) for rules and lists.
	uplinkNames := map[string]bool{DirectUplink: true}
	for i, u := range c.Uplinks {
		if u.Name == "" {
			return fmt.Errorf("uplink[%d]: name is required", i)
		}
		if strings.EqualFold(u.Name, DirectUplink) {
			return fmt.Errorf("uplink[%d]: the name %q is reserved for traffic past the VPN", i, u.Name)
		}
		if uplinkNames[u.Name] {
			return fmt.Errorf("uplink[%d]: duplicate name %q", i, u.Name)
		}
		uplinkNames[u.Name] = true

		if u.Conf == "" {
			return fmt.Errorf("uplink[%d] %q: conf (WireGuard UAPI config) is required", i, u.Name)
		}
		if ikev2conf.IsProfile(u.Conf) {
			if _, err := ikev2conf.Parse(u.Conf); err != nil {
				return fmt.Errorf("uplink[%d] %q: IKEv2 profile: %w", i, u.Name, err)
			}
		} else if openvpn.IsProfile(u.Conf) {
			if _, err := openvpn.Parse(u.Conf); err != nil {
				return fmt.Errorf("uplink[%d] %q: OpenVPN profile: %w", i, u.Name, err)
			}
		} else if tailnet.IsUplink(u.Conf) {
			// Tailscale/Headscale: the tailnet assigns the address
			if _, err := tailnet.ParseUplink(u.Conf); err != nil {
				return fmt.Errorf("uplink[%d] %q: %w", i, u.Name, err)
			}
		} else if isSOCKS5Conf(u.Conf) {
			// SOCKS5 proxy: no tunnel address of its own (checked when started)
		} else if !u.LocalIP.IsValid() {
			// wg-quick files carry it as Address.
			if ip, ok := wgquick.LocalIP(u.Conf); ok {
				c.Uplinks[i].LocalIP = ip
			} else {
				return fmt.Errorf("uplink[%d] %q: local_ip is required and must be a valid IP (or paste a wg-quick file with an IPv4 Address)", i, u.Name)
			}
		}
		if u.Weight < 0 {
			return fmt.Errorf("uplink[%d] %q: weight must be >= 0", i, u.Name)
		}
		if u.Weight == 0 {
			c.Uplinks[i].Weight = 1
		}
	}

	// Validate rules reference existing uplinks
	for i, r := range c.Rules {
		if r.Uplink == "" {
			return fmt.Errorf("rule[%d]: uplink name is required", i)
		}
		if !uplinkNames[r.Uplink] {
			return fmt.Errorf("rule[%d]: references unknown uplink %q", i, r.Uplink)
		}
		if err := ValidateMatch(r.Match); err != nil {
			return fmt.Errorf("rule[%d]: %w", i, err)
		}
	}

	listNames := map[string]bool{}
	for i, l := range c.Lists {
		if strings.TrimSpace(l.Name) == "" {
			return fmt.Errorf("list[%d]: name is required", i)
		}
		if listNames[l.Name] {
			return fmt.Errorf("list[%d]: duplicate name %q", i, l.Name)
		}
		listNames[l.Name] = true
		if l.Uplink == "" {
			return fmt.Errorf("list[%d] %q: uplink is required", i, l.Name)
		}
		if !uplinkNames[l.Uplink] {
			return fmt.Errorf("list[%d] %q: references unknown uplink %q", i, l.Name, l.Uplink)
		}
		if len(l.Domains) == 0 && len(l.IPs) == 0 && l.Template == "" && len(l.Services) == 0 {
			return fmt.Errorf("list[%d] %q: needs a template, a service, a domain or an ip", i, l.Name)
		}
		for _, k := range l.Services {
			if !ServiceKeyRe.MatchString(strings.TrimSpace(k)) {
				return fmt.Errorf("list[%d] %q: service %q must look like template/service (e.g. streaming/netflix)", i, l.Name, k)
			}
		}
		for j, d := range l.Domains {
			if err := ValidDomainPattern(d); err != nil {
				return fmt.Errorf("list[%d] %q domains[%d]: %w", i, l.Name, j, err)
			}
		}
		for p, up := range l.Overrides {
			if !ServiceKeyRe.MatchString(p) {
				if err := ValidDomainPattern(p); err != nil {
					return fmt.Errorf("list[%d] %q overrides: %w", i, l.Name, err)
				}
			}
			if !uplinkNames[up] {
				return fmt.Errorf("list[%d] %q overrides %q: unknown uplink %q", i, l.Name, p, up)
			}
		}
		for j, ip := range l.IPs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(ip)); err != nil {
				if _, err2 := netip.ParseAddr(strings.TrimSpace(ip)); err2 != nil {
					return fmt.Errorf("list[%d] %q ips[%d]: invalid %q", i, l.Name, j, ip)
				}
			}
		}
	}

	if c.Health.Timeout >= c.Health.Interval {
		return fmt.Errorf("health timeout (%s) must be less than interval (%s)", c.Health.Timeout, c.Health.Interval)
	}

	if c.Obfuscation.Enabled {
		validModes := map[string]bool{"websocket": true, "tls": true}
		if !validModes[c.Obfuscation.Mode] {
			return fmt.Errorf("invalid obfuscation mode %q (valid: websocket, tls)", c.Obfuscation.Mode)
		}
		if strings.TrimSpace(c.Obfuscation.Token) == "" {
			return fmt.Errorf("obfuscation.token is required when obfuscation is enabled")
		}
	}

	if PublicBind(c.Listen) && strings.TrimSpace(c.ListenToken) == "" {
		return fmt.Errorf("listen_token is required when listen %q is not loopback", c.Listen)
	}

	if err := c.Fingerprint.validate(); err != nil {
		return err
	}

	if err := c.Emergency.validate(); err != nil {
		return err
	}
	if err := c.Rotation.validate(); err != nil {
		return err
	}

	if err := c.Logging.validate(); err != nil {
		return err
	}

	if err := c.Updates.OS.Validate(); err != nil {
		return fmt.Errorf("updates.os: %w", err)
	}
	if err := c.Proxy.Validate(); err != nil {
		return err
	}
	if err := c.Telegram.Validate(); err != nil {
		return err
	}
	if err := ValidateVLANs(c.VLANs, c.TUN.Address); err != nil {
		return err
	}
	known, err := NormKnown(c.Clients.Known)
	if err != nil {
		return fmt.Errorf("clients.known: %w", err)
	}
	c.Clients.Known = known
	if err := ValidNotifyURL(c.Clients.NotifyURL); err != nil {
		return fmt.Errorf("clients.notify_url: %w", err)
	}
	for _, v := range c.VLANs {
		for _, u := range v.Uplinks {
			if u != "direct" && !uplinkNames[u] && len(c.Uplinks) > 0 {
				return fmt.Errorf("vlan %d: unknown uplink %q", v.ID, u)
			}
		}
	}

	return nil
}

// validate checks the Notfall (emergency) section. The dead-man-switch is off
// (0 days) by default and a disabled switch must never fire; a negative or
// absurd number is rejected so a typo cannot arm it with a surprising value.
func (e EmergencyConfig) validate() error {
	if e.DeadMansSwitchDays < 0 {
		return fmt.Errorf("emergency.dead_mans_switch_days %d: 0 disables it, otherwise a positive number of days", e.DeadMansSwitchDays)
	}
	if e.DeadMansSwitchDays > 3650 {
		return fmt.Errorf("emergency.dead_mans_switch_days %d: at most 3650 (10 years)", e.DeadMansSwitchDays)
	}
	return e.Paranoid.validate()
}

var paranoidProtocols = map[string]bool{"imap": true, "imaps": true, "smtp": true, "submission": true, "dns": true}

func (p ParanoidConfig) validate() error {
	if !p.Enabled {
		return nil
	}
	p = p.WithDefaults()
	iv, err := ParseLongDuration(p.Interval)
	if err != nil || iv < 2*time.Minute || iv > 3650*24*time.Hour {
		return fmt.Errorf("emergency.paranoid.interval %q: 2m to 3650d (e.g. 15m, 6h, 2d)", p.Interval)
	}
	if g, err := ParseLongDuration(p.StartGrace); err != nil || g < 0 || g > 30*24*time.Hour {
		return fmt.Errorf("emergency.paranoid.start_grace %q: 0 to 30d", p.StartGrace)
	}
	if p.Action != "lockdown" && p.Action != "wipe" {
		return fmt.Errorf("emergency.paranoid.action %q: lockdown or wipe", p.Action)
	}
	for _, pr := range p.Protocols {
		if !paranoidProtocols[pr] {
			return fmt.Errorf("emergency.paranoid.protocols: unknown %q (imaps, imap, submission, smtp, dns)", pr)
		}
	}
	for pr, port := range p.Ports {
		if !paranoidProtocols[pr] || port < 1 || port > 65535 {
			return fmt.Errorf("emergency.paranoid.ports: %s=%d", pr, port)
		}
	}
	if p.Bind != "" {
		if ip := net.ParseIP(p.Bind); ip == nil || ip.To4() == nil {
			return fmt.Errorf("emergency.paranoid.bind %q: IPv4 address", p.Bind)
		}
	}
	return nil
}

// WithDefaults fills the defaults of the paranoid mode.
func (p ParanoidConfig) WithDefaults() ParanoidConfig {
	if p.Interval == "" {
		p.Interval = "1d"
	}
	if p.StartGrace == "" {
		p.StartGrace = "10m"
	}
	if len(p.Protocols) == 0 {
		p.Protocols = []string{"imaps", "submission"}
	}
	if p.Action == "" {
		p.Action = "lockdown"
	}
	return p
}

// ParseLongDuration accepts Go durations plus days ("2d", "1d12h"); "" = 0.
func ParseLongDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, nil
	}
	var days int64
	if i := strings.IndexByte(s, 'd'); i > 0 {
		n, err := strconv.ParseInt(s[:i], 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		days, s = n, s[i+1:]
	}
	var rest time.Duration
	if s != "" {
		var err error
		if rest, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
	}
	return time.Duration(days)*24*time.Hour + rest, nil
}

// validate checks the WAN fingerprint section. It is IPv4-only hardening and
// must never be usable to re-enable IPv6: no field here controls IPv6 state.
func (f FingerprintConfig) validate() error {
	iface := strings.TrimSpace(f.Interface)
	if (f.RandomizeMAC || f.NormalizeTTL > 0 || f.manageDHCP()) && iface == "" {
		return fmt.Errorf("fingerprint.interface is required when a fingerprint option is set (name the WAN NIC, e.g. eth0)")
	}
	if iface != "" && !ifaceName.MatchString(iface) {
		return fmt.Errorf("fingerprint.interface %q: 1-15 characters of A-Z a-z 0-9 _ . -", f.Interface)
	}
	if f.NormalizeTTL < 0 || f.NormalizeTTL > 255 {
		return fmt.Errorf("fingerprint.normalize_ttl %d: 0 disables it, otherwise 1-255 (typically 64 or 128)", f.NormalizeTTL)
	}
	if h := strings.TrimSpace(f.NeutralHostname); h != "" && !validHostname(h) {
		return fmt.Errorf("fingerprint.neutral_hostname %q: 1-63 characters of A-Z a-z 0-9 and -, not starting or ending with -", f.NeutralHostname)
	}
	if id := strings.TrimSpace(f.DHCPClientID); id != "" && id != "none" && !validClientID(id) {
		return fmt.Errorf("fingerprint.dhcp_client_id %q: use \"none\" to send no client-ID, a plain token (letters/digits/._-), or hex like 0x0102...", f.DHCPClientID)
	}
	if v := strings.TrimSpace(f.DHCPVendorClass); v != "" && !clientIDTokenRe.MatchString(v) {
		return fmt.Errorf("fingerprint.dhcp_vendor_class %q: one word of letters/digits/._- (it replaces \"udhcp <version>\")", f.DHCPVendorClass)
	}
	return nil
}

var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validHostname(h string) bool { return hostnameRe.MatchString(h) }

var clientIDTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// validClientID accepts a plain ASCII token or a hex string (0x-prefixed or
// a bare even-length hex run) as used by udhcpc's -x 0x3d option.
func validClientID(id string) bool {
	if h, ok := strings.CutPrefix(id, "0x"); ok {
		return isHex(h) && len(h)%2 == 0 && len(h) >= 4 // type byte + data
	}
	if isHex(id) && len(id)%2 == 0 {
		return true
	}
	return clientIDTokenRe.MatchString(id)
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// ValidDomainPattern reports why p is not a usable domain pattern (nil if
// it is). It catches pasted URLs, ports and spaces, which never match.
func ValidDomainPattern(p string) error { return presets.ValidPattern(p) }

// isSOCKS5Conf: the conf is a [SOCKS5] proxy uplink (internal/uplink parses it).
func isSOCKS5Conf(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		if strings.EqualFold(strings.TrimSpace(l), "[socks5]") {
			return true
		}
	}
	return false
}
