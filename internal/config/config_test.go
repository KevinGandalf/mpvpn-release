package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoadValidConfig(t *testing.T) {
	yaml := `
tun:
  name: test0
  mtu: 1420
  address: 10.99.0.1/24
strategy: sticky
uplinks:
  - name: wg-test
    weight: 100
    conf: "private_key=abc\npublic_key=def\nendpoint=1.2.3.4:51820\nallowed_ip=0.0.0.0/0"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	cfg, err := Load(f)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.TUN.Name != "test0" {
		t.Errorf("TUN.Name = %q, want test0", cfg.TUN.Name)
	}
	if cfg.Strategy != "sticky" {
		t.Errorf("Strategy = %q, want sticky", cfg.Strategy)
	}
	if len(cfg.Uplinks) != 1 {
		t.Errorf("len(Uplinks) = %d, want 1", len(cfg.Uplinks))
	}
}

func TestLoadDefaults(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	cfg, err := Load(f)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.TUN.Name != "mpvpn0" {
		t.Errorf("default TUN.Name = %q, want mpvpn0", cfg.TUN.Name)
	}
	if cfg.TUN.MTU != 1420 {
		t.Errorf("default MTU = %d, want 1420", cfg.TUN.MTU)
	}
	if cfg.Strategy != "sticky" {
		t.Errorf("default Strategy = %q, want sticky", cfg.Strategy)
	}
	if cfg.DNS.Local != "127.0.0.1:53" {
		t.Errorf("default DNS.Local = %q", cfg.DNS.Local)
	}
	if cfg.Limits.MaxConnsGlobal != 65536 {
		t.Errorf("default MaxConnsGlobal = %d", cfg.Limits.MaxConnsGlobal)
	}
}

func TestLoadInvalidStrategy(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
strategy: invalid_strategy
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	_, err := Load(f)
	if err == nil {
		t.Error("expected error for invalid strategy")
	}
}

func TestLoadInvalidMTU(t *testing.T) {
	yaml := `
tun:
  mtu: 100
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	_, err := Load(f)
	if err == nil {
		t.Error("expected error for MTU < 576")
	}
}

func TestLoadNoUplinks(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks: []
`
	f := writeTemp(t, yaml)
	_, err := Load(f)
	if err == nil {
		t.Error("expected error for empty uplinks")
	}
}

func TestLoadDuplicateUplinkName(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
  - name: wg-test
    conf: "private_key=def"
    local_ip: 10.10.0.3
`
	f := writeTemp(t, yaml)
	_, err := Load(f)
	if err == nil {
		t.Error("expected error for duplicate uplink name")
	}
}

func TestLoadRuleReferencesUnknownUplink(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
rules:
  - match:
      dst_port: 443
    uplink: nonexistent
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	_, err := Load(f)
	if err == nil {
		t.Error("expected error for rule referencing unknown uplink")
	}
}

func TestLoadHealthTimeoutExceedsInterval(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
health:
  interval: 2s
  timeout: 5s
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	_, err := Load(f)
	if err == nil {
		t.Error("expected error for timeout >= interval")
	}
}

func TestLoadBandwidthStrategy(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
strategy: bandwidth
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	cfg, err := Load(f)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Strategy != "bandwidth" {
		t.Errorf("Strategy = %q, want bandwidth", cfg.Strategy)
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return f.Name()
}

func TestPublicListenRequiresToken(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
listen: ":8080"
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f := writeTemp(t, yaml)
	if _, err := Load(f); err == nil {
		t.Fatal("expected listen_token required")
	}
	yaml2 := `
tun:
  address: 10.99.0.1/24
listen: ":8080"
listen_token: "s3cret"
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	f2 := writeTemp(t, yaml2)
	if _, err := Load(f2); err != nil {
		t.Fatal(err)
	}
}

func TestObfuscationRequiresToken(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
obfuscation:
  enabled: true
  mode: tls
`
	f := writeTemp(t, yaml)
	if _, err := Load(f); err == nil {
		t.Fatal("expected obfuscation token")
	}
}

func TestPublicBind(t *testing.T) {
	if !PublicBind(":8080") || !PublicBind("0.0.0.0:8080") {
		t.Fatal("public")
	}
	if PublicBind("127.0.0.1:8080") || PublicBind("localhost:8080") {
		t.Fatal("loopback")
	}
}

func TestValidateMatch(t *testing.T) {
	ok := []MatchConfig{{Domain: "*.x.org"}, {DstIP: "8.8.8.8"}, {DstIP: "10.0.0.0/8"}, {DstPort: 443}, {Proto: 17}}
	for _, m := range ok {
		if err := ValidateMatch(m); err != nil {
			t.Errorf("%+v rejected: %v", m, err)
		}
	}
	bad := []MatchConfig{{}, {DstIP: "not-an-ip"}, {DstIP: "10.0.0.0/33"}, {Proto: 99}}
	for _, m := range bad {
		if err := ValidateMatch(m); err == nil {
			t.Errorf("%+v accepted", m)
		}
	}
	if p, err := ParseDstIP("8.8.8.8"); err != nil || p.String() != "8.8.8.8/32" {
		t.Fatalf("ParseDstIP = %v, %v", p, err)
	}
}

// A pasted provider file (wg-quick) needs no local_ip: it comes from Address.
func TestWGQuickUplinkFillsLocalIP(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: mullvad
    conf: |
      [Interface]
      PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      Address = 10.73.237.193/32,fc00:bbbb:bbbb:bb01::a:edc0/128
      [Peer]
      PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
      AllowedIPs = 0.0.0.0/0,::0/0
      Endpoint = 185.209.196.73:51820
`
	c, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Uplinks[0].LocalIP.String(); got != "10.73.237.193" {
		t.Fatalf("local_ip = %s", got)
	}
}

func TestUAPIUplinkStillNeedsLocalIP(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: x
    conf: |
      private_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
`
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("UAPI conf without local_ip must be rejected")
	}
}

func TestListTemplateAndSplitDNSAlias(t *testing.T) {
	yaml := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-nl
    local_ip: 10.20.0.2
    conf: "private_key=x"
split_dns:
  - name: streaming
    uplink: wg-nl
    template: streaming
    domains: ["**.example-tv.com", "**.netflix.com"]
lists:
  - name: own
    uplink: wg-nl
    domains: ["*.foo.org"]
`
	c, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Lists) != 2 {
		t.Fatalf("lists = %d, want lists + split_dns merged", len(c.Lists))
	}
	var s ListConfig
	for _, l := range ResolveLists(c.Lists) {
		if l.Name == "streaming" {
			s = l
		}
	}
	n := 0
	for _, d := range s.Domains {
		if d == "**.netflix.com" {
			n++
		}
	}
	if n != 1 || s.Domains[len(s.Domains)-1] != "**.example-tv.com" || len(s.Domains) < 20 {
		t.Fatalf("template not resolved/deduplicated: %d domains, netflix x%d", len(s.Domains), n)
	}
}

// Overrides by service key cover all its patterns; a pattern override wins.
func TestResolveServiceOverrides(t *testing.T) {
	out := ResolveLists([]ListConfig{{
		Name: "s", Uplink: "wg-nl", Services: []string{"streaming/netflix", "gone/service"},
		Overrides: map[string]string{"streaming/netflix": "wg-de", "**.nflxvideo.net": "wg-se"},
	}})
	l := out[0]
	if len(l.Domains) == 0 || l.Overrides["**.netflix.com"] != "wg-de" || l.Overrides["**.nflxvideo.net"] != "wg-se" {
		t.Fatalf("resolved = %+v", l)
	}
	if l.Template != "" || l.Services != nil {
		t.Fatal("references must be gone after resolving")
	}
}

func TestListRejectsURLKeepsUnknownTemplate(t *testing.T) {
	base := "tun:\n  address: 10.99.0.1/24\nuplinks:\n  - name: a\n    local_ip: 10.0.0.2\n    conf: \"private_key=x\"\nlists:\n  - name: l\n    uplink: a\n"
	if _, err := Parse([]byte(base + "    domains: [\"https://netflix.com\"]\n")); err == nil {
		t.Error("URL accepted as domain")
	}
	// An unknown template (removed from the central repository) must not
	// stop MPVPN from starting; it simply matches nothing.
	if _, err := Parse([]byte(base + "    template: nope\n")); err != nil {
		t.Errorf("unknown template rejected: %v", err)
	}
	if _, err := Parse([]byte(base + "    services: [\"netflix\"]\n")); err == nil {
		t.Error("service key without template accepted")
	}
}

func TestExampleConfigParses(t *testing.T) {
	b, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatalf("config.example.yaml: %v", err)
	}
	for _, l := range ResolveLists(c.Lists) {
		if len(l.Domains) == 0 {
			t.Errorf("example list %s resolves to no domains", l.Name)
		}
	}
}

func fingerprintYAML(fp string) string {
	return `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
fingerprint:
` + fp
}

func TestFingerprintValidConfig(t *testing.T) {
	c, err := Parse([]byte(fingerprintYAML(
		"  interface: eth0\n  randomize_mac: true\n  neutral_hostname: box\n  send_hostname: true\n  dhcp_client_id: none\n  normalize_ttl: 64\n")))
	if err != nil {
		t.Fatalf("valid fingerprint config rejected: %v", err)
	}
	if !c.Fingerprint.Enabled() || !c.Fingerprint.RandomizeMAC || c.Fingerprint.NormalizeTTL != 64 {
		t.Fatalf("fingerprint not parsed: %+v", c.Fingerprint)
	}
	if !c.Fingerprint.ManageDHCP() {
		t.Fatal("ManageDHCP should be true with a neutral hostname set")
	}
}

func TestFingerprintDefaultsOff(t *testing.T) {
	c, err := Parse([]byte(fingerprintYAML("  interface: eth0\n")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Fingerprint.Enabled() {
		t.Fatal("fingerprint must be OFF by default")
	}
}

func TestFingerprintValidationRejects(t *testing.T) {
	cases := []struct {
		name string
		fp   string
		want string
	}{
		{"mac without interface", "  randomize_mac: true\n", "interface is required"},
		{"ttl without interface", "  normalize_ttl: 64\n", "interface is required"},
		{"ttl out of range", "  interface: eth0\n  normalize_ttl: 999\n", "normalize_ttl"},
		{"bad interface name", "  interface: \"eth0 bad!\"\n  randomize_mac: true\n", "interface"},
		{"bad hostname", "  interface: eth0\n  neutral_hostname: \"-bad-\"\n", "neutral_hostname"},
		{"bad client-id", "  interface: eth0\n  dhcp_client_id: \"has space\"\n", "dhcp_client_id"},
		{"short hex client-id", "  interface: eth0\n  dhcp_client_id: \"0x1\"\n", "dhcp_client_id"},
		{"dhcp without interface", "  dhcp_client_id: none\n", "interface is required"},
		{"bad vendor class", "  interface: eth0\n  dhcp_vendor_class: \"udhcp 1.0\"\n", "dhcp_vendor_class"},
	}
	for _, tc := range cases {
		_, err := Parse([]byte(fingerprintYAML(tc.fp)))
		if err == nil {
			t.Errorf("%s: expected an error, got none", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// Nothing in the fingerprint section can re-enable IPv6: there is no IPv6
// field, and a negative TTL (which could be a sentinel) is rejected.
func TestFingerprintCannotReenableIPv6(t *testing.T) {
	if _, err := Parse([]byte(fingerprintYAML("  interface: eth0\n  normalize_ttl: -1\n"))); err == nil {
		t.Fatal("negative TTL must be rejected")
	}
}

func emergencyYAML(em string) string {
	return `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
emergency:
` + em
}

func TestEmergencyDefaultsOff(t *testing.T) {
	// No emergency section at all: the dead-man-switch must be OFF.
	c, err := Parse([]byte(fingerprintYAML("  interface: eth0\n")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Emergency.DeadMansSwitchOn() || c.Emergency.DeadMansSwitchDays != 0 {
		t.Fatalf("dead-man-switch must be OFF by default: %+v", c.Emergency)
	}
	// Explicit 0 is also OFF and must be accepted.
	c, err = Parse([]byte(emergencyYAML("  dead_mans_switch_days: 0\n")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Emergency.DeadMansSwitchOn() {
		t.Fatal("0 days must mean OFF")
	}
}

func TestEmergencyDeadMansSwitchArmed(t *testing.T) {
	c, err := Parse([]byte(emergencyYAML("  dead_mans_switch_days: 7\n")))
	if err != nil {
		t.Fatalf("valid dead-man-switch rejected: %v", err)
	}
	if !c.Emergency.DeadMansSwitchOn() || c.Emergency.DeadMansSwitchDays != 7 {
		t.Fatalf("dead-man-switch not parsed: %+v", c.Emergency)
	}
}

func TestEmergencyValidationRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		em   string
		want string
	}{
		{"negative", "  dead_mans_switch_days: -1\n", "dead_mans_switch_days"},
		{"absurd", "  dead_mans_switch_days: 100000\n", "dead_mans_switch_days"},
	} {
		if _, err := Parse([]byte(emergencyYAML(tc.em))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: expected error mentioning %q, got %v", tc.name, tc.want, err)
		}
	}
}

func privacyYAML(dns, logging string) string {
	y := `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`
	if dns != "" {
		y += "dns:\n" + dns
	}
	if logging != "" {
		y += "logging:\n" + logging
	}
	return y
}

// Defaults: Top-Domains on, No-Log off, ring size defaulted to 500.
func TestPrivacyDefaults(t *testing.T) {
	c, err := Parse([]byte(privacyYAML("", "")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Logging.NoLog {
		t.Fatal("no_log must be OFF by default")
	}
	if !c.DNS.TopDomainsOn(c.Logging.NoLog) {
		t.Fatal("top-domains must be ON by default")
	}
	if c.Logging.RingSize != ringSizeDefault {
		t.Fatalf("default ring_size = %d, want %d", c.Logging.RingSize, ringSizeDefault)
	}
	if c.Logging.RingSizeOrDefault() != ringSizeDefault {
		t.Fatalf("RingSizeOrDefault = %d, want %d", c.Logging.RingSizeOrDefault(), ringSizeDefault)
	}
}

// dns.top_domains: false switches the statistics off even with no_log off.
func TestPrivacyTopDomainsExplicitOff(t *testing.T) {
	c, err := Parse([]byte(privacyYAML("  top_domains: false\n", "")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Logging.NoLog {
		t.Fatal("no_log should still be off")
	}
	if c.DNS.TopDomainsOn(c.Logging.NoLog) {
		t.Fatal("top-domains must be OFF when dns.top_domains=false")
	}
}

// no_log: true forces top-domains off regardless of dns.top_domains and marks
// the reduced-logging behaviour (the handler reads Logging.NoLog).
func TestPrivacyNoLogForcesTopOff(t *testing.T) {
	c, err := Parse([]byte(privacyYAML("  top_domains: true\n", "  no_log: true\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Logging.NoLog {
		t.Fatal("no_log must be ON")
	}
	if c.DNS.TopDomainsOn(c.Logging.NoLog) {
		t.Fatal("no_log=true must force top-domains OFF even with dns.top_domains=true")
	}
}

// ring_size: a custom value is kept; 0 falls back to the default; out-of-range
// values are rejected by validate().
func TestPrivacyRingSizeBounds(t *testing.T) {
	c, err := Parse([]byte(privacyYAML("", "  ring_size: 1000\n")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Logging.RingSize != 1000 {
		t.Fatalf("ring_size = %d, want 1000", c.Logging.RingSize)
	}
	// Explicit 0 means default.
	c, err = Parse([]byte(privacyYAML("", "  ring_size: 0\n")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Logging.RingSize != ringSizeDefault {
		t.Fatalf("ring_size 0 should default to %d, got %d", ringSizeDefault, c.Logging.RingSize)
	}
	// Negative and absurdly large are rejected.
	if _, err := Parse([]byte(privacyYAML("", "  ring_size: -5\n"))); err == nil {
		t.Fatal("negative ring_size must be rejected")
	}
	if _, err := Parse([]byte(privacyYAML("", "  ring_size: 1000000\n"))); err == nil {
		t.Fatal("absurd ring_size must be rejected")
	}
}

func TestDNSListenAddrGateway(t *testing.T) {
	off := false
	for _, c := range []struct {
		d       DNSConfig
		capture bool
		want    string
	}{
		{DNSConfig{Local: "127.0.0.1:53"}, true, "0.0.0.0:53"},
		{DNSConfig{Local: "127.0.0.1:53"}, false, "127.0.0.1:53"},
		{DNSConfig{Local: "127.0.0.1:53", ServeLAN: &off}, true, "127.0.0.1:53"},
		{DNSConfig{Local: "192.168.1.2:53"}, true, "192.168.1.2:53"},
		{DNSConfig{Local: "localhost:5353"}, true, "0.0.0.0:5353"},
	} {
		if got := c.d.ListenAddr(c.capture); got != c.want {
			t.Errorf("%+v capture=%v: %s, want %s", c.d, c.capture, got, c.want)
		}
	}
}

func TestValidateIKEv2Uplink(t *testing.T) {
	load := func(conf string) error {
		y := "tun:\n  address: 10.99.0.1/24\nuplinks:\n  - name: ag\n    conf: |\n"
		for _, l := range strings.Split(strings.TrimRight(conf, "\n"), "\n") {
			y += "      " + l + "\n"
		}
		_, err := Load(writeTemp(t, y))
		return err
	}
	// valid without local_ip (the server assigns the address)
	if err := load("[IKEv2]\nServer = 169.150.209.168\nUsername = u\nPassword = p\n"); err != nil {
		t.Fatalf("valid IKEv2 uplink refused: %v", err)
	}
	if err := load("[IKEv2]\nServer = 169.150.209.168\nUsername = u\n"); err == nil || !strings.Contains(err.Error(), "IKEv2") {
		t.Fatalf("broken IKEv2 profile accepted: %v", err)
	}
}
