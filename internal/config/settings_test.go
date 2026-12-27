package config

import (
	"gopkg.in/yaml.v3"
	"testing"
	"time"
)

func TestApplySetting(t *testing.T) {
	c := &Config{Strategy: "sticky", Health: HealthConfig{Timeout: 3 * time.Second, Interval: 5 * time.Second}}
	good := map[string]string{
		"strategy": "wrr", "tun_name": "mpvpn1", "tun_mtu": "1400", "tun_address": "10.98.0.1/24",
		"dns_local": "127.0.0.1:53", "dns_tunnel": "9.9.9.9:53", "health_probe": "1.1.1.1:443", "health_interval": "10s",
	}
	for k, v := range good {
		if err := ApplySetting(c, k, v); err != nil {
			t.Errorf("%s=%s rejected: %v", k, v, err)
		}
		if got := SettingValue(c, k); got != v {
			t.Errorf("%s: SettingValue = %q, want %q", k, got, v)
		}
	}
	bad := map[string]string{
		"strategy": "fastest", "tun_name": "a/b", "tun_mtu": "100", "tun_address": "10.0.0.1",
		"dns_local": "127.0.0.1", "health_probe": "nohost", "health_interval": "2s", // <= 3s timeout
		"listen_token": "x", // not an admin setting
	}
	for k, v := range bad {
		if err := ApplySetting(c, k, v); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	if err := ApplySetting(c, "strategy", ""); err != nil || c.Strategy != "wrr" {
		t.Fatal("empty value must keep the current value")
	}
	if !SettingNeedsRestart("tun_mtu") || SettingNeedsRestart("strategy") {
		t.Fatal("restart classification wrong")
	}
}

// The privacy toggles (no_log, dns_top_domains) use the yes/no convention and
// map onto Logging.NoLog / DNS.TopDomains. They take effect without a restart.
func TestApplyPrivacySettings(t *testing.T) {
	c := &Config{}
	if SettingNeedsRestart("no_log") || SettingNeedsRestart("dns_top_domains") {
		t.Fatal("privacy toggles must apply without a restart")
	}
	// Default effective values when nothing is stored.
	if got := SettingValue(c, "no_log"); got != "no" {
		t.Fatalf("default no_log = %q, want no", got)
	}
	if got := SettingValue(c, "dns_top_domains"); got != "yes" {
		t.Fatalf("default dns_top_domains = %q, want yes", got)
	}
	// Turn No-Log on.
	if err := ApplySetting(c, "no_log", "yes"); err != nil {
		t.Fatal(err)
	}
	if !c.Logging.NoLog || SettingValue(c, "no_log") != "yes" {
		t.Fatalf("no_log not applied: %+v", c.Logging)
	}
	// Turn Top-Domains off.
	if err := ApplySetting(c, "dns_top_domains", "no"); err != nil {
		t.Fatal(err)
	}
	if c.DNS.TopDomains == nil || *c.DNS.TopDomains || SettingValue(c, "dns_top_domains") != "no" {
		t.Fatalf("dns_top_domains not applied: %+v", c.DNS.TopDomains)
	}
	// TopDomainsOn reflects both the explicit toggle and the master switch.
	if c.DNS.TopDomainsOn(c.Logging.NoLog) {
		t.Fatal("top-domains should be off (explicit no + no_log)")
	}
	// Bad values are rejected.
	for _, k := range []string{"no_log", "dns_top_domains"} {
		if err := ApplySetting(c, k, "maybe"); err == nil {
			t.Errorf("%s accepted a non yes/no value", k)
		}
	}
	// An empty stored value leaves the config untouched.
	c.Logging.NoLog = true
	if err := ApplySetting(c, "no_log", ""); err != nil || !c.Logging.NoLog {
		t.Fatal("empty value must keep the current no_log")
	}
}

func TestUpdateURLSetting(t *testing.T) {
	c := &Config{}
	if err := ApplySetting(c, "update_url", "https://mirror.example.org/mpvpn/"); err != nil {
		t.Fatal(err)
	}
	if c.Updates.URL != "https://mirror.example.org/mpvpn" || SettingValue(c, "update_url") != c.Updates.URL {
		t.Fatalf("url %q", c.Updates.URL)
	}
	if err := ApplySetting(c, "update_url", "ftp://x"); err == nil {
		t.Fatal("ftp accepted")
	}
}

func TestClientsNotifySettings(t *testing.T) {
	var c Config
	if err := ApplySetting(&c, "clients_known", "F0:D5:BF:00:00:01, 18-b4-30-00-00-02;f0:d5:bf:00:00:01"); err != nil {
		t.Fatal(err)
	}
	if got := SettingValue(&c, "clients_known"); got != "18:b4:30:00:00:02,f0:d5:bf:00:00:01" {
		t.Fatalf("known %q", got)
	}
	if err := ApplySetting(&c, "clients_known", "nope"); err == nil {
		t.Fatal("bad MAC accepted")
	}
	if err := ApplySetting(&c, "clients_known", "-"); err != nil || len(c.Clients.Known) != 0 {
		t.Fatal("clear", err)
	}
	if err := ApplySetting(&c, "clients_notify_url", "javascript:x"); err == nil {
		t.Fatal("bad URL accepted")
	}
	_ = ApplySetting(&c, "clients_notify_url", "https://ntfy.sh/t")
	_ = ApplySetting(&c, "clients_notify", "yes")
	if !c.Clients.NotifyOn(false) || c.Clients.NotifyOn(true) || SettingValue(&c, "clients_notify") != "yes" {
		t.Fatal("notify needs the history (off with no_log)")
	}
	off := false
	c.Clients.Log = &off
	if c.Clients.NotifyOn(false) {
		t.Fatal("notify without history")
	}
}

// TestMullvadAPISetting: mullvad_api is on by default, yes/no switch it,
// and the config file key works the same way.
func TestMullvadAPISetting(t *testing.T) {
	var c Config
	if !c.MullvadAPIOn() || SettingValue(&c, "mullvad_api") != "yes" {
		t.Fatal("mullvad_api should default to on")
	}
	if err := ApplySetting(&c, "mullvad_api", "no"); err != nil || c.MullvadAPIOn() || SettingValue(&c, "mullvad_api") != "no" {
		t.Fatalf("mullvad_api=no: %v", err)
	}
	if err := ApplySetting(&c, "mullvad_api", "yes"); err != nil || !c.MullvadAPIOn() {
		t.Fatalf("mullvad_api=yes: %v", err)
	}
	if err := ApplySetting(&c, "mullvad_api", "maybe"); err == nil {
		t.Fatal("mullvad_api=maybe accepted")
	}
	if SettingNeedsRestart("mullvad_api") {
		t.Fatal("mullvad_api applies live")
	}
	var f Config
	if err := yaml.Unmarshal([]byte("mullvad_api: false\n"), &f); err != nil || f.MullvadAPIOn() {
		t.Fatalf("config file mullvad_api: false: %v", err)
	}
}

func TestOSUpdateSettings(t *testing.T) {
	var c Config
	if err := yaml.Unmarshal([]byte("updates:\n  os:\n    mode: off\n    days: mon,thu\n    time: 04:00\n"), &c); err != nil {
		t.Fatal(err)
	}
	if o := c.Updates.OS.WithDefaults(); o.Mode != "off" || o.Time != "04:00" || o.Reboot != "never" || o.Validate() != nil {
		t.Fatalf("yaml %+v", o)
	}
	c = Config{}
	if SettingValue(&c, "os_update") != "notify" || SettingValue(&c, "os_update_days") != "sun" {
		t.Fatal("defaults")
	}
	for k, v := range map[string]string{"os_update": "auto", "os_update_days": "1,15", "os_update_time": "03:30", "os_update_scope": "security", "os_update_reboot": "if-needed"} {
		if err := ApplySetting(&c, k, v); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if SettingValue(&c, k) != v {
			t.Fatalf("%s: %q", k, SettingValue(&c, k))
		}
	}
	for k, v := range map[string]string{"os_update": "yes", "os_update_days": "31", "os_update_time": "24:00", "os_update_scope": "some", "os_update_reboot": "yes"} {
		if err := ApplySetting(&c, k, v); err == nil {
			t.Errorf("%s accepted %q", k, v)
		}
	}
}
