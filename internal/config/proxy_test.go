package config

import "testing"

func TestProxySettings(t *testing.T) {
	var c Config
	for k, v := range map[string]string{"proxy": "yes", "proxy_dhcp": "yes", "proxy_port": "8118", "proxy_networks": "LAN, 010,10",
		"proxy_cache_mb": "0", "proxy_ports": "80, 443,8000-8100"} {
		if err := ApplySetting(&c, k, v); err != nil {
			t.Fatalf("%s=%s: %v", k, v, err)
		}
	}
	for k, want := range map[string]string{"proxy": "yes", "proxy_dhcp": "yes", "proxy_port": "8118", "proxy_networks": "lan,10", "proxy_cache_mb": "0"} {
		if got := SettingValue(&c, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if !c.Proxy.Serves("lan") || !c.Proxy.Serves("10") || c.Proxy.Serves("20") || c.Proxy.WPADPort("10") != 8118 || c.Proxy.WPADPort("20") != 0 {
		t.Errorf("networks: %+v", c.Proxy)
	}
	for k, v := range map[string]string{"proxy": "on", "proxy_port": "0", "proxy_networks": "wan", "proxy_cache_mb": "-1", "proxy_ports": "90-80"} {
		before := c.Proxy
		if err := ApplySetting(&c, k, v); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
		if SettingValue(&c, k) != func() string { x := Config{Proxy: before}; return SettingValue(&x, k) }() {
			t.Errorf("%s=%s changed the config", k, v)
		}
	}
	if err := ApplySetting(&c, "proxy_networks", "all"); err != nil || !c.Proxy.Serves("20") {
		t.Errorf("all: %v %+v", err, c.Proxy)
	}
	var d Config
	if d.Proxy.Serves("lan") || SettingValue(&d, "proxy_port") != "3128" || SettingValue(&d, "proxy_cache_mb") != "64" || d.Proxy.CacheSizeMB(true) != 0 {
		t.Error("defaults")
	}
}

func TestProxyNetworksFromFile(t *testing.T) {
	for _, n := range [][]string{{"all"}, {"LAN"}, {"010", "lan"}} {
		if p := (ProxyConfig{Enabled: true, Networks: n}); !p.Serves("lan") {
			t.Errorf("%v does not serve the LAN", n)
		}
	}
}

func TestProxyPortUsedBy(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8080", Admin: AdminConfig{Listen: ":8443"}, DNS: DNSConfig{Local: "0.0.0.0:53"}}
	for port, used := range map[int]bool{0: false, 3128: false, 8443: true, 8080: true, 22: true, 53: true, 443: false} {
		c.Proxy.Port = port
		if got := c.ProxyPortUsedBy(); (got != "") != used {
			t.Errorf("port %d: %q", port, got)
		}
	}
	c.RoadWarrior.HTTP3.Enabled, c.Proxy.Port = true, 443
	if c.ProxyPortUsedBy() == "" {
		t.Error("443 belongs to the HTTPS access")
	}
	c.SSH, c.Proxy.Port = SSHConfig{Managed: true, Port: 2222}, 2222
	if c.ProxyPortUsedBy() == "" {
		t.Error("2222 belongs to SSH")
	}
}
