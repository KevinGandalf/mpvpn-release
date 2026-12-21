package config

import "testing"

func TestTailscaleSettings(t *testing.T) {
	c := &Config{}
	for k, v := range map[string]string{"tailscale": "yes", "tailscale_server": "https://hs.example.org/", "tailscale_routes": "192.168.178.7/24, 10.1.0.0/16", "tailscale_exit_node": "no", "tailscale_port": "41700", "tailscale_hostname": "box"} {
		if err := ApplySetting(c, k, v); err != nil {
			t.Fatal(k, err)
		}
	}
	tc := c.Tailscale.WithDefaults()
	if !tc.Enabled || tc.LoginServer != "https://hs.example.org" || tc.ExitNodeOn() || tc.Port != 41700 || tc.Hostname != "box" || len(tc.Routes) != 2 || tc.Routes[0] != "192.168.178.0/24" {
		t.Fatalf("%+v", tc)
	}
	if SettingValue(c, "tailscale_routes") != "192.168.178.0/24,10.1.0.0/16" || SettingValue(c, "tailscale_snat") != "yes" {
		t.Fatal(SettingValue(c, "tailscale_routes"))
	}
	_ = ApplySetting(c, "tailscale_server", "tailscale")
	_ = ApplySetting(c, "tailscale_routes", "none")
	if c.Tailscale.LoginServer != "" || c.Tailscale.Routes != nil || SettingValue(c, "tailscale_server") != "tailscale" {
		t.Fatal("clearing failed")
	}
	for k, v := range map[string]string{"tailscale_routes": "0.0.0.0/0", "tailscale_server": "hs.example.org", "tailscale_hostname": "A_B", "tailscale_port": "0", "tailscale": "maybe"} {
		if err := ApplySetting(c, k, v); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	if err := ApplySetting(c, "tailscale_routes", "fd00::/64"); err == nil {
		t.Error("IPv6 route accepted")
	}
}

func TestTailscaleConfigFile(t *testing.T) {
	_, err := Parse([]byte("strategy: wrr\ntun:\n  address: 10.99.0.1/24\ntailscale:\n  enabled: true\n  login_server: https://hs.example.org\n  advertise_routes: [192.168.1.0/24]\nuplinks:\n  - name: ts-fra\n    conf: |\n      [Tailscale]\n      LoginServer = https://hs.example.org\n      ExitNode = exit-fra\n  - name: sk\n    conf: |\n      [SOCKS5]\n      Server = 10.64.0.1:1080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte("strategy: wrr\ntun:\n  address: 10.99.0.1/24\ntailscale:\n  login_server: ftp://x\n")); err == nil {
		t.Fatal("bad login server accepted")
	}
	if _, err := Parse([]byte("strategy: wrr\ntun:\n  address: 10.99.0.1/24\nuplinks:\n  - name: ts\n    conf: |\n      [Tailscale]\n      LoginServer = https://hs\n")); err == nil {
		t.Fatal("Tailscale uplink without exit node accepted")
	}
}
