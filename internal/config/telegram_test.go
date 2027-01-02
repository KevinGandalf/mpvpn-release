package config

import "testing"

func TestTelegramSettings(t *testing.T) {
	var c Config
	if SettingValue(&c, "tg_mode") != "off" || SettingValue(&c, "tg_port") != "1080" || SettingValue(&c, "tg_web_uplinks") != "all" {
		t.Error("defaults")
	}
	for k, v := range map[string]string{"tg_mode": "both", "tg_port": "1081", "tg_lan": "yes", "tg_vpn_uplinks": "a, b,a", "tg_vpn_ordered": "yes",
		"tg_web_uplinks": "c", "tg_web_fallback": "yes"} {
		if err := ApplySetting(&c, k, v); err != nil {
			t.Fatalf("%s=%s: %v", k, v, err)
		}
	}
	for k, want := range map[string]string{"tg_mode": "both", "tg_port": "1081", "tg_lan": "yes", "tg_vpn_uplinks": "a,b", "tg_vpn_ordered": "yes",
		"tg_vpn_fallback": "no", "tg_web_uplinks": "c", "tg_web_ordered": "no", "tg_web_fallback": "yes"} {
		if got := SettingValue(&c, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if !c.Telegram.SOCKS() || !c.Telegram.WebOn() {
		t.Error("both modes should be on")
	}
	for k, v := range map[string]string{"tg_mode": "lan", "tg_port": "0", "tg_lan": "1", "tg_vpn_uplinks": "a,Direct", "tg_web_uplinks": ","} {
		before := SettingValue(&c, k)
		if err := ApplySetting(&c, k, v); err == nil || SettingValue(&c, k) != before {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	if (TelegramConfig{Web: TelegramPool{Uplinks: []string{"direct"}}}).Validate() == nil {
		t.Error("direct accepted from the file")
	}
}

func TestTelegramPorts(t *testing.T) {
	c := Config{Telegram: TelegramConfig{Mode: "vpn", Port: 3128}, Proxy: ProxyConfig{Enabled: true}}
	if c.TelegramPortUsedBy() == "" || c.ProxyPortUsedBy() == "" {
		t.Error("both on 3128")
	}
	c.Telegram.Port = 0
	if u := c.TelegramPortUsedBy(); u != "" {
		t.Error("1080 used by", u)
	}
}

func TestTelegramWebProblem(t *testing.T) {
	var c Config
	steps := []struct {
		want string
		next func()
	}{
		{"rw", func() { c.RoadWarrior.Enabled = true }},
		{"h3", func() { c.RoadWarrior.HTTP3.Enabled = true; c.RoadWarrior.HTTP3.Port = 8443 }},
		{"port", func() { c.RoadWarrior.HTTP3.Port = 443 }},
		{"domain", func() { c.RoadWarrior.HTTP3.Domain = "vpn.example.org" }},
		{"", func() {}},
	}
	for _, s := range steps {
		if got := c.TelegramWebProblem(); got != s.want {
			t.Errorf("got %q, want %q", got, s.want)
		}
		s.next()
	}
}
