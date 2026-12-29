package config

import (
	"strings"
	"testing"
)

// Every setting of the blocker survives being stored and read back.
func TestSinkholeSettings(t *testing.T) {
	var a Config
	for _, kv := range [][2]string{
		{"dns_sinkhole", "yes"},
		{"dns_sinkhole_custom", `[{"name":"Kinder","names":["0.0.0.0 game.example\nchat.example"]},{"name":"Netz","url":"https://lists.example/x.txt"}]`},
		{"dns_sinkhole_lists", "hagezi-pro, Kinder"},
		{"dns_sinkhole_allow", "shop.example www.bank.example"},
		{"dns_sinkhole_deny", "-"},
		{"dns_sinkhole_targets", `[{"target":"192.168.20.7/24","enabled":true,"lists":["Netz"]},{"target":"vlan:30","enabled":false},{"target":"AA-BB-CC-00-11-22","enabled":true}]`},
		{"dns_sinkhole_host", "no"},
	} {
		if SettingNeedsRestart(kv[0]) {
			t.Errorf("%s needs a restart", kv[0])
		}
		if err := ApplySetting(&a, kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	s := a.DNS.Sinkhole
	if err := s.Normalize(); err != nil {
		t.Fatal(err)
	}
	if !s.Enabled || len(s.Custom[0].Names) != 2 || strings.Join(s.Lists, "|") != "hagezi-pro|Kinder" || len(s.Allow) != 2 ||
		s.Targets[0].Target != "192.168.20.0/24" || s.Targets[2].Target != "aa:bb:cc:00:11:22" || s.Targets[2].Lists != nil {
		t.Fatalf("%+v", s)
	}
	var b Config
	for _, k := range SinkholeSettings {
		if err := ApplySetting(&b, k, SettingValue(&a, k)); err != nil {
			t.Fatal(err)
		}
		if x, y := SettingValue(&a, k), SettingValue(&b, k); x != y || x == "" {
			t.Errorf("%s: %q != %q", k, x, y)
		}
	}
	for k, v := range map[string]string{"dns_sinkhole": "on", "dns_sinkhole_lists": "http://x.example/", "dns_sinkhole_deny": "a b/c",
		"dns_sinkhole_targets": `[{"target":"x"}]`, "dns_sinkhole_custom": `[{"nam":"x"}]`} {
		if ApplySetting(&b, k, v) == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
