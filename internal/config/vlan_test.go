package config

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestValidateVLANs(t *testing.T) {
	tun := netip.MustParsePrefix("10.66.0.1/24")
	ok := []VLANConfig{
		{ID: 10, Name: "IoT", Address: "10.10.0.1/24", Uplinks: []string{"nord"}, DHCP: VLANDHCPConfig{Enabled: true, RangeStart: "10.10.0.100", RangeEnd: "10.10.0.200", LeaseTime: "12h",
			Statics: []VLANStatic{{MAC: "aa:bb:cc:dd:ee:ff", IP: "10.10.0.5", Hostname: "cam"}}}},
		{ID: 20, Name: "Gäste", Address: "10.20.0.1/24", Admin: true},
	}
	if err := ValidateVLANs(ok, tun); err != nil {
		t.Fatal(err)
	}
	bad := map[string][]VLANConfig{
		"1–4094":               {{ID: 0, Address: "10.1.0.1/24"}},
		"defined twice":        {{ID: 5, Address: "10.1.0.1/24"}, {ID: 5, Address: "10.2.0.1/24"}},
		"overlaps 10.1.0.0/24": {{ID: 5, Address: "10.1.0.1/24"}, {ID: 6, Address: "10.1.0.9/16"}},
		"tunnel address":       {{ID: 5, Address: "10.66.0.9/24"}},
		"network or broadcast": {{ID: 5, Address: "10.1.0.0/24"}},
		"IPv4 address":         {{ID: 5, Address: "fe80::1/64"}},
		"own address":          {{ID: 5, Address: "10.1.0.150/24", DHCP: VLANDHCPConfig{Enabled: true, RangeStart: "10.1.0.100", RangeEnd: "10.1.0.200"}}},
		"an address in":        {{ID: 5, Address: "10.1.0.1/24", DHCP: VLANDHCPConfig{Enabled: true, RangeStart: "10.2.0.100", RangeEnd: "10.2.0.200"}}},
		"invalid MAC":          {{ID: 5, Address: "10.1.0.1/24", DHCP: VLANDHCPConfig{Enabled: true, RangeStart: "10.1.0.100", RangeEnd: "10.1.0.200", Statics: []VLANStatic{{MAC: "x", IP: "10.1.0.5"}}}}},
		"cannot be the admin":  {{ID: 5, Address: "10.1.0.1/24", Admin: true, Isolate: true}},
		"listed twice":         {{ID: 5, Address: "10.1.0.1/24", Uplinks: []string{"a", "a"}}},
		"name":                 {{ID: 5, Name: "<script>", Address: "10.1.0.1/24"}},
	}
	for want, vs := range bad {
		if err := ValidateVLANs(vs, tun); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestVLANIface(t *testing.T) {
	if VLANIface("eth0", 10) != "eth0.10" || VLANIface("enp0s31f6abcd", 4094) != "vlan4094" {
		t.Fatal(VLANIface("enp0s31f6abcd", 4094))
	}
}

func TestVLANSettingRoundTrip(t *testing.T) {
	c := &Config{TUN: TUNConfig{Address: netip.MustParsePrefix("10.66.0.1/24")}}
	js := `[{"id":10,"name":"IoT","address":"10.10.0.1/24","uplinks":["nord"],"admin":true,"dhcp":{"enabled":true,"range_start":"10.10.0.100","range_end":"10.10.0.150"}}]`
	if err := ApplySetting(c, "vlans", js); err != nil {
		t.Fatal(err)
	}
	if len(c.VLANs) != 1 || !c.VLANs[0].Admin || c.VLANs[0].DHCP.RangeEnd != "10.10.0.150" {
		t.Fatalf("%+v", c.VLANs)
	}
	back := SettingValue(c, "vlans")
	c2 := &Config{}
	if err := ApplySetting(c2, "vlans", back); err != nil || len(c2.VLANs) != 1 || c2.VLANs[0].Uplinks[0] != "nord" {
		t.Fatalf("round trip %v %+v", err, c2.VLANs)
	}
	if err := ApplySetting(c, "vlans", `[{"id":10,"address":"10.10.0.1/24","typo":1}]`); err == nil {
		t.Fatal("unknown field accepted")
	}
	if err := ApplySetting(c, "vlans", "[]"); err != nil || len(c.VLANs) != 0 {
		t.Fatal("[] clears the VLANs")
	}
	for _, k := range []string{"clients_discovery", "clients_scan", "clients_log"} {
		if SettingValue(c, k) != "yes" {
			t.Fatalf("%s default", k)
		}
		if err := ApplySetting(c, k, "no"); err != nil || SettingValue(c, k) != "no" {
			t.Fatalf("%s: %v", k, err)
		}
		if ApplySetting(c, k, "maybe") == nil {
			t.Fatalf("%s accepts maybe", k)
		}
	}
	on := true
	cc := ClientsConfig{Log: &on}
	if !cc.LogOn(false) || cc.LogOn(true) {
		t.Fatal("no_log must switch the client history off")
	}
	off := false
	cc.Discovery = &off
	if cc.LogOn(false) || cc.ScanOn() {
		t.Fatal("without discovery nothing runs")
	}
}

func TestRuleSrcIP(t *testing.T) {
	if err := ValidateMatch(MatchConfig{SrcIP: "10.10.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMatch(MatchConfig{SrcIP: "nope"}); err == nil {
		t.Fatal("bad src_ip accepted")
	}
}

// The commented VLAN example in config.example.yaml must parse when enabled.
func TestExampleVLANsParse(t *testing.T) {
	b, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "#vlans:") {
			in = true
		}
		if in {
			if !strings.HasPrefix(l, "#") {
				break
			}
			out = append(out, strings.TrimPrefix(l, "#"))
		}
	}
	var c struct {
		VLANs []VLANConfig `yaml:"vlans"`
	}
	if err := yaml.Unmarshal([]byte(strings.Join(out, "\n")), &c); err != nil || len(c.VLANs) != 2 {
		t.Fatalf("%v %+v", err, c.VLANs)
	}
	if err := ValidateVLANs(c.VLANs, netip.MustParsePrefix("10.99.0.1/24")); err != nil {
		t.Fatal(err)
	}
}
