package split

import (
	"net/netip"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	rs, err := Normalize([]Rule{
		{Name: "aus", Off: true, Domains: []string{"example.com"}, Tunnel: "x"},
		{Name: "Arbeit", Domains: []string{"https://www.Intern.Example.com/start"}, Tunnel: "Berlin"},
		{Name: "Bank", Services: []string{"banking/sparkassen", "streaming/netflix"}, Domains: []string{"example.com", "*.eins.example"}},
		{Name: "Netz", IPs: []string{"203.0.113.7/24", "9.9.9.9"}},
		{Name: "Programme", Programs: []string{"Steam.exe", `"C:\Games\"`, `D:\x\y.exe`}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tab := Compile(rs)
	ip := netip.MustParseAddr
	for _, c := range []struct {
		domain, ip, exe string
		want            string
	}{
		{"example.com", "1.2.3.4", "", "direct"},
		{"a.b.example.com", "1.2.3.4", "", "direct"},
		{"wiki.intern.example.com", "1.2.3.4", "", "Berlin"},
		{"notexample.com", "1.2.3.4", "", ""},
		{"a.eins.example", "1.2.3.4", "", "direct"},
		{"a.b.eins.example", "1.2.3.4", "", ""},
		{"www.sparkasse-hannover.de", "1.2.3.4", "", "direct"},
		{"www.netflix.com", "1.2.3.4", "", "direct"},
		{"", "203.0.113.200", "", "direct"},
		{"", "9.9.9.9", "", "direct"},
		{"", "9.9.9.8", "", ""},
		{"", "9.9.9.8", `C:\Program Files\Steam\steam.exe`, "direct"},
		{"", "9.9.9.8", `C:\notsteam.exe`, ""},
		{"", "9.9.9.8", `c:\games\sub\a.exe`, "direct"},
		{"", "9.9.9.8", `D:\X\y.exe`, "direct"},
		{"", "9.9.9.8", `D:\z\y.exe`, ""},
	} {
		d := tab.Match(c.domain, ip(c.ip), func() string { return c.exe })
		got := d.Tunnel
		if d.Direct {
			got = "direct"
		}
		if got != c.want || d.Matched != (c.want != "") {
			t.Errorf("%+v: %+v", c, d)
		}
	}
	var none *Table
	if none.Name("example.com").Matched {
		t.Error("nil table")
	}
}

func TestNormalizeRefuses(t *testing.T) {
	for _, c := range []struct {
		r    Rule
		want string
	}{
		{Rule{}, "Namen"},
		{Rule{Name: "x"}, "leer"},
		{Rule{Name: "x", Domains: []string{"de"}}, "Domainname"},
		{Rule{Name: "x", Domains: []string{"*"}}, "Domainname"},
		{Rule{Name: "x", IPs: []string{"0.0.0.0/0"}}, "ganze Internet"},
		{Rule{Name: "x", IPs: []string{"2001:db8::1"}}, "IPv4"},
		{Rule{Name: "x", Services: []string{"banking/nix"}}, "Dienst"},
		{Rule{Name: "x", Programs: []string{"steam"}}, "Dateinamen"},
	} {
		if _, err := Normalize([]Rule{c.r}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c.r, err)
		}
	}
	two := Rule{Name: "x", IPs: []string{"1.1.1.1"}}
	if _, err := Normalize([]Rule{two, two}); err == nil {
		t.Error("same name twice")
	}
}
