package rules

import (
	"github.com/KevinGandalf/mpvpn-Full/internal/presets"
	"net/netip"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

func TestMatchExactDomain(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{Domain: "example.com"}, Uplink: "wg-de"},
	})

	flow := uplink.FlowKey{
		Src:    netip.MustParseAddr("10.0.0.1"),
		Dst:    netip.MustParseAddr("1.2.3.4"),
		Domain: "example.com",
	}
	if got := e.Match(flow); got != "wg-de" {
		t.Errorf("Match(example.com) = %q, want %q", got, "wg-de")
	}
}

func TestMatchWildcardDomain(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{Domain: "*.netflix.com"}, Uplink: "wg-nl"},
	})

	tests := []struct {
		domain string
		want   string
	}{
		{"api.netflix.com", "wg-nl"},
		{"www.netflix.com", "wg-nl"},
		{"netflix.com", "wg-nl"},
		{"sub.api.netflix.com", ""},
		{"example.com", ""},
		{"notnetflix.com", ""},
	}

	for _, tt := range tests {
		flow := uplink.FlowKey{
			Src:    netip.MustParseAddr("10.0.0.1"),
			Dst:    netip.MustParseAddr("1.2.3.4"),
			Domain: tt.domain,
		}
		if got := e.Match(flow); got != tt.want {
			t.Errorf("Match(%q) = %q, want %q", tt.domain, got, tt.want)
		}
	}
}

func TestMatchEmptyDomainNoMatch(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{Domain: "*.netflix.com"}, Uplink: "wg-nl"},
	})

	flow := uplink.FlowKey{
		Src:    netip.MustParseAddr("10.0.0.1"),
		Dst:    netip.MustParseAddr("1.2.3.4"),
		Domain: "", // No domain info
	}
	if got := e.Match(flow); got != "" {
		t.Errorf("Match(empty domain) = %q, want empty", got)
	}
}

func TestMatchDstIP(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{DstIP: "8.8.8.0/24"}, Uplink: "wg-de"},
	})

	tests := []struct {
		dst  string
		want string
	}{
		{"8.8.8.8", "wg-de"},
		{"8.8.8.1", "wg-de"},
		{"8.8.9.1", ""},
		{"1.1.1.1", ""},
	}

	for _, tt := range tests {
		flow := uplink.FlowKey{
			Src: netip.MustParseAddr("10.0.0.1"),
			Dst: netip.MustParseAddr(tt.dst),
		}
		if got := e.Match(flow); got != tt.want {
			t.Errorf("Match(dst=%q) = %q, want %q", tt.dst, got, tt.want)
		}
	}
}

func TestMatchDstPort(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{DstPort: 443}, Uplink: "wg-de"},
	})

	flow443 := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1"), DstPort: 443}
	flow80 := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1"), DstPort: 80}

	if got := e.Match(flow443); got != "wg-de" {
		t.Errorf("Match(port 443) = %q, want wg-de", got)
	}
	if got := e.Match(flow80); got != "" {
		t.Errorf("Match(port 80) = %q, want empty", got)
	}
}

func TestMatchProto(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{Proto: 6, DstPort: 80}, Uplink: "wg-de"},
	})

	flowTCP := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1"), DstPort: 80, Proto: 6}
	flowUDP := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1"), DstPort: 80, Proto: 17}

	if got := e.Match(flowTCP); got != "wg-de" {
		t.Errorf("Match(TCP) = %q, want wg-de", got)
	}
	if got := e.Match(flowUDP); got != "" {
		t.Errorf("Match(UDP) = %q, want empty", got)
	}
}

func TestMatchEmptyCriteriaNoMatch(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{}, Uplink: "wg-de"},
	})

	flow := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1")}
	if got := e.Match(flow); got != "" {
		t.Errorf("Match(empty criteria) = %q, want empty", got)
	}
}

func TestMatchFirstRuleWins(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{DstPort: 443}, Uplink: "wg-de"},
		{Match: config.MatchConfig{DstPort: 443}, Uplink: "wg-nl"},
	})

	flow := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1"), DstPort: 443}
	if got := e.Match(flow); got != "wg-de" {
		t.Errorf("Match(first wins) = %q, want wg-de", got)
	}
}

func TestReload(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{DstPort: 443}, Uplink: "wg-de"},
	})

	flow := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1"), DstPort: 443}
	if got := e.Match(flow); got != "wg-de" {
		t.Fatalf("before reload: %q", got)
	}

	e.Reload([]config.RuleConfig{
		{Match: config.MatchConfig{DstPort: 443}, Uplink: "wg-nl"},
	})
	if got := e.Match(flow); got != "wg-nl" {
		t.Errorf("after reload: %q, want wg-nl", got)
	}
}

func TestMatchNestedWildcard(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{Domain: "**.netflix.com"}, Uplink: "wg-nl"},
	})
	flow := uplink.FlowKey{
		Src:    netip.MustParseAddr("10.0.0.1"),
		Dst:    netip.MustParseAddr("1.2.3.4"),
		Domain: "sub.api.netflix.com",
	}
	if got := e.Match(flow); got != "wg-nl" {
		t.Errorf("**.netflix.com should match nested: %q", got)
	}
}

func TestMatchListDomainAndIP(t *testing.T) {
	e := New(nil)
	e.ReloadLists([]config.ListConfig{{
		Name:    "streaming",
		Uplink:  "wg-nl",
		Domains: []string{"*.netflix.com", "disneyplus.com"},
		IPs:     []string{"8.8.8.8/32", "1.1.1.1"},
	}})
	flow := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("9.9.9.9"), Domain: "www.netflix.com"}
	if got := e.Match(flow); got != "wg-nl" {
		t.Fatalf("domain list: %q", got)
	}
	flow = uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("8.8.8.8")}
	if got := e.Match(flow); got != "wg-nl" {
		t.Fatalf("cidr list: %q", got)
	}
	flow = uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.1.1.1")}
	if got := e.Match(flow); got != "wg-nl" {
		t.Fatalf("bare ip list: %q", got)
	}
	flow = uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("9.9.9.9"), Domain: "example.com"}
	if got := e.Match(flow); got != "" {
		t.Fatalf("no match: %q", got)
	}
}

func TestRulesBeatLists(t *testing.T) {
	e := New([]config.RuleConfig{{Match: config.MatchConfig{Domain: "api.netflix.com"}, Uplink: "wg-de"}})
	e.ReloadLists([]config.ListConfig{{Name: "nl", Uplink: "wg-nl", Domains: []string{"*.netflix.com"}}})
	flow := uplink.FlowKey{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("1.2.3.4"), Domain: "api.netflix.com"}
	if got := e.Match(flow); got != "wg-de" {
		t.Fatalf("got %q", got)
	}
}

// A dst_ip without a prefix length (as lists accept) must match that host.
func TestRuleMatchesPlainIP(t *testing.T) {
	e := New([]config.RuleConfig{{Match: config.MatchConfig{DstIP: "10.10.0.1", DstPort: 80}, Uplink: "wg-a"}})
	hit := uplink.FlowKey{Dst: netip.MustParseAddr("10.10.0.1"), DstPort: 80, Proto: 6}
	if got := e.Match(hit); got != "wg-a" {
		t.Fatalf("plain IP rule did not match: %q", got)
	}
	miss := uplink.FlowKey{Dst: netip.MustParseAddr("10.10.0.2"), DstPort: 80, Proto: 6}
	if got := e.Match(miss); got != "" {
		t.Fatalf("plain IP rule matched another host: %q", got)
	}
}

func TestMatchDomainLabelGlob(t *testing.T) {
	cases := []struct {
		pattern, domain string
		want            bool
	}{
		{"sparkasse-*.de", "sparkasse-hannover.de", true},
		{"sparkasse-*.de", "SPARKASSE-Musterstadt.de.", true},
		{"sparkasse-*.de", "sparkasse-x.evil.de", false},
		{"sparkasse-*.de", "www.sparkasse-hannover.de", false},
		{"**.sparkasse-*.de", "www.sparkasse-hannover.de", true},
		{"**.sparkasse-*.de", "a.b.sparkasse-hannover.de", true},
		{"**.sparkasse-*.de", "sparkasse-hannover.de", true},
		{"**.sparkasse-*.de", "sparkasse-hannover.de.evil.com", false},
		{"*.volksbank-*.de", "banking.volksbank-musterstadt.de", true},
		{"*.volksbank-*.de", "a.b.volksbank-musterstadt.de", false},
		// unchanged behaviour
		{"*.netflix.com", "netflix.com", true},
		{"*.netflix.com", "www.netflix.com", true},
		{"*.netflix.com", "a.b.netflix.com", false},
		{"**.netflix.com", "a.b.netflix.com", true},
		{"**.netflix.com", "notnetflix.com", false},
		{"netflix.com", "www.netflix.com", false},
	}
	for _, c := range cases {
		if got := matchDomain(c.pattern, c.domain); got != c.want {
			t.Errorf("matchDomain(%q, %q) = %v, want %v", c.pattern, c.domain, got, c.want)
		}
	}
}

func TestValidDomainPattern(t *testing.T) {
	for _, ok := range []string{"netflix.com", "*.netflix.com", "**.netflix.com", "sparkasse-*.de", "**.vr-*.de", "plus.rtl.de", "_dmarc.example.org"} {
		if err := ValidDomainPattern(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "https://netflix.com", "netflix.com:443", "netflix", "**.com", "*.*", "example.c*", "net flix.com", "a..b"} {
		if err := ValidDomainPattern(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPresetPatternsAreValid(t *testing.T) {
	for _, tpl := range presets.All() {
		for _, d := range tpl.Domains {
			if err := ValidDomainPattern(d); err != nil {
				t.Errorf("preset %s: %v", tpl.ID, err)
			}
		}
	}
	// a few real names each template must catch
	must := map[string][]string{
		"streaming-us":    {"www.netflix.com", "ipv4-c001-fra001-ix.1.oca.nflxvideo.net", "www.disneyplus.com", "play.max.com"},
		"streaming-other": {"rr3---sn-4g5e6nzz.googlevideo.com", "www.twitch.tv"},
		"streaming-de":    {"www.ardmediathek.de", "www.zdf.de", "www.arte.tv"},
		"streaming-uk":    {"www.bbc.co.uk", "www.itv.com"},
		"gaming":          {"store.steampowered.com", "accounts.nintendo.com", "play.geforcenow.com"},
		"banking":         {"www.sparkasse-hannover.de", "banking.dkb.de", "meine.deutsche-bank.de", "www.paypal.com"},
		"shopping":        {"www.amazon.de", "m.media-amazon.com", "www.zalando.de"},
		"music":           {"open.spotify.com", "i.scdn.co"},
	}
	for id, names := range must {
		tpl, _ := presets.Get(id)
		for _, n := range names {
			hit := false
			for _, p := range tpl.Domains {
				if matchDomain(p, n) {
					hit = true
					break
				}
			}
			if !hit {
				t.Errorf("template %s does not match %s", id, n)
			}
		}
	}
}

func TestListOverrides(t *testing.T) {
	e := New(nil)
	e.ReloadLists([]config.ListConfig{{
		Name: "streaming", Uplink: "wg-nl",
		Domains:   []string{"**.netflix.com", "**.youtube.com"},
		Overrides: map[string]string{"**.netflix.com": "wg-de", "www.netflix.com": "wg-us"},
	}})
	for d, want := range map[string]string{
		"api.netflix.com": "wg-de", // override
		"www.netflix.com": "wg-us", // most specific override wins
		"www.youtube.com": "wg-nl", // list uplink
		"example.org":     "",
	} {
		if got := e.Match(uplink.FlowKey{Domain: d}); got != want {
			t.Errorf("%s -> %q, want %q", d, got, want)
		}
	}
}

// A list referring to a template matches its services; a service override
// moves one service (banking never through the VPN, Netflix via wg-de).
func TestListTemplateReferences(t *testing.T) {
	e := New(nil)
	e.ReloadLists([]config.ListConfig{{
		Name: "streaming", Uplink: "wg-nl", Template: "streaming",
		Overrides: map[string]string{"streaming/netflix": "wg-de"},
	}, {
		Name: "mine", Uplink: "wg-se", Services: []string{"shopping/amazon"},
	}})
	for d, want := range map[string]string{
		"www.netflix.com":    "wg-de",
		"www.disneyplus.com": "wg-nl",
		"www.amazon.de":      "wg-se",
		"example.org":        "",
	} {
		if got := e.Match(uplink.FlowKey{Domain: d}); got != want {
			t.Errorf("%s -> %q, want %q", d, got, want)
		}
	}
}

func TestMatchSrcIP(t *testing.T) {
	e := New([]config.RuleConfig{
		{Match: config.MatchConfig{SrcIP: "10.10.0.0/24", Domain: "*.example.com"}, Uplink: "nord"},
		{Match: config.MatchConfig{SrcIP: "10.20.0.0/24"}, Uplink: "mullvad"},
	})
	a := netip.MustParseAddr
	cases := []struct {
		src, domain, want string
	}{
		{"10.10.0.5", "www.example.com", "nord"},
		{"10.10.0.5", "other.org", ""},
		{"10.20.0.9", "other.org", "mullvad"},
		{"192.168.1.4", "www.example.com", ""},
	}
	for _, c := range cases {
		if got := e.Match(uplink.FlowKey{Src: a(c.src), Dst: a("1.2.3.4"), Domain: c.domain}); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.src, c.domain, got, c.want)
		}
	}
	if got := e.Match(uplink.FlowKey{Dst: a("1.2.3.4")}); got != "" {
		t.Errorf("flow without source matched %q", got)
	}
}
