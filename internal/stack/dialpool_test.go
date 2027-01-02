package stack

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

type firstBalancer struct{}

func (firstBalancer) Pick(ups []uplink.Uplink, _ uplink.FlowKey) uplink.Uplink {
	return ups[len(ups)-1]
}

func TestDialPool(t *testing.T) {
	a, b, c := &fakeUp{name: "a", healthy: true}, &fakeUp{name: "b", healthy: true}, &fakeUp{name: "c", healthy: true}
	direct := &fakeUp{name: uplink.DirectName, healthy: true}
	ing := &Ingress{uplinks: uplink.NewSet([]uplink.Uplink{direct, a, b, c}), balancer: firstBalancer{}}
	dst := netip.MustParseAddrPort("149.154.167.51:443")
	used := func(p Pool) string {
		for _, u := range []*fakeUp{a, b, c, direct} {
			u.dials.Store(0)
		}
		conn, release, err := ing.DialPool(netip.Addr{}, dst, p)
		if direct.dials.Load() != 0 {
			t.Fatal("went out directly")
		}
		if err != nil {
			return "-"
		}
		conn.Close()
		release()
		out := ""
		for _, u := range []*fakeUp{a, b, c} {
			if u.dials.Load() > 0 {
				out += u.name
			}
		}
		return out
	}
	check := func(what, want string, p Pool) {
		t.Helper()
		if got := used(p); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	check("all: the balancer decides", "c", Pool{})
	check("only the chosen ones", "b", Pool{Uplinks: []string{"a", "b"}})
	check("fixed order", "b", Pool{Uplinks: []string{"b", "a"}, Ordered: true})
	check("direct is never a member", "-", Pool{Uplinks: []string{uplink.DirectName}})
	check("unknown name", "-", Pool{Uplinks: []string{"gone"}})
	b.err = errors.New("timeout")
	check("next one when a connect fails", "ab", Pool{Uplinks: []string{"b", "a"}, Ordered: true})
	b.err, a.healthy, b.healthy = nil, false, false
	check("pool down: stop", "-", Pool{Uplinks: []string{"a", "b"}})
	check("pool down with fallback", "c", Pool{Uplinks: []string{"a", "b"}, Fallback: true})
	c.healthy = false
	check("everything down", "-", Pool{Fallback: true})
}

func TestGuardTelegram(t *testing.T) {
	g := InputGuard{TCP: []int{1080}, Telegram: 1080, TelegramAddr: netip.MustParseAddr("10.255.78.1"), RoadWarrior: "mpvpn-rw", Isolated: []string{"eth0.10"}}
	r := guardRuleset("mpvpn0", g)
	allow, closed := `iifname "mpvpn-rw" ip daddr 10.255.78.1 tcp dport 1080 accept`, `iifname != "mpvpn-rw" tcp dport 1080 drop`
	if !strings.Contains(r, allow) || !strings.Contains(r, closed) || strings.Index(r, allow) > strings.Index(r, `iifname "mpvpn-rw" drop`) ||
		strings.Index(r, closed) > strings.Index(r, "LAN and local") {
		t.Fatal(r)
	}
	g.TelegramLAN = true
	r = guardRuleset("mpvpn0", g)
	if strings.Contains(r, closed) || !strings.Contains(r, allow) || !strings.Contains(r, `tcp dport { 1080 } drop comment "MPVPN services: LAN only"`) ||
		strings.Index(r, `iifname { "eth0.10" } drop`) > strings.Index(r, "LAN and local") {
		t.Fatal(r)
	}
	if nft, err := exec.LookPath("nft"); err == nil && os.Geteuid() == 0 {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(r)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -c: %v\n%s", err, out)
		}
	}
}
