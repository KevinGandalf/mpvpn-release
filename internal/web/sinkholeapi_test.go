package web

import (
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

func TestSinkholeAPI(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleSinkhole, "GET", "/api/sinkhole", ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"lists":["hagezi-normal"]`) {
		t.Fatalf("defaults: %d %s", rr.Code, rr.Body)
	}
	e := sinkhole.New(t.TempDir(), nil)
	s.dnsHandler = dns.New(config.DNSConfig{CacheSize: 4}, rules.New(nil), uplink.NewSet(nil), balancer.NewFailover())
	s.dnsHandler.SetSinkhole(e)
	s.OnConfigChange = func() { e.Configure(s.effective().DNS.Sinkhole) }
	for body, want := range map[string]string{
		`{"enabled":true,"lists":["nope"]}`:                            "unknown block list",
		`{"enabled":true,"custom":[{"name":"x","url":"http://a.b/"}]}`: "https://",
		`{"enabled":true,"targets":[{"target":"10.0.0.0/99"}]}`:        "MAC address",
		`{"enabled":true,"bogus":1}`:                                   "invalid JSON",
	} {
		if rr := call(t, s.handleSinkhole, "PUT", "/api/sinkhole", body); rr.Code != 400 || !strings.Contains(rr.Body.String(), want) {
			t.Errorf("%s: %d %s", body, rr.Code, rr.Body)
		}
	}
	if v, _ := s.store.GetSetting("dns_sinkhole"); v != "" {
		t.Fatal("a refused configuration was stored")
	}
	ok := `{"enabled":true,"lists":["Mine"],"custom":[{"name":"Mine","names":["0.0.0.0 ads.example\ntrack.example"]}],"allow":[],"deny":["bad.example"],"targets":[{"target":"192.0.2.9","enabled":false}],"host":false}`
	if rr := call(t, s.handleSinkhole, "PUT", "/api/sinkhole", ok); rr.Code != 200 {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	for q, want := range map[string]string{"name=www.ads.example": `"list":"Mine"`, "name=bad.example": `"blocked":true`, "name=ok.example": `"blocked":false`, "name=ads.example&client=192.0.2.9": `"on":false`} {
		if rr := call(t, s.handleSinkholeCheck, "GET", "/api/sinkhole/check?"+q, ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), want) {
			t.Errorf("%s: %d %s", q, rr.Code, rr.Body)
		}
	}
	if rr := call(t, s.handleSinkholeCheck, "GET", "/api/sinkhole/check?name=%3Cb%3E", ""); rr.Code != 400 {
		t.Errorf("bad name: %d", rr.Code)
	}
	if rr := call(t, s.handleSinkholePause, "POST", "/api/sinkhole/pause", `{"minutes":5}`); rr.Code != 200 || e.Paused().IsZero() {
		t.Errorf("pause: %d", rr.Code)
	}
	if rr := call(t, s.handleSinkholePause, "POST", "/api/sinkhole/pause", `{"minutes":-1}`); rr.Code != 400 {
		t.Errorf("negative pause: %d", rr.Code)
	}
	if rr := call(t, s.handleSinkholeStats, "GET", "/api/sinkhole/stats?client=192.0.2.9", ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"paused_until"`) {
		t.Errorf("stats: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleSinkholeRefresh, "GET", "/api/sinkhole/refresh", ""); rr.Code != 405 {
		t.Errorf("GET refresh: %d", rr.Code)
	}
}
