package web

import (
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/tgproxy"
)

type fakeTelegram struct{}

func (fakeTelegram) Status() map[string]any {
	return map[string]any{"web_problem": "", "web_access": []tgproxy.AccessStatus{{Name: "Anna", Seen: 1234567, Up: 7654321}}}
}

func TestTelegramAPI(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleTelegram, "GET", "/api/telegram", ""); rr.Code != 503 {
		t.Fatal(rr.Code)
	}
	s.telegram, s.rw = fakeTelegram{}, mgmtwg.NewOn(mgmtwg.RWInterface)
	applied := 0
	s.OnConfigChange = func() { applied++ }
	for _, bad := range []string{`{"tg_mode":"lan"}`, `{"admin_listen":":1"}`, `{"tg_vpn_uplinks":"direct"}`, `{"tg_mode":"vpn","tg_port":"70000"}`, `{"tg_mode":"both","tg_lan":"maybe"}`} {
		if rr := call(t, s.handleTelegram, "PUT", "/api/telegram", bad); rr.Code != 400 {
			t.Errorf("%s: %d", bad, rr.Code)
		}
	}
	if v, _ := s.store.GetSetting("tg_mode"); v != "" || applied != 0 {
		t.Error("a refused change was stored")
	}
	_ = s.store.SetSetting("proxy", "yes")
	if rr := call(t, s.handleTelegram, "PUT", "/api/telegram", `{"tg_mode":"vpn","tg_port":"3128"}`); rr.Code != 400 {
		t.Error("port of the web proxy accepted:", rr.Code)
	}
	if rr := call(t, s.handleTelegramAccess, "POST", "/api/telegram/access", `{"name":"Anna"}`); rr.Code != 409 || !strings.Contains(rr.Body.String(), ": rw") {
		t.Error("access without the camouflage:", rr.Code, rr.Body)
	}
	for k, v := range map[string]string{"rw_wg": "yes", "rw_h3": "yes", "rw_h3_domain": "vpn.example.org"} {
		_ = s.store.SetSetting(k, v)
	}
	if rr := call(t, s.handleTelegram, "PUT", "/api/telegram", `{"tg_mode":"both"}`); rr.Code != 200 || applied != 1 {
		t.Fatal(rr.Code, rr.Body)
	}
	rr := call(t, s.handleTelegramAccess, "POST", "/api/telegram/access", `{"name":"Anna","days":30}`)
	l, _ := tgproxy.Entries(s.store)
	path, _ := tgproxy.Path(s.store)
	if rr.Code != 200 || len(l) != 1 || l[0].Expires.IsZero() {
		t.Fatal(rr.Code, rr.Body, l)
	}
	link := strings.ReplaceAll(tgproxy.WebLink("vpn.example.org", path, l[0].Key), "&", `\u0026`)
	if !strings.Contains(rr.Body.String(), link) || !strings.Contains(rr.Body.String(), "data:image/png;base64,") {
		t.Error("link:", rr.Body)
	}
	for _, bad := range []string{`{"name":"anna"}`, `{"name":"<b>"}`, `{"name":"x","days":-1}`} {
		if rr := call(t, s.handleTelegramAccess, "POST", "/api/telegram/access", bad); rr.Code != 400 {
			t.Errorf("%s: %d", bad, rr.Code)
		}
	}
	// the key and the secret path are never shown again
	rr = call(t, s.handleTelegram, "GET", "/api/telegram", "")
	secret := strings.TrimPrefix(link[strings.Index(link, "secret="):], "secret=")
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, `"Anna"`) || !strings.Contains(b, "7654321") || strings.Contains(b, secret) || strings.Contains(b, path) {
		t.Error(b)
	}
	_ = s.store.SetSetting("no_log", "yes")
	if b := call(t, s.handleTelegram, "GET", "/api/telegram", "").Body.String(); strings.Contains(b, "7654321") || strings.Contains(b, "1234567") {
		t.Error("no-log:", b)
	}
	if rr := call(t, s.handleTelegramAccess, "DELETE", "/api/telegram/access?name=Ben", ""); rr.Code != 404 {
		t.Error(rr.Code)
	}
	if rr := call(t, s.handleTelegramAccess, "DELETE", "/api/telegram/access?name=Anna", ""); rr.Code != 200 {
		t.Error(rr.Code)
	}
	// profile for a device that only uses the proxy
	rr = call(t, s.handleTelegramDevice, "POST", "/api/telegram/device", `{"name":"iPhone"}`)
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, `AllowedIPs = 10.255.78.1/32\n`) || strings.Contains(b, "DNS =") || strings.Contains(b, "0.0.0.0/0") {
		t.Error(rr.Code, b)
	}
}
