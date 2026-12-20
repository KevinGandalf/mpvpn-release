package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
)

func TestIPsecUplinkForm(t *testing.T) {
	s := testAdmin(t)
	s.OnConfigChange = func() {}

	// missing credentials -> 400, nothing stored
	if rr := call(t, s.handleIPsecUplink, "POST", "/api/uplinks/ipsec", `{"name":"ag","server":"169.150.209.168"}`); rr.Code != 400 {
		t.Fatalf("no credentials: %d %s", rr.Code, rr.Body)
	}
	// newline injection into a field is refused (the value is dropped -> invalid)
	if rr := call(t, s.handleIPsecUplink, "POST", "/api/uplinks/ipsec", `{"name":"ag","server":"1.2.3.4","username":"u","password":"p\nPSK = x"}`); rr.Code != 400 {
		t.Fatalf("newline in password: %d %s", rr.Code, rr.Body)
	}
	body, _ := json.Marshal(map[string]any{"name": "adguard-fra", "server": "169.150.209.168", "remote_id": "dtpt-de-fra-16.adguard.io", "username": "u1", "password": "pw1"})
	if rr := call(t, s.handleIPsecUplink, "POST", "/api/uplinks/ipsec", string(body)); rr.Code != 200 {
		t.Fatalf("create: %d %s", rr.Code, rr.Body)
	}
	ups, _ := s.store.ListUplinks()
	if len(ups) != 1 {
		t.Fatalf("%d uplinks", len(ups))
	}
	u, _ := s.store.GetUplink(ups[0].ID)
	c, err := ikev2conf.Parse(u.Conf)
	if err != nil || c.Server != "169.150.209.168:500" || c.RemoteID != "dtpt-de-fra-16.adguard.io" || c.Username != "u1" || c.Password != "pw1" || !c.SystemRoots {
		t.Fatalf("stored profile: %v %+v", err, c)
	}
	// listed as type ipsec, conf masked
	rr := call(t, s.handleUplinks, "GET", "/api/uplinks", "")
	if !strings.Contains(rr.Body.String(), `"type":"ipsec"`) || strings.Contains(rr.Body.String(), "pw1") {
		t.Fatalf("list: %s", rr.Body)
	}
	// edit form: password masked; saving the masked form keeps the password
	masked := maskConf(u.Conf)
	if strings.Contains(masked, "pw1") || !strings.Contains(masked, "Username = u1") {
		t.Fatalf("masked: %s", masked)
	}
	if got := unmaskConf(strings.Replace(masked, "Server = 169.150.209.168", "Server = 169.150.209.169", 1), u.Conf); !strings.Contains(got, "Password = pw1") || !strings.Contains(got, "169.150.209.169") {
		t.Fatalf("unmask: %s", got)
	}
	// a changed password is taken as typed
	if got := unmaskConf(strings.Replace(masked, keyMask, "newpw", 1), u.Conf); !strings.Contains(got, "Password = newpw") {
		t.Fatalf("new password: %s", got)
	}
}

func TestIPsecUplinkFormPQ(t *testing.T) {
	s := testAdmin(t)
	s.OnConfigChange = func() {}
	if rr := call(t, s.handleIPsecUplink, "POST", "/api/uplinks/ipsec", `{"name":"pq","server":"1.2.3.4","username":"u","password":"p","pq":"later"}`); rr.Code != 400 {
		t.Fatalf("bad pq mode: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleIPsecUplink, "POST", "/api/uplinks/ipsec", `{"name":"pq","server":"1.2.3.4","username":"u","password":"p","pq":"require","kem":"mlkem1024"}`); rr.Code != 200 {
		t.Fatalf("create: %d %s", rr.Code, rr.Body)
	}
	ups, _ := s.store.ListUplinks()
	u, _ := s.store.GetUplink(ups[0].ID)
	c, err := ikev2conf.Parse(u.Conf)
	if err != nil || c.PQMode() != "require" || c.PQKEM() != "mlkem1024" {
		t.Fatalf("stored profile: %v %q", err, u.Conf)
	}
}
