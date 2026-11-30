package web

import (
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/rotation"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

type storeRotBE struct{ db *store.Store }

func (b storeRotBE) Uplinks() ([]rotation.Uplink, error) {
	rows, err := b.db.ListUplinks()
	if err != nil {
		return nil, err
	}
	var out []rotation.Uplink
	for _, r := range rows {
		u, _ := b.db.GetUplink(r.ID)
		out = append(out, rotation.Uplink{Name: u.Name, Enabled: u.Enabled, Conf: u.Conf})
	}
	return out, nil
}
func (b storeRotBE) Update(name string, en bool, conf string) error {
	rows, _ := b.db.ListUplinks()
	for _, r := range rows {
		if r.Name == name {
			u, _ := b.db.GetUplink(r.ID)
			u.Enabled, u.Conf = en, conf
			return b.db.UpdateUplink(u)
		}
	}
	return nil
}
func (storeRotBE) Apply() {}

func TestRotationAPI(t *testing.T) {
	s := testAdmin(t)
	a, _ := s.store.CreateUplink(&store.UplinkRow{Name: "a", Weight: 100, Conf: wgConf, Enabled: true})
	_, _ = s.store.CreateUplink(&store.UplinkRow{Name: "b", Weight: 100, Conf: wgConf, Enabled: false})
	s.rotator = rotation.New(storeRotBE{s.store})
	s.rotator.Configure(rotation.Config{Enabled: true, Active: 1, Order: "sequential", Endpoints: true})

	pk1, pk2 := strings.Repeat("A", 43)+"=", strings.Repeat("B", 43)+"="
	if rr := call(t, s.handleRotationPeers, "PUT", "/api/rotation/peers", `{"id":`+itoa(a)+`,"peers":"nonsense"}`); rr.Code != 400 {
		t.Fatalf("bad line: %d %s", rr.Code, rr.Body)
	}
	body := `{"id":` + itoa(a) + `,"peers":"` + pk1 + `, 1.2.3.4:51820\n# comment\n` + pk2 + `, 5.6.7.8:51820\n"}`
	if rr := call(t, s.handleRotationPeers, "PUT", "/api/rotation/peers", body); rr.Code != 200 {
		t.Fatalf("peers: %d %s", rr.Code, rr.Body)
	}
	rr := call(t, s.handleRotation, "GET", "/api/rotation", "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "5.6.7.8:51820") {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleRotationNow, "POST", "/api/rotation/now", ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"active":["b"]`) {
		t.Fatalf("now: %d %s", rr.Code, rr.Body)
	}
	ua, _ := s.store.GetUplink(a)
	if ua.Enabled {
		t.Fatal("a still on after rotation")
	}
}

// Community (no licence): every rotation call is refused. (A Pro licence
// with the web UI includes rotation, also for licences issued before it.)
