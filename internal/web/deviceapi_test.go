package web

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/clients"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

type fakeNet struct{ tr *clients.Tracker }

func (f fakeNet) Tracker() *clients.Tracker          { return f.tr }
func (f fakeNet) VLANStatus() map[int]map[string]any { return nil }
func (f fakeNet) VLANLeases(int) []dhcp.Lease        { return nil }

func TestDeviceUplinkAPI(t *testing.T) {
	s := testAdmin(t)
	changes := 0
	s.OnConfigChange = func() { changes++ }
	if _, err := s.store.CreateUplink(&store.UplinkRow{Name: "wg-de", Weight: 100, Conf: wgConf, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateUplink(&store.UplinkRow{Name: "wg-nl", Weight: 100, Conf: wgConf, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"192.168.1.0/24","uplink":"wg-de"}`); rr.Code != 400 {
		t.Fatalf("network: %d", rr.Code)
	}
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"192.168.1.20","uplink":"nope"}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "unknown uplink") {
		t.Fatalf("unknown: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"192.168.1.20","uplink":"wg-de"}`); rr.Code != 200 || !strings.Contains(rr.Body.String(), "created") || changes != 1 {
		t.Fatalf("create: %d %s %d", rr.Code, rr.Body, changes)
	}
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"192.168.1.20","uplink":"wg-de"}`); !strings.Contains(rr.Body.String(), "unchanged") || changes != 1 {
		t.Fatalf("unchanged: %s %d", rr.Body, changes)
	}
	// a device in a VLAN with its own uplinks: only those
	vlan.Set(vlan.NewPolicy([]config.VLANConfig{{ID: 10, Parent: "lo", Address: "10.10.0.1/24", Uplinks: []string{"wg-nl"}}}, func() string { return "lo" }))
	defer vlan.Set(nil)
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"10.10.0.23","uplink":"wg-de"}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "VLAN 10") {
		t.Fatalf("vlan pool: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"10.10.0.23","uplink":"wg-nl"}`); rr.Code != 200 {
		t.Fatalf("vlan ok: %d %s", rr.Code, rr.Body)
	}

	nets := []clients.Network{{Name: "LAN", Iface: "eth0", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Self: netip.MustParseAddr("192.168.1.2")}}
	s.network = fakeNet{tr: clients.New(func() []clients.Network { return nets }, func() []clients.Lease { return nil })}
	rr := call(t, s.handleNetwork, "GET", "/api/network", "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"192.168.1.20":"wg-de"`) || !strings.Contains(rr.Body.String(), `"uplinks":["direct","wg-de","wg-nl"]`) {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleDeviceUplink, "PUT", "/x", `{"ip":"192.168.1.20","uplink":""}`); !strings.Contains(rr.Body.String(), "deleted") {
		t.Fatalf("delete: %s", rr.Body)
	}

	// known devices
	if rr := call(t, s.handleNetworkKnown, "POST", "/x", `{"mac":"nope","known":true}`); rr.Code != 400 {
		t.Fatalf("bad mac: %d", rr.Code)
	}
	if rr := call(t, s.handleNetworkKnown, "POST", "/x", `{"mac":"F0:D5:BF:00:00:01","known":true}`); rr.Code != 200 {
		t.Fatalf("known: %d %s", rr.Code, rr.Body)
	}
	if v, _ := s.store.GetSetting("clients_known"); v != "f0:d5:bf:00:00:01" {
		t.Fatalf("stored %q", v)
	}
	call(t, s.handleNetworkKnown, "POST", "/x", `{"mac":"f0:d5:bf:00:00:01","known":false}`)
	if v, _ := s.store.GetSetting("clients_known"); v != "-" {
		t.Fatalf("emptied %q", v)
	}
	// notify switch and URL through the Netzwerk settings
	if rr := call(t, s.handleNetworkSettings, "PUT", "/x", `{"clients_notify":"yes","clients_notify_url":"ftp://x"}`); rr.Code != 400 {
		t.Fatalf("bad url: %d", rr.Code)
	}
	if rr := call(t, s.handleNetworkSettings, "PUT", "/x", `{"clients_notify":"yes","clients_notify_url":"https://ntfy.sh/t"}`); rr.Code != 200 {
		t.Fatalf("notify: %d %s", rr.Code, rr.Body)
	}
	c := s.effective()
	if !c.Clients.NotifyOn(false) || c.Clients.NotifyURL != "https://ntfy.sh/t" || len(c.Clients.Known) != 0 {
		t.Fatalf("effective: %+v", c.Clients)
	}
}
