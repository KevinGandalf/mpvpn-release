package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/providers"
	"github.com/KevinGandalf/mpvpn-win/internal/providertest"
)

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 100 {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(what)
}

func TestMullvadAccount(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	srv := providertest.Start(t)
	a, dir := newApp(t, &fakeNet{})
	ctx := t.Context()
	if _, err := a.ProviderLogin(ctx, "mullvad", map[string]string{"account": "1111111111111111"}); err == nil || !strings.Contains(err.Error(), "lehnt den Zugang ab") {
		t.Fatalf("wrong account: %v", err)
	}
	if c, err := a.ProviderLogin(ctx, "mullvad", map[string]string{"account": "1234 5678 9012 3456"}); err != nil || c != nil {
		t.Fatal(c, err)
	}
	if l, err := a.ProviderLocations(ctx, "mullvad"); err != nil || len(l) != 2 || len(l[0].Cities) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	made, err := a.ProviderAdd(ctx, "mullvad", providers.CreateRequest{Country: "DE", City: "fra", Count: 2})
	if err != nil || len(made) != 2 || made[0].Error+made[1].Error != "" {
		t.Fatalf("%+v %v", made, err)
	}
	if srv.Devices() != 1 {
		t.Errorf("%d devices registered for one account", srv.Devices())
	}
	s := a.Status()
	if len(s.Tunnels) != 2 || s.Tunnels[0].Provider != "Mullvad" || s.Tunnels[0].Place != "Frankfurt" || s.Tunnels[0].Name != "mullvad-de-fra-wg-002" {
		t.Fatalf("%+v", s.Tunnels)
	}
	// nothing secret on the page
	c := a.config()
	shown, _ := json.Marshal([]any{s, a.Providers()})
	for k, v := range c.Providers {
		if k != managedKey && strings.Contains(string(shown), v) {
			t.Errorf("%s is shown", k)
		}
	}
	// a restart keeps the login
	b, err := New(dir, a.startNet, &fakeLock{})
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(b.Providers(), func(p Provider) bool { return p.ID == "mullvad" }); !b.Providers()[i].Account {
		t.Error("login lost")
	}
	providers.Dial = a.dialProvider

	name := s.Tunnels[0].Name
	if err := a.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := a.Add(name, conf); err != nil {
		t.Fatal(err)
	}
	if m := managed(a.config()); len(m) != 1 || m[0].Uplink == name {
		t.Errorf("a file under an old name is still managed: %+v", m)
	}
	a.ProviderLogout("mullvad")
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(raw), providertest.MullvadAccount) || len(a.Status().Tunnels) != 2 {
		t.Error("logout")
	}
}

// IVPN asks for a second factor, and its key is replaced while connected.
func TestIVPNAccount(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	srv := providertest.Start(t)
	a, _ := newApp(t, &fakeNet{})
	ctx := t.Context()
	in := map[string]string{"account": providertest.IVPNAccount}
	if c, err := a.ProviderLogin(ctx, "ivpn", in); err != nil || c == nil || c.Kind != "2fa" || c.Invalid {
		t.Fatal(c, err)
	}
	in["otp"] = "000000"
	if c, _ := a.ProviderLogin(ctx, "ivpn", in); c == nil || !c.Invalid {
		t.Fatal(c)
	}
	in["otp"] = providertest.OTP
	if c, err := a.ProviderLogin(ctx, "ivpn", in); err != nil || c != nil {
		t.Fatal(c, err)
	}
	if _, err := a.ProviderAdd(ctx, "ivpn", providers.CreateRequest{Country: "CH", Count: 2}); err != nil {
		t.Fatal(err)
	}
	st := a.Status().Tunnels
	if len(st) != 2 || !st[0].PQ || st[0].Name != "ivpn-ch2" {
		t.Fatalf("%+v", st)
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	r := a.running()
	old, before := r.ups.Get("ivpn-ch2"), a.config().Tunnels[0].Conf
	// make it due
	a.op.Lock()
	a.change(func(c *Config) error {
		ms := managed(*c)
		for i := range ms {
			ms[i].LastRefresh, ms[i].LastAttempt = time.Now().Add(-200*time.Hour), time.Time{}
		}
		setManaged(c, ms)
		return nil
	})
	a.op.Unlock()
	a.accounts.Renew(ctx)
	a.accounts.Renew(ctx)
	if srv.Changes() != 1 {
		t.Errorf("%d key changes", srv.Changes())
	}
	if a.config().Tunnels[0].Conf == before {
		t.Error("profile unchanged")
	}
	eventually(t, "tunnel not started again with the new key", func() bool {
		u := r.ups.Get("ivpn-ch2")
		return u != nil && u != old && r.ups.Len() == 2
	})
	done := make(chan error)
	go func() { a.accounts.Renew(ctx); done <- a.Disconnect() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("disconnect hangs")
	}
}

func TestProviderWhileLocked(t *testing.T) {
	providertest.Start(t)
	a, _ := newApp(t, &fakeNet{})
	if err := a.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ProviderLogin(t.Context(), "mullvad", map[string]string{"account": providertest.MullvadAccount}); err == nil || err.Error() != errLocked.Error() {
		t.Fatal(err)
	}
}

func TestProvidersWithoutIPsec(t *testing.T) {
	a, _ := newApp(t, &fakeNet{})
	if _, err := a.ProviderLogin(t.Context(), "surfshark", map[string]string{"username": "u", "password": "p"}); err != nil {
		t.Fatal(err)
	}
	ps := a.Providers()
	if len(ps) != 7 {
		t.Errorf("%d providers", len(ps))
	}
	for _, p := range ps {
		if slices.Contains(p.Protocols, providers.ProtoIPsec) || slices.ContainsFunc(p.Fields, func(f providers.Field) bool { return f.Key == "ikev2_ca" }) {
			t.Errorf("%s offers IPsec", p.ID)
		}
		if p.ID == "surfshark" && !slices.Equal(p.Protocols, []string{providers.ProtoOpenVPNUDP, providers.ProtoOpenVPNTCP}) {
			t.Errorf("surfshark without a WireGuard key offers %v", p.Protocols)
		}
	}
}

func TestGerman(t *testing.T) {
	for in, want := range map[string]string{
		"Private Internet Access: password missing":                                "Private Internet Access: Bitte zuerst den Zugang eintragen",
		"Mullvad has no WireGuard servers in DE xyz":                               "Mullvad hat dort keinen passenden Server",
		"api.nordvpn.com: HTTP 503":                                                "api.nordvpn.com antwortet mit Fehler 503. Versuche es später noch einmal.",
		"Mehr als 20 Tunnel gehen nicht":                                           "Mehr als 20 Tunnel gehen nicht",
		"IVPN: account suspended":                                                  "Der Anbieter meldet: IVPN: account suspended",
		"IVPN: server ch1.gw.ivpn.net is not offered any more":                     "IVPN bietet den Server ch1.gw.ivpn.net nicht mehr an",
		"PIA addKey on x: the provider rejected the login – check the credentials": "Der Anbieter lehnt den Zugang ab. Stimmen die Angaben, und läuft das Abo noch?",
	} {
		if got := german(in); got != want {
			t.Errorf("%q → %q", in, got)
		}
	}
	if got := german(`Get "https://api.mullvad.net/": dial tcp: lookup api.mullvad.net: no such host`); !strings.HasPrefix(got, "Der Anbieter ist gerade nicht erreichbar.") {
		t.Error(got)
	}
}
