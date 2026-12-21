package main

import (
	"path/filepath"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/providers"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// TestMullvadAPISwitchApplied: the stored setting mullvad_api (web UI or
// -set) switches the provider assistant's Mullvad API use; applyStoredSettings
// runs at start, on every change in the web UI and on SIGHUP after -set.
func TestMullvadAPISwitchApplied(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t.Cleanup(func() { providers.SetMullvadAPI(true) })
	var cfg config.Config
	applyStoredSettings(db, &cfg)
	if !providers.MullvadAPIAllowed() || providers.UnavailableReason("mullvad") != "" {
		t.Fatal("default: Mullvad API should be on")
	}
	if err := db.SetSetting("mullvad_api", "no"); err != nil {
		t.Fatal(err)
	}
	cfg = config.Config{}
	applyStoredSettings(db, &cfg)
	if providers.MullvadAPIAllowed() || providers.UnavailableReason("mullvad") == "" {
		t.Fatal("mullvad_api=no did not switch the API off")
	}
	if err := db.SetSetting("mullvad_api", "yes"); err != nil {
		t.Fatal(err)
	}
	cfg = config.Config{}
	applyStoredSettings(db, &cfg)
	if !providers.MullvadAPIAllowed() {
		t.Fatal("mullvad_api=yes did not switch the API on again")
	}
}
