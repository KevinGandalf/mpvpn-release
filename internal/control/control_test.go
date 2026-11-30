package control

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

func wgConf(t *testing.T) string {
	t.Helper()
	var priv, peer [32]byte
	_, _ = rand.Read(priv[:])
	_, _ = rand.Read(peer[:])
	pub, err := curve25519.X25519(peer[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:9\nallowed_ip=0.0.0.0/0",
		base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub))
}

func setup(t *testing.T) (*Controller, *store.Store, *uplink.WGUplink, *store.UplinkRow) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	conf := wgConf(t)
	health := config.HealthConfig{Probe: "127.0.0.1:9", Interval: time.Hour, Timeout: 10 * time.Millisecond, FailThreshold: 3}
	set := uplink.NewSet(nil)
	c := New(set, nil, health, 1420)

	// As main does: start the config-file uplink (MTU unset) and remember it.
	yaml := config.UplinkConfig{Name: "wg-a", Weight: 100, Conf: conf, LocalIP: netip.MustParseAddr("10.10.0.2")}
	wg, err := uplink.NewWGUplink(yaml.Name, yaml.Conf, yaml.LocalIP, 1420, yaml.Weight, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Close() })
	set.Replace([]uplink.Uplink{wg})
	c.RememberYAML([]config.UplinkConfig{yaml})

	row := &store.UplinkRow{Name: "wg-a", Weight: 100, Conf: conf, LocalIP: "10.10.0.2", MTU: 0, Enabled: true}
	id, err := db.CreateUplink(row)
	if err != nil {
		t.Fatal(err)
	}
	row.ID = id
	return c, db, wg, row
}

// The DB copy of a config-file uplink must not trigger a rebuild at startup.
func TestSyncKeepsUnchangedUplinkFromConfig(t *testing.T) {
	c, db, wg, _ := setup(t)
	if err := c.SyncUplinks(db); err != nil {
		t.Fatal(err)
	}
	if got := c.Set.Snapshot(); len(got) != 1 || got[0] != uplink.Uplink(wg) {
		t.Fatal("unchanged uplink was rebuilt on first sync")
	}
}

func TestSyncAppliesWeightWithoutRebuild(t *testing.T) {
	c, db, wg, row := setup(t)
	row.Weight = 7
	if err := db.UpdateUplink(row); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncUplinks(db); err != nil {
		t.Fatal(err)
	}
	got := c.Set.Snapshot()
	if len(got) != 1 || got[0] != uplink.Uplink(wg) || got[0].Weight() != 7 {
		t.Fatalf("weight change: rebuilt=%v weight=%d", got[0] != uplink.Uplink(wg), got[0].Weight())
	}
}

// A broken edit must leave the working tunnel in place and report the error.
func TestSyncKeepsOldUplinkWhenNewConfigFails(t *testing.T) {
	c, db, wg, row := setup(t)
	row.Conf = "private_key=YOUR_PRIVATE_KEY_HERE\npublic_key=PEER_PUBLIC_KEY"
	if err := db.UpdateUplink(row); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncUplinks(db); err == nil {
		t.Fatal("expected an error for the invalid conf")
	}
	got := c.Set.Snapshot()
	if len(got) != 1 || got[0] != uplink.Uplink(wg) {
		t.Fatal("previous working uplink was dropped or replaced")
	}
}

// Overlapping admin changes used to crash the process (concurrent map
// writes) and start a tunnel twice. Run with -race.
func TestSyncUplinksConcurrent(t *testing.T) {
	c, db, _, row := setup(t)
	row.Conf = wgConf(t) // force a rebuild on the next sync
	if err := db.UpdateUplink(row); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { done <- c.SyncUplinks(db) }()
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	got := c.Set.Snapshot()
	if len(got) != 1 {
		t.Fatalf("want exactly one uplink after concurrent syncs, got %d", len(got))
	}
	t.Cleanup(func() { got[0].Close() })
}

// Lockdown (panic) waits for a sync that is building tunnels right now, closes
// everything and no sync or start may build a tunnel afterwards.
func TestLockdownStopsAllStarts(t *testing.T) {
	c, db, _, row := setup(t)
	row.Conf = wgConf(t) // the next sync rebuilds a tunnel
	if err := db.UpdateUplink(row); err != nil {
		t.Fatal(err)
	}
	go func() { _ = c.SyncUplinks(db) }() // races with the lockdown
	c.Lockdown()
	if n := c.Set.Len(); n != 0 {
		t.Fatalf("after lockdown %d uplinks remain", n)
	}
	row.Conf = wgConf(t)
	_ = db.UpdateUplink(row)
	if err := c.SyncUplinks(db); err != nil {
		t.Fatal(err)
	}
	if err := c.StartMissing([]config.UplinkConfig{{Name: "wg-b", Weight: 1, Conf: wgConf(t), LocalIP: netip.MustParseAddr("10.20.0.2")}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := c.Set.Len(); n != 0 {
		t.Fatalf("a tunnel was started after the lockdown (%d)", n)
	}
}
