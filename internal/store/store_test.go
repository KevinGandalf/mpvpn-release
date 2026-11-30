package store

import (
	"path/filepath"
	"testing"

	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
)

func TestUplinkEncryptRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, err := mpvcrypto.RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	db.SetMasterKey(key)

	id, err := db.CreateUplink(&UplinkRow{
		Name: "wg-de", Weight: 10, Conf: "private_key=abc", LocalIP: "10.0.0.2", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.GetUplink(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Conf != "private_key=abc" {
		t.Fatalf("conf %q", got.Conf)
	}
	list, err := db.ListUplinks()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "wg-de" {
		t.Fatalf("%+v", list)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, _ = db.CreateUplink(&UplinkRow{Name: "wg-nl", Weight: 1, Conf: "x", LocalIP: "10.1.0.2", Enabled: true})
	_, _ = db.CreateRule(&RuleRow{Domain: "*.netflix.com", UplinkName: "wg-nl", Enabled: true})
	_ = db.SetSetting("strategy", "wrr")

	snap, err := db.ExportSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := SnapshotJSON(snap)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}

	db2, err := Open(filepath.Join(dir, "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := db2.ImportSnapshot(parsed); err != nil {
		t.Fatal(err)
	}
	ups, _ := db2.ListUplinks()
	if len(ups) != 1 || ups[0].Name != "wg-nl" {
		t.Fatalf("uplinks %+v", ups)
	}
	st, _ := db2.GetSetting("strategy")
	if st != "wrr" {
		t.Fatalf("strategy %q", st)
	}
}

func TestListOverridesRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "l.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.CreateList(&ListRow{Name: "streaming", UplinkName: "wg-nl", Domains: []string{"**.netflix.com", "**.youtube.com"},
		Overrides: map[string]string{"**.netflix.com": "wg-de"}})
	if err != nil {
		t.Fatal(err)
	}
	// an update that leaves overrides out must keep them
	if err := db.UpdateList(&ListRow{ID: id, Name: "streaming", UplinkName: "wg-nl", Enabled: true, Domains: []string{"**.netflix.com"}}); err != nil {
		t.Fatal(err)
	}
	ls, _ := db.ListLists()
	if len(ls) != 1 || ls[0].Overrides["**.netflix.com"] != "wg-de" || len(ls[0].Domains) != 1 {
		t.Fatalf("got %+v", ls)
	}
	cfgs, _ := db.AsListConfigs()
	if cfgs[0].Overrides["**.netflix.com"] != "wg-de" {
		t.Fatal("overrides not passed to the engine config")
	}
	// clearing: an explicit empty map removes them
	if err := db.UpdateList(&ListRow{ID: id, Name: "streaming", UplinkName: "wg-nl", Enabled: true, Overrides: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	ls, _ = db.ListLists()
	if len(ls[0].Overrides) != 0 {
		t.Fatalf("overrides not cleared: %v", ls[0].Overrides)
	}
}

func TestListTemplateServicesRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.CreateList(&ListRow{Name: "s", UplinkName: "wg-nl", Template: "streaming", Services: []string{"music/spotify"},
		Overrides: map[string]string{"streaming/netflix": "wg-de"}})
	if err != nil {
		t.Fatal(err)
	}
	// partial update keeps template + services
	if err := db.UpdateList(&ListRow{ID: id, Name: "s", UplinkName: "wg-se", Enabled: true, Domains: []string{"**.x.example"}}); err != nil {
		t.Fatal(err)
	}
	c, _ := db.AsListConfigs()
	if len(c) != 1 || c[0].Template != "streaming" || len(c[0].Services) != 1 || c[0].Overrides["streaming/netflix"] != "wg-de" || c[0].Uplink != "wg-se" {
		t.Fatalf("got %+v", c)
	}
	// "-" removes the template
	if err := db.UpdateList(&ListRow{ID: id, Name: "s", UplinkName: "wg-se", Enabled: true, Template: "-", Services: []string{"streaming/netflix"}}); err != nil {
		t.Fatal(err)
	}
	ls, _ := db.ListLists()
	if ls[0].Template != "" || len(ls[0].Services) != 1 || ls[0].Services[0] != "streaming/netflix" || len(ls[0].Domains) != 1 {
		t.Fatalf("got %+v", ls[0])
	}
}
