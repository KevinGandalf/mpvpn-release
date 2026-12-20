package store

import (
	"path/filepath"
	"testing"
)

func TestDeviceRules(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// an ordinary rule with a source and a destination is no device rule
	if _, err := db.CreateRule(&RuleRow{SrcIP: "192.168.1.20", Domain: "bank.de", UplinkName: "direct", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetDeviceRule("192.168.1.0/24", "wg-de"); err == nil {
		t.Fatal("a network is no device")
	}
	if a, err := db.SetDeviceRule("192.168.1.20", "wg-de"); err != nil || a != "created" {
		t.Fatal(a, err)
	}
	if a, _ := db.SetDeviceRule("192.168.1.20/32", "wg-de"); a != "unchanged" {
		t.Fatal(a)
	}
	if a, _ := db.SetDeviceRule("192.168.1.20", "wg-nl"); a != "updated" {
		t.Fatal(a)
	}
	m, _ := db.DeviceRules()
	if len(m) != 1 || m["192.168.1.20"] != "wg-nl" {
		t.Fatalf("%v", m)
	}
	rules, _ := db.ListRules()
	if len(rules) != 2 || rules[1].Priority != DeviceRulePriority || rules[1].SrcIP != "192.168.1.20/32" {
		t.Fatalf("%+v", rules)
	}
	if a, _ := db.SetDeviceRule("192.168.1.20", ""); a != "deleted" {
		t.Fatal(a)
	}
	if rules, _ := db.ListRules(); len(rules) != 1 || rules[0].Domain != "bank.de" {
		t.Fatalf("the other rule must stay: %+v", rules)
	}
}
