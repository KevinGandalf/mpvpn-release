package app

import (
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/split"
)

func TestSplitSettings(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	a, dir := newApp(t, &fakeNet{})
	a.Add("eins", conf)
	if err := a.SetSplit([]split.Rule{{Name: "Bank", Services: []string{"banking"}}}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSplit([]split.Rule{{Name: "leer"}}); err == nil {
		t.Error("empty rule accepted")
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	way := func(name string) split.Decision { return a.running().eng.Split.Load().Name(name) }
	if !way("www.sparkasse.de").Direct || way("example.com").Matched {
		t.Error("rules not in force after connecting")
	}
	// changes reach the running engine
	if err := a.SetSplit([]split.Rule{{Name: "x", Domains: []string{"example.com"}, Tunnel: "eins"}}); err != nil {
		t.Fatal(err)
	}
	if way("www.sparkasse.de").Matched || way("example.com").Tunnel != "eins" {
		t.Error("old rules still in force")
	}
	if s := a.Status(); s.Split != 1 {
		t.Errorf("%d rules", s.Split)
	}
	// a restart finds them again
	b, err := New(dir, nil, &fakeLock{})
	if err != nil {
		t.Fatal(err)
	}
	if s := b.Split(); len(s.Rules) != 1 || s.Rules[0].Tunnel != "eins" || len(s.Templates) == 0 {
		t.Fatalf("%+v", s.Rules)
	}
}
