package app

import (
	"context"
	"testing"
)

// During an update nothing opens the PC up, and the new version goes on.
func TestSuspend(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{}
	a, dir := newApp(t, f)
	a.Add("eins", conf)
	if a.CheckUpdates() {
		t.Error("looks for updates past the tunnels")
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if !a.CheckUpdates() {
		t.Error("does not look for updates while connected")
	}
	if _, err := a.Dial(context.Background(), "tcp", "127.0.0.1:1"); err == nil {
		t.Error("went past the tunnels while connected")
	}
	a.Suspend()
	if !f.lock.on || a.running() != nil {
		t.Fatal("open during the update")
	}
	if _, err := a.Dial(context.Background(), "tcp", "127.0.0.1:1"); err == nil || err.Error() != "das Internet ist gesperrt" {
		t.Error("connects while locked:", err)
	}
	b, err := New(dir, nil, f.lock)
	if err != nil {
		t.Fatal(err)
	}
	if !b.config().Connected {
		t.Error("the new version does not connect again")
	}
	// without kill switch the PC is open meanwhile
	a.SetKillSwitch(false)
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if a.Suspend(); f.lock.on {
		t.Error("locked without kill switch")
	}
}
