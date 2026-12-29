package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/core/sinkhole"
)

func TestBlockerSettings(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{}
	a, dir := newApp(t, f)
	if s := a.Blocker(); s.Enabled || len(s.Lists) != 1 || s.Lists[0] != sinkhole.DefaultList {
		t.Fatalf("by default: %+v", s)
	}
	on, deny, bad := true, "ads.example\n0.0.0.0 track.example", "ok.example\nnot a/name"
	lists := []string{"https://example.com/liste.txt"}
	if err := a.SetBlocker(BlockerEdit{Enabled: &on, Deny: &deny, Lists: &lists}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetBlocker(BlockerEdit{Allow: &bad}); err == nil || !strings.Contains(err.Error(), "not a/name") {
		t.Error("bad name:", err)
	}
	if err := a.SetBlocker(BlockerEdit{Lists: &[]string{"http://example.com/x"}}); err == nil {
		t.Error("list without TLS accepted")
	}
	if err := a.AllowName("ads.example"); err != nil {
		t.Fatal(err)
	}
	// a restart finds everything again
	b, err := New(dir, nil, &fakeLock{})
	if err != nil {
		t.Fatal(err)
	}
	s := b.Blocker()
	if !s.Enabled || strings.Join(s.Deny, " ") != "track.example" || strings.Join(s.Allow, " ") != "ads.example" || s.Lists[0] != lists[0] {
		t.Fatalf("%+v", s)
	}
	// lists come through a tunnel or not at all
	if _, err := a.dialTunnel(context.Background(), "tcp", "example.com:443"); !errors.Is(err, sinkhole.ErrNoUplink) {
		t.Error("not connected:", err)
	}
	a.Add("eins", conf)
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.dialTunnel(context.Background(), "tcp", "example.com:443"); !errors.Is(err, sinkhole.ErrNoUplink) {
		t.Error("no tunnel answers:", err)
	}
	if err := a.RefreshBlocker(); err != nil {
		t.Error(err)
	}
	if err := a.Disconnect(); err != nil { // also ends the downloads
		t.Fatal(err)
	}
}
