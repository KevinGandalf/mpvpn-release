package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

func TestWipeTargetsAreSafe(t *testing.T) {
	t.Setenv("MPVPN_STATE_DIR", "/etc/mpvpn")
	var c config.Config
	got := wipeTargets("config.yaml", &c) // relative path, no DB path
	for _, p := range got {
		if !filepath.IsAbs(p) || p == "/" || p == "." {
			t.Fatalf("unsafe target %q in %v", p, got)
		}
	}
	for _, bad := range []string{"", ".", "/", "/etc", "/var/lib", "/usr/local/bin", "relative/x"} {
		if safeWipeTarget(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	c.Admin.DBPath = "/var/lib/mpvpn/mpvpn.db"
	got = wipeTargets("/etc/mpvpn/config.yaml", &c)
	want := map[string]bool{"/etc/mpvpn/config.yaml": true, "/etc/mpvpn/config.vault": true, "/var/lib/mpvpn/mpvpn.db": true, "/var/lib/mpvpn": true, "/etc/mpvpn": true, "/var/log/mpvpn.log": true}
	for p := range want {
		found := false
		for _, g := range got {
			found = found || g == p
		}
		if !found {
			t.Errorf("missing %s in %v", p, got)
		}
	}
}

func TestShredPath(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "state")
	_ = os.MkdirAll(filepath.Join(sub, "backups"), 0o700)
	secret := []byte("PrivateKey = very-secret")
	files := []string{filepath.Join(sub, "config.vault"), filepath.Join(sub, "backups", "b.age"), filepath.Join(dir, "single.db")}
	for _, f := range files {
		_ = os.WriteFile(f, secret, 0o600)
	}
	// keep a hard link to see that the data blocks were overwritten
	link := filepath.Join(dir, "witness")
	if err := os.Link(files[0], link); err != nil {
		t.Fatal(err)
	}
	shredPath(sub)
	shredPath(files[2])
	for _, f := range append(files, sub) {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("%s still there", f)
		}
	}
	if b, _ := os.ReadFile(link); string(b) == string(secret) {
		t.Fatal("content not overwritten before deletion")
	}
}
