package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func roundTrip(t *testing.T, lock Lock, pass, ids string) *Contents {
	t.Helper()
	data, err := Create(Manifest{Version: "test", Host: "gw", Counts: Counts{Uplinks: 2}}, []byte(`{"uplinks":[]}`), map[string][]byte{"/etc/mpvpn/config.yaml": []byte("admin: {}\n")}, lock)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "uplinks") || strings.Contains(string(data), "admin:") {
		t.Fatal("backup is not encrypted")
	}
	c, err := Open(data, pass, ids)
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Snapshot) != `{"uplinks":[]}` || string(c.Files["config.yaml"]) != "admin: {}\n" || c.Manifest.Counts.Uplinks != 2 || c.Manifest.Format != Format {
		t.Fatalf("contents: %+v", c)
	}
	return c
}

func TestPassphrase(t *testing.T) {
	c := roundTrip(t, Lock{Passphrase: "correct horse battery"}, "correct horse battery", "")
	if c.Manifest.Lock != "passphrase" {
		t.Fatal(c.Manifest.Lock)
	}
	data, _ := Create(Manifest{}, []byte("{}"), nil, Lock{Passphrase: "correct horse battery"})
	if _, err := Open(data, "wrong passphrase!!", ""); err == nil || !strings.Contains(err.Error(), "wrong") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, err := Create(Manifest{}, nil, nil, Lock{Passphrase: "short"}); err == nil {
		t.Fatal("short passphrase accepted")
	}
	if _, err := Create(Manifest{}, nil, nil, Lock{}); err == nil {
		t.Fatal("unencrypted backup allowed")
	}
}

func TestPostQuantumKeys(t *testing.T) {
	id, rcpt, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rcpt, "age1pq1") || !strings.HasPrefix(id, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("%s / %.20s", rcpt, id)
	}
	c := roundTrip(t, Lock{Recipients: []string{"# my laptop\n" + rcpt}}, "", "# key\n"+id+"\n")
	if c.Manifest.Lock != "keys" {
		t.Fatal(c.Manifest.Lock)
	}
	_, other, _ := NewKeyPair()
	data, _ := Create(Manifest{}, []byte("{}"), nil, Lock{Recipients: []string{other}})
	if _, err := Open(data, "", id); err == nil {
		t.Fatal("opened with a foreign key")
	}
}

func TestSSHKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, Lock{Recipients: []string{string(ssh.MarshalAuthorizedKey(sp))}}, "", string(pem.EncodeToMemory(blk)))
}

func TestRejectsBadRecipients(t *testing.T) {
	if _, _, err := ParseRecipients([]string{"age1notakey"}); err == nil {
		t.Fatal("bad key accepted")
	}
	if _, err := Open([]byte("garbage"), "some passphrase", ""); err == nil {
		t.Fatal("garbage opened")
	}
}

func TestScheduler(t *testing.T) {
	dir := t.TempDir()
	_, rcpt, _ := NewKeyPair()
	now := time.Date(2026, 11, 4, 10, 0, 0, 0, time.Local)
	s := NewScheduler(dir, func(l Lock, c string) ([]byte, error) {
		return Create(Manifest{Comment: c}, []byte("{}"), nil, l)
	})
	s.now = func() time.Time { return now }
	a := Auto{Enabled: true, Hour: 3, Keep: 2, Recipients: []string{rcpt}}
	if err := a.Normalise(); err != nil {
		t.Fatal(err)
	}
	s.Set(a)
	if n := s.next(a, nil); !n.Equal(now) {
		t.Fatalf("first backup should be due now, got %v", n)
	}
	for i := 0; i < 3; i++ {
		if _, err := s.RunNow("test"); err != nil {
			t.Fatal(err)
		}
		now = now.Add(24 * time.Hour)
	}
	files := s.List()
	if len(files) != 2 {
		t.Fatalf("keep=2: %+v", files)
	}
	now = files[0].Created.Add(2 * time.Hour)
	want := time.Date(now.Year(), now.Month(), now.Day()+1, 3, 0, 0, 0, time.Local)
	if n := s.next(a, files); !n.Equal(want) {
		t.Fatalf("next: %v want %v", n, want)
	}
	os.WriteFile(filepath.Join(dir, "other.txt"), []byte("x"), 0o600)
	if len(s.List()) != 2 || ValidName("../etc/passwd") || !ValidName(files[0].Name) {
		t.Fatal("name filter")
	}
	if err := (&Auto{Enabled: true}).Normalise(); err == nil {
		t.Fatal("automatic backups without a key accepted")
	}
}
