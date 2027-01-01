package auth

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

func TestLoginAndSessionPersist(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	m := New(db)
	if m.HasPassword() {
		t.Fatal("expected no password")
	}
	if err := m.SetPassword("secret123"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("wrong-password"); err == nil {
		t.Fatal("expected fail")
	}
	tok, err := m.Login("secret123")
	if err != nil {
		t.Fatal(err)
	}
	if !m.ValidateSession(tok) {
		t.Fatal("session should be valid")
	}

	m2 := New(db)
	if !m2.ValidateSession(tok) {
		t.Fatal("session should survive restart via sqlite")
	}
	m2.Logout(tok)
	if m2.ValidateSession(tok) {
		t.Fatal("logged out")
	}
}

func TestShortPasswordRejected(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := New(db)
	if err := m.SetPassword("short"); err == nil {
		t.Fatal("expected error")
	}
}

func newMgr(t *testing.T) *Manager {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	m := New(db)
	if err := m.SetPassword("secret123"); err != nil {
		t.Fatal(err)
	}
	return m
}

// A stranger hammering wrong passwords must not lock the admin out.
func TestLockoutIsPerClient(t *testing.T) {
	m := newMgr(t)
	for i := 0; i < maxLoginAttempts; i++ {
		_, _ = m.LoginFrom("192.168.178.66", "wrong-password")
	}
	if _, err := m.LoginFrom("192.168.178.66", "secret123"); err == nil {
		t.Fatal("attacker address should be locked out")
	}
	if _, err := m.LoginFrom("192.168.178.20", "secret123"); err != nil {
		t.Fatalf("admin from another address was locked out too: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	m := newMgr(t)
	old, err := m.Login("secret123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ChangePassword("c", "wrong-pass", "newsecret456"); err == nil {
		t.Fatal("wrong current password accepted")
	}
	if _, err := m.ChangePassword("c", "secret123", "short"); err == nil {
		t.Fatal("short new password accepted")
	}
	tok, err := m.ChangePassword("c", "secret123", "newsecret456")
	if err != nil {
		t.Fatal(err)
	}
	if m.ValidateSession(old) {
		t.Fatal("old sessions must end after a password change")
	}
	if !m.ValidateSession(tok) {
		t.Fatal("caller must get a fresh session")
	}
	if _, err := m.Login("secret123"); err == nil {
		t.Fatal("old password still works")
	}
	if _, err := m.Login("newsecret456"); err != nil {
		t.Fatal(err)
	}
}

// Many requests at once get no more guesses than one after the other.
func TestParallelGuessesAreLimited(t *testing.T) {
	m := newMgr(t)
	var wg sync.WaitGroup
	var wrong atomic.Int32
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.CheckPassword("192.0.2.9", "wrong-password"); err != nil && err.Error() == "invalid password" {
				wrong.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := wrong.Load(); n > maxLoginAttempts {
		t.Fatalf("%d passwords were checked, want at most %d", n, maxLoginAttempts)
	}
}

func TestIdleSessionEnds(t *testing.T) {
	m := newMgr(t)
	tok, err := m.Login("secret123")
	if err != nil {
		t.Fatal(err)
	}
	v, _ := m.sessions.Load(tok)
	v.(*Session).lastSeen.Add(-int64(sessionIdle/time.Second) - 1)
	if m.ValidateSession(tok) || m.ValidateSession(tok) {
		t.Fatal("an unused session stayed valid")
	}
}
