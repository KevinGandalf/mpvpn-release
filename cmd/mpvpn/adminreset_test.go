package main

import (
	"bufio"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

func TestResetAdminPasswordAnd2FA(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.db")
	db, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	m := auth.New(db)
	if err := m.SetPassword("old-password-1"); err != nil {
		t.Fatal(err)
	}
	_ = db.SetTOTPSecret("JBSWY3DPEHPK3PXP", true)
	_ = db.PutSession("x", 9999999999)
	db.Close()

	stdin = bufio.NewReader(strings.NewReader("new-password-2\nnew-password-2\n"))
	if err := resetAdminPassword(p); err != nil {
		t.Fatal(err)
	}
	stdin = bufio.NewReader(strings.NewReader("aaaaaaaa1\nbbbbbbbb2\n"))
	if resetAdminPassword(p) == nil {
		t.Fatal("different passwords must be refused")
	}
	if err := resetTwoFactor(p); err != nil {
		t.Fatal(err)
	}

	db, _ = store.Open(p)
	defer db.Close()
	m = auth.New(db)
	if err := m.CheckPassword("192.0.2.1", "new-password-2"); err != nil {
		t.Fatalf("new password not accepted: %v", err)
	}
	if _, ok := db.GetSessionExpiry("x"); ok {
		t.Fatal("sessions must be signed out")
	}
	if _, en, _ := db.TOTPSecret(); en {
		t.Fatal("TOTP still enabled")
	}
}
