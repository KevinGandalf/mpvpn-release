package hostcfg

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testKey(t *testing.T, comment string) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment
}

func testHost(t *testing.T, sshdOK bool) (*Host, string) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	sshd := filepath.Join(dir, "sshd")
	code := "0"
	if !sshdOK {
		code = "1"
	}
	os.WriteFile(sshd, []byte("#!/bin/sh\necho checked >&2\nexit "+code+"\n"), 0o755)
	return &Host{
		DropIn: filepath.Join(dir, "sshd_config.d", "10-mpvpn.conf"),
		Sshd:   sshd,
		Reload: [][]string{{"true"}},
		HomeOf: func(string) (string, int, int, error) { return home, -1, -1, nil },
	}, home
}

func TestApplyKeysOnly(t *testing.T) {
	h, home := testHost(t, true)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	own := testKey(t, "my-own-key")
	os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(own+"\n"), 0o600)
	k := testKey(t, "alice@mac")
	if err := h.Apply(SSH{Port: 2222, PasswordAuth: false, Keys: []string{k, "", "# c"}}); err != nil {
		t.Fatal(err)
	}
	d, _ := os.ReadFile(h.DropIn)
	if !strings.Contains(string(d), "Port 2222") || !strings.Contains(string(d), "PasswordAuthentication no") {
		t.Fatalf("drop-in:\n%s", d)
	}
	ak, _ := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if !strings.Contains(string(ak), own) || !strings.Contains(string(ak), "alice@mac") {
		t.Fatalf("authorized_keys lost the user's own key or did not get the new one:\n%s", ak)
	}
	// applying again replaces only MPVPN's block
	if err := h.Apply(SSH{Port: 2222, Keys: nil, PasswordAuth: true}); err != nil {
		t.Fatal(err)
	}
	ak, _ = os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if strings.Contains(string(ak), "alice@mac") || !strings.Contains(string(ak), own) {
		t.Fatalf("block not replaced:\n%s", ak)
	}
}

// Keys-only without any key would lock everybody out.
func TestKeysOnlyNeedsAKey(t *testing.T) {
	h, _ := testHost(t, true)
	if err := h.Apply(SSH{PasswordAuth: false}); err == nil || !strings.Contains(err.Error(), "at least one public key") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(h.DropIn); err == nil {
		t.Fatal("drop-in written although rejected")
	}
}

// A configuration sshd rejects is rolled back.
func TestSshdCheckFailsRollsBack(t *testing.T) {
	h, home := testHost(t, false)
	os.MkdirAll(filepath.Dir(h.DropIn), 0o755)
	os.WriteFile(h.DropIn, []byte("Port 22\n"), 0o644)
	if err := h.Apply(SSH{Port: 2200, PasswordAuth: true, Keys: []string{testKey(t, "x")}}); err == nil {
		t.Fatal("accepted although sshd -t failed")
	}
	d, _ := os.ReadFile(h.DropIn)
	if string(d) != "Port 22\n" {
		t.Fatalf("not rolled back: %q", d)
	}
	if ak, _ := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys")); strings.Contains(string(ak), " x") {
		t.Fatal("key kept after rollback")
	}
}

func TestCheckKeysRejectsGarbage(t *testing.T) {
	if _, err := CheckKeys([]string{"ssh-rsa AAAA nonsense"}); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := CheckKeys([]string{"-----BEGIN OPENSSH PRIVATE KEY-----"}); err == nil {
		t.Fatal("private key accepted")
	}
}
