package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	pt := []byte("private_key=abc\npublic_key=def")
	enc, err := Encrypt(pt, "hunter2-password")
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(enc) {
		t.Fatalf("expected ENC1 prefix, got %s", enc[:8])
	}
	got, err := Decrypt(enc, "hunter2-password")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("roundtrip mismatch")
	}
	if _, err := Decrypt(enc, "wrong-password"); err == nil {
		t.Fatal("expected failure with wrong password")
	}
}

func TestEncryptWithKey(t *testing.T) {
	key, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("wireguard-uapi")
	enc, err := EncryptWithKey(pt, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptWithKey(enc, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("mismatch")
	}
}

func TestVault(t *testing.T) {
	pt := []byte(`{"uplinks":[]}`)
	sealed, err := SealVault(pt, "vault-pass")
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenVault(sealed, "vault-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("vault mismatch")
	}
}

func TestMasterKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")
	k1, err := LoadOrCreateMasterKey(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateMasterKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("master key not stable")
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Fatalf("perm %v", st.Mode().Perm())
	}
}
