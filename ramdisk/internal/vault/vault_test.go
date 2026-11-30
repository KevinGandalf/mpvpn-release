package vault

import (
	"bytes"
	"testing"
)

func TestSealAndOpen(t *testing.T) {
	files := map[string][]byte{
		"config.yaml": []byte("tun:\n  name: mpvpn0\n"),
		"mpvpn.db":    []byte("SQLite format 3\x00fake-db-content-here"),
	}
	passphrase := "super-secure-passphrase-2024!"

	// Seal
	vault, err := Seal(files, passphrase)
	if err != nil {
		t.Fatalf("Seal() error: %v", err)
	}

	// Verify magic
	if string(vault[:4]) != "MPVN" {
		t.Errorf("magic = %q, want MPVN", string(vault[:4]))
	}

	// Open
	result, err := Open(vault, passphrase)
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}

	// Verify contents
	for name, expected := range files {
		got, ok := result[name]
		if !ok {
			t.Errorf("file %q not found in vault", name)
			continue
		}
		if !bytes.Equal(got, expected) {
			t.Errorf("file %q content mismatch", name)
		}
	}
}

func TestOpenWrongPassphrase(t *testing.T) {
	files := map[string][]byte{"test.txt": []byte("secret")}
	vault, _ := Seal(files, "correct-password")

	_, err := Open(vault, "wrong-password")
	if err != ErrDecrypt {
		t.Errorf("Open(wrong password) = %v, want ErrDecrypt", err)
	}
}

func TestOpenCorruptedData(t *testing.T) {
	_, err := Open([]byte("too short"), "password")
	if err != ErrBadMagic {
		t.Errorf("Open(short) = %v, want ErrBadMagic", err)
	}
}

func TestOpenBadMagic(t *testing.T) {
	data := make([]byte, 100)
	copy(data, "XXXX")
	_, err := Open(data, "password")
	if err != ErrBadMagic {
		t.Errorf("Open(bad magic) = %v, want ErrBadMagic", err)
	}
}

func TestSealEmptyPassphrase(t *testing.T) {
	_, err := Seal(map[string][]byte{"a": {1}}, "")
	if err == nil {
		t.Error("Seal(empty passphrase) should error")
	}
}

func TestLargeFile(t *testing.T) {
	// 1MB file
	bigData := make([]byte, 1024*1024)
	for i := range bigData {
		bigData[i] = byte(i % 256)
	}
	files := map[string][]byte{"big.db": bigData}

	vault, err := Seal(files, "password123")
	if err != nil {
		t.Fatalf("Seal(large) error: %v", err)
	}

	result, err := Open(vault, "password123")
	if err != nil {
		t.Fatalf("Open(large) error: %v", err)
	}

	if !bytes.Equal(result["big.db"], bigData) {
		t.Error("large file content mismatch")
	}
}
