package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestDelegatedSignature(t *testing.T) {
	rootPub, root, _ := ed25519.GenerateKey(rand.Reader)
	defer UseReleaseKey(base64.StdEncoding.EncodeToString(rootPub))()
	subPub, sub, _ := ed25519.GenerateKey(rand.Reader)
	cert := Certify(root, subPub, "ci-test", time.Now().Add(24*time.Hour))
	data := []byte(`{"version":"2026.11.08.1","files":{}}`)
	sigText := base64.StdEncoding.EncodeToString(ed25519.Sign(sub, data)) + "\n" + cert + "\n"

	if err := VerifySig(data, sigText); err != nil {
		t.Fatalf("delegated: %v", err)
	}
	// root key alone still works (old releases)
	if err := VerifySig(data, base64.StdEncoding.EncodeToString(ed25519.Sign(root, data))); err != nil {
		t.Fatalf("root: %v", err)
	}
	// tampered data, subkey not certified by root, foreign cert
	if VerifySig([]byte("x"), sigText) == nil {
		t.Fatal("tampered data accepted")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifySig(data, base64.StdEncoding.EncodeToString(ed25519.Sign(sub, data))+"\n"+Certify(other, subPub, "evil", time.Now().Add(time.Hour))); err == nil || !strings.Contains(err.Error(), "not certified") {
		t.Fatalf("foreign cert: %v", err)
	}
	// subkey signature without cert: not the root key
	if VerifySig(data, base64.StdEncoding.EncodeToString(ed25519.Sign(sub, data))) == nil {
		t.Fatal("subkey without certificate accepted")
	}
	// expired: refused for new updates, still fine for files on the boot medium
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if err := VerifySig(data, sigText); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
	if err := verifyChain(data, sigText, false); err != nil {
		t.Fatalf("boot check after expiry: %v", err)
	}
	// revoked
	revokedSubkeys = []string{"ci-test"}
	defer func() { revokedSubkeys = nil }()
	if err := verifyChain(data, sigText, false); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked: %v", err)
	}
}
