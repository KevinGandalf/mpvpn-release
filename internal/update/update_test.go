package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestVerifyGoodAndBad(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := releaseKeyB64
	releaseKeyB64 = base64.StdEncoding.EncodeToString(pub)
	defer func() { releaseKeyB64 = old }()

	bin := []byte("fake-binary-contents")
	sum := sha256.Sum256(bin)
	sig := ed25519.Sign(priv, bin)
	if err := Verify(bin, hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sig)); err != nil {
		t.Fatal(err)
	}
	if err := Verify(bin, "deadbeef", base64.StdEncoding.EncodeToString(sig)); err == nil {
		t.Fatal("expected sha mismatch")
	}
	if err := Verify(append(bin, 'x'), hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sig)); err == nil {
		t.Fatal("expected sig fail")
	}
}

func TestNewer(t *testing.T) {
	if !Newer("v1.2.0", "dev") {
		t.Fatal("dev should update")
	}
	if Newer("v1.0.0", "v1.0.0") {
		t.Fatal("same")
	}
	if !Newer("v1.1.0", "v1.0.0") {
		t.Fatal("minor")
	}
	if Newer("v1.0.0", "v1.1.0") {
		t.Fatal("older remote")
	}
	if !Newer("2.0.0", "1.9.9") {
		t.Fatal("major")
	}
	for _, c := range []struct {
		remote, current string
		want            bool
	}{
		{"2026.11.08.57", "2256cc2", true},                    // git describe build
		{"2026.11.08.57", "2026.11.08-413de5d-413de5d", true}, // old image version
		{"2026.11.08.57", "2026.11.08.57", false},
		{"2026.11.08.57", "2026.11.08.58", false},
		{"2026.11.09.1", "2026.11.08.99", true},
		{"2026.11.08.100", "2026.11.08.99", true},
		{"garbage", "2026.11.08.1", false},
		{"2026.11.08.1", "v1.2.0", true},
	} {
		if got := Newer(c.remote, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.remote, c.current, got, c.want)
		}
	}
}
