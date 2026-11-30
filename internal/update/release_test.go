package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// testKey installs a fresh release key for the test and returns the signer.
func testKey(t *testing.T) func([]byte) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := releaseKeyB64
	releaseKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { releaseKeyB64 = old })
	return func(b []byte) string { return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b)) }
}

func TestParseRelease(t *testing.T) {
	sign := testKey(t)
	bin := []byte("binary")
	sum := sha256.Sum256(bin)
	r := Release{Version: "2026.11.08.5", Changelog: "- fix", Binary: map[string]string{"linux/amd64": "mpvpn-pro-linux-amd64"},
		Files: map[string]FileInfo{"mpvpn-pro-linux-amd64": {SHA256: hex.EncodeToString(sum[:]), Size: int64(len(bin))}}}
	raw, _ := json.Marshal(r)
	got, err := ParseRelease(raw, sign(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != r.Version || got.Changelog != "- fix" {
		t.Fatalf("got %+v", got)
	}
	// tampered manifest
	bad := append([]byte{}, raw...)
	bad[len(bad)-2] ^= 1
	if _, err := ParseRelease(bad, sign(raw)); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	// path traversal in a file name is refused even when signed
	r2 := r
	r2.Files = map[string]FileInfo{"../evil": r.Files["mpvpn-pro-linux-amd64"]}
	r2.Binary = nil
	raw2, _ := json.Marshal(r2)
	if _, err := ParseRelease(raw2, sign(raw2)); err == nil {
		t.Fatal("bad file name accepted")
	}

	dir := t.TempDir()
	f := filepath.Join(dir, "b")
	_ = os.WriteFile(f, bin, 0600)
	if err := got.CheckFile("mpvpn-pro-linux-amd64", f); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(f, []byte("binarX"), 0600)
	if err := got.CheckFile("mpvpn-pro-linux-amd64", f); err == nil {
		t.Fatal("modified file accepted")
	}
}
