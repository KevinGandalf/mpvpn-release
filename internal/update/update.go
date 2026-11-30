package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// releaseKeyB64 verifies release binaries and the RAM-disk SHA256SUMS.sig.
// The private half is the CI secret MPVPN_SIGNING_KEY (or a certified
// subkey, see delegation.go).
var releaseKeyB64 = "a7PFf9oOYSdC9I0J4I/7B5fAxgTd6kKQ/LMtJ2hS3Gk="

// ReleaseKey returns the embedded release verification key.
func ReleaseKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(releaseKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("embedded release key is invalid")
	}
	return ed25519.PublicKey(raw), nil
}

// Verify checks a file already on disk or boot medium (mpvpn-pro
// -verify-update, BOOTSUMS at boot): checksum and signature; a subkey
// certificate that has expired since does not matter here.
func Verify(bin []byte, sha256hex, sigB64 string) error {
	sum := sha256.Sum256(bin)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, strings.TrimSpace(sha256hex)) {
		return fmt.Errorf("sha256 mismatch")
	}
	if strings.TrimSpace(sigB64) == "" {
		return fmt.Errorf("missing signature")
	}
	return verifyChain(bin, sigB64, false)
}

func VerifyFiles(binPath, sigPath string) error {
	bin, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	sigB64, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	return Verify(bin, hex.EncodeToString(sum[:]), string(sigB64))
}

// Newer reports whether remote is a later version than current. Versions are
// dot-separated numbers (2026.11.08.57, v1.2.0; a "-suffix" is ignored) and
// compared part by part, missing parts count as 0. A current version that is
// not of that form (dev, a git commit) is always older; an unparsable remote
// version is never newer.
func Newer(remote, current string) bool {
	r := parseVersion(remote)
	c := parseVersion(current)
	if r == nil {
		return false
	}
	if c == nil {
		return true
	}
	n := max(len(r), len(c))
	for i := 0; i < n; i++ {
		var a, b int
		if i < len(r) {
			a = r[i]
		}
		if i < len(c) {
			b = c[i]
		}
		if a != b {
			return a > b
		}
	}
	return false
}

func parseVersion(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	if v == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		if p == "" || len(p) > 9 {
			return nil
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return nil
			}
			n = n*10 + int(c-'0')
		}
		out = append(out, n)
	}
	return out
}
