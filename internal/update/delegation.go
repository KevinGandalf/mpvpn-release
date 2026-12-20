package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Offline release key (Lieferkette).
//
// The key embedded in mpvpn-pro (releaseKeyB64) is the ROOT key. Its private
// half can stay offline: it only signs a short delegation certificate for a
// signing subkey, and CI holds just that subkey (MPVPN_SIGNING_KEY) and the
// certificate (MPVPN_SIGNING_CERT). A signature file is then
//
//	<base64 signature by the subkey>
//	cert <base64 certificate JSON> <base64 root signature over that JSON>
//
// A one-line signature file (signed with the root key itself) stays valid, so
// releases signed before the switch keep verifying.
//
// The certificate: {"key":"<base64 subkey>","purpose":"release",
// "not_after":"2027-11-08T00:00:00Z","id":"ci-2026"}. A leaked subkey stops
// working when the certificate expires (for new updates) or at once when its
// id is listed in revokedSubkeys of a later release.

// Delegation is the certificate for a signing subkey.
type Delegation struct {
	Key      string    `json:"key"`
	Purpose  string    `json:"purpose"`
	NotAfter time.Time `json:"not_after"`
	ID       string    `json:"id"`
}

// revokedSubkeys: certificate ids that must no longer be accepted.
// ci-2026: private key exposed on 2026-12-20, replaced by ci-2026b.
var revokedSubkeys = []string{"ci-2026"}

// now is replaced in tests.
var now = time.Now

// verifyChain checks sigText (one- or two-line form) over data. checkExpiry:
// for new updates the certificate must still be valid; for files already on
// a boot medium (BOOTSUMS) only the signature counts, so an old stick keeps
// booting after the certificate expired.
func verifyChain(data []byte, sigText string, checkExpiry bool) error {
	root, err := ReleaseKey()
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(sigText), "\n")
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[0]))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("signature is not valid base64 Ed25519")
	}
	if len(lines) == 1 {
		if !ed25519.Verify(root, data, sig) {
			return fmt.Errorf("ed25519 signature invalid (not signed with the MPVPN release key)")
		}
		return nil
	}
	if len(lines) != 2 {
		return fmt.Errorf("signature file: unexpected format")
	}
	d, err := ParseDelegation(lines[1], root)
	if err != nil {
		return err
	}
	if slices.Contains(revokedSubkeys, d.ID) {
		return fmt.Errorf("signing subkey %q is revoked", d.ID)
	}
	if checkExpiry && now().After(d.NotAfter) {
		return fmt.Errorf("signing subkey %q expired on %s", d.ID, d.NotAfter.Format("2006-01-02"))
	}
	sub, _ := base64.StdEncoding.DecodeString(d.Key)
	if !ed25519.Verify(ed25519.PublicKey(sub), data, sig) {
		return fmt.Errorf("ed25519 signature invalid (subkey %q)", d.ID)
	}
	return nil
}

// ParseDelegation checks a "cert <json> <sig>" line against the root key.
func ParseDelegation(line string, root ed25519.PublicKey) (*Delegation, error) {
	f := strings.Fields(line)
	if len(f) != 3 || f[0] != "cert" {
		return nil, fmt.Errorf("signature file: bad certificate line")
	}
	body, err1 := base64.StdEncoding.DecodeString(f[1])
	csig, err2 := base64.StdEncoding.DecodeString(f[2])
	if err1 != nil || err2 != nil || len(csig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature file: bad certificate encoding")
	}
	if !ed25519.Verify(root, body, csig) {
		return nil, fmt.Errorf("signing subkey not certified by the MPVPN release key")
	}
	var d Delegation
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	if k, err := base64.StdEncoding.DecodeString(d.Key); err != nil || len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("certificate: bad key")
	}
	if d.Purpose != "release" || d.NotAfter.IsZero() || d.ID == "" {
		return nil, fmt.Errorf("certificate: purpose, not_after and id are required")
	}
	return &d, nil
}

// Certify (keygen delegate): the root key signs a certificate for sub.
func Certify(root ed25519.PrivateKey, sub ed25519.PublicKey, id string, notAfter time.Time) string {
	body, _ := json.Marshal(Delegation{Key: base64.StdEncoding.EncodeToString(sub), Purpose: "release", NotAfter: notAfter.UTC().Truncate(time.Second), ID: id})
	return "cert " + base64.StdEncoding.EncodeToString(body) + " " + base64.StdEncoding.EncodeToString(ed25519.Sign(root, body))
}
