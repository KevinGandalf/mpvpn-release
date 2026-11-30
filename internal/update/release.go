package update

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// Release is the signed release manifest (manifest.json, signature in
// manifest.json.sig) built by CI (build/release-manifest.sh) and published as
// a GitHub release asset (or on a mirror):
//
//	{"version":"2026.11.08.57","published":"…","commit":"…","changelog":"- …",
//	 "binary":{"linux/amd64":"mpvpn-pro-linux-amd64"},
//	 "image":{"iso":"mpvpn-x86_64.iso"},
//	 "files":{"mpvpn-pro-linux-amd64":{"sha256":"…","size":123}, …}}
//
// The signature covers the exact manifest bytes; every file is then checked
// against its SHA-256 in the (signed) manifest.
type Release struct {
	Version   string              `json:"version"`
	Published string              `json:"published,omitempty"`
	Commit    string              `json:"commit,omitempty"`
	Changelog string              `json:"changelog,omitempty"`
	Binary    map[string]string   `json:"binary,omitempty"` // GOOS/GOARCH → file
	Image     map[string]string   `json:"image,omitempty"`  // iso → file
	Files     map[string]FileInfo `json:"files"`
}

// FileInfo describes one release file.
type FileInfo struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// VerifySig checks a release signature (base64 Ed25519, optionally with the
// delegation certificate of a signing subkey, see delegation.go) over data.
// Used for new updates: an expired subkey certificate is refused.
func VerifySig(data []byte, sigB64 string) error { return verifyChain(data, sigB64, true) }

// ParseRelease verifies the manifest signature and decodes it.
func ParseRelease(raw []byte, sigB64 string) (*Release, error) {
	if err := VerifySig(raw, sigB64); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	var r Release
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if parseVersion(r.Version) == nil {
		return nil, fmt.Errorf("manifest: invalid version %q", r.Version)
	}
	for name, f := range r.Files {
		if !ValidFileName(name) {
			return nil, fmt.Errorf("manifest: invalid file name %q", name)
		}
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size || f.Size <= 0 {
			return nil, fmt.Errorf("manifest: bad checksum or size for %s", name)
		}
	}
	for _, m := range []map[string]string{r.Binary, r.Image} {
		for _, name := range m {
			if _, ok := r.Files[name]; !ok {
				return nil, fmt.Errorf("manifest: %s is not listed in files", name)
			}
		}
	}
	return &r, nil
}

// ValidFileName accepts plain release file names (no paths).
func ValidFileName(name string) bool {
	if name == "" || len(name) > 128 || name != path.Base(name) || strings.HasPrefix(name, ".") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// CheckFile verifies size and SHA-256 of a local file against the manifest.
func (r *Release) CheckFile(name, file string) error {
	fi, ok := r.Files[name]
	if !ok {
		return fmt.Errorf("%s is not part of release %s", name, r.Version)
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != fi.Size {
		return fmt.Errorf("%s: size %d, want %d", name, n, fi.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, fi.SHA256) {
		return fmt.Errorf("%s: sha256 mismatch", name)
	}
	return nil
}

// UseReleaseKey swaps the release verification key (tests); call the result
// to restore it.
func UseReleaseKey(b64 string) func() {
	old := releaseKeyB64
	releaseKeyB64 = b64
	return func() { releaseKeyB64 = old }
}
