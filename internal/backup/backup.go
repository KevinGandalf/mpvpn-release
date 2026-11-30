// Package backup writes and reads MPVPN backups.
//
// A backup is a tar.gz archive (manifest.json, snapshot.json with everything
// the admin UI manages, plus the config file as it is on disk) encrypted in
// the age format (https://age-encryption.org, C2SP spec). Two ways to lock it:
//
//   - a passphrase: scrypt (N=2^18) derives the key, the payload is
//     ChaCha20-Poly1305 in 64 KiB chunks (STREAM), so nothing is read before
//     it is authenticated;
//   - one or more public keys: post-quantum hybrid ML-KEM-768 + X25519
//     ("age1pq1…"), X25519 ("age1…") or SSH keys (ssh-ed25519, ssh-rsa). The
//     private key never has to be on the gateway, so automatic backups need
//     no stored secret.
//
// Every backup can be opened without MPVPN: "age -d -i key.txt backup.age |
// tar xz" (age 1.3 or newer for post-quantum keys).
package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
)

// Format is the archive layout version.
const Format = 1

// MinPassphrase is the shortest passphrase accepted.
const MinPassphrase = 12

// maxArchive bounds what a backup may unpack to (a corrupted or hostile file
// cannot fill the memory).
const maxArchive = 64 << 20

// Manifest describes a backup.
type Manifest struct {
	Format   int       `json:"format"`
	Created  time.Time `json:"created"`
	Version  string    `json:"version"`
	Host     string    `json:"host"`
	Lock     string    `json:"lock"` // "passphrase" or "keys"
	Counts   Counts    `json:"counts"`
	Files    []string  `json:"files,omitempty"`
	Comment  string    `json:"comment,omitempty"`
	Snapshot string    `json:"snapshot"`
}

// Counts summarises the snapshot, shown before a restore.
type Counts struct {
	Uplinks  int `json:"uplinks"`
	Rules    int `json:"rules"`
	Lists    int `json:"lists"`
	Settings int `json:"settings"`
	Statics  int `json:"dhcp_static"`
}

// Lock says how a backup is encrypted. Exactly one of Passphrase and
// Recipients is set (age does not mix a passphrase with keys).
type Lock struct {
	Passphrase string
	Recipients []string
}

// Contents is an opened backup.
type Contents struct {
	Manifest Manifest
	Snapshot []byte
	Files    map[string][]byte
}

// ParseRecipients checks public keys, one per entry (comments and empty
// lines are skipped), and returns them with the normalised text.
func ParseRecipients(lines []string) ([]age.Recipient, []string, error) {
	var rs []age.Recipient
	var norm []string
	for _, l := range lines {
		for _, l := range strings.Split(l, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			r, err := parseRecipient(l)
			if err != nil {
				short := l
				if len(short) > 32 {
					short = short[:32] + "…"
				}
				return nil, nil, fmt.Errorf("not a public key (age1pq1…, age1…, ssh-ed25519, ssh-rsa): %q", short)
			}
			rs = append(rs, r)
			norm = append(norm, l)
		}
	}
	return rs, norm, nil
}

func parseRecipient(s string) (age.Recipient, error) {
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		return age.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "age1"):
		return age.ParseX25519Recipient(s)
	case strings.HasPrefix(s, "ssh-"):
		return agessh.ParseRecipient(s)
	}
	return nil, errors.New("unknown key type")
}

func (l Lock) recipients() ([]age.Recipient, string, error) {
	switch {
	case l.Passphrase != "" && len(l.Recipients) > 0:
		return nil, "", errors.New("choose a passphrase or public keys, not both")
	case l.Passphrase != "":
		if len([]rune(l.Passphrase)) < MinPassphrase {
			return nil, "", fmt.Errorf("the passphrase needs at least %d characters", MinPassphrase)
		}
		r, err := age.NewScryptRecipient(l.Passphrase)
		if err != nil {
			return nil, "", err
		}
		return []age.Recipient{r}, "passphrase", nil
	case len(l.Recipients) > 0:
		rs, _, err := ParseRecipients(l.Recipients)
		if err != nil {
			return nil, "", err
		}
		if len(rs) == 0 {
			return nil, "", errors.New("no public key given")
		}
		return rs, "keys", nil
	}
	return nil, "", errors.New("a backup must be encrypted: give a passphrase or a public key")
}

// Create packs the manifest, snapshot and files and encrypts them.
func Create(m Manifest, snapshot []byte, files map[string][]byte, lock Lock) ([]byte, error) {
	rs, kind, err := lock.recipients()
	if err != nil {
		return nil, err
	}
	m.Format = Format
	m.Lock = kind
	m.Snapshot = "snapshot.json"
	if m.Created.IsZero() {
		m.Created = time.Now().UTC()
	}
	m.Files = m.Files[:0]
	for name := range files {
		m.Files = append(m.Files, "files/"+path.Base(name))
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}

	var plain bytes.Buffer
	gz := gzip.NewWriter(&plain)
	tw := tar.NewWriter(gz)
	add := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: m.Created, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := add("manifest.json", mb); err != nil {
		return nil, err
	}
	if err := add("snapshot.json", snapshot); err != nil {
		return nil, err
	}
	for name, b := range files {
		if err := add("files/"+path.Base(name), b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}

	var out bytes.Buffer
	w, err := age.Encrypt(&out, rs...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain.Bytes()); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Open decrypts a backup with a passphrase or private keys (age identities:
// AGE-SECRET-KEY-PQ-1…, AGE-SECRET-KEY-1…, or an unencrypted OpenSSH key)
// and unpacks it. ASCII-armored files are accepted too.
func Open(data []byte, passphrase, identities string) (*Contents, error) {
	var ids []age.Identity
	if passphrase != "" {
		id, err := age.NewScryptIdentity(passphrase)
		if err != nil {
			return nil, err
		}
		id.SetMaxWorkFactor(22)
		ids = append(ids, id)
	}
	if s := strings.TrimSpace(identities); s != "" {
		if strings.Contains(s, "-----BEGIN OPENSSH PRIVATE KEY-----") || strings.Contains(s, "-----BEGIN RSA PRIVATE KEY-----") {
			id, err := agessh.ParseIdentity([]byte(s))
			if err != nil {
				return nil, fmt.Errorf("SSH private key: %w (passphrase-protected SSH keys are not supported here)", err)
			}
			ids = append(ids, id)
		} else {
			parsed, err := age.ParseIdentities(strings.NewReader(s))
			if err != nil {
				return nil, fmt.Errorf("private key: %w", err)
			}
			ids = append(ids, parsed...)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("give the passphrase or the private key of the backup")
	}
	var src io.Reader = bytes.NewReader(data)
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte(armor.Header)) {
		src = armor.NewReader(bytes.NewReader(bytes.TrimSpace(data)))
	}
	r, err := age.Decrypt(bufio.NewReader(src), ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, errors.New("wrong passphrase or key – this backup cannot be opened with it")
		}
		return nil, fmt.Errorf("not an MPVPN backup or damaged: %w", err)
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not an MPVPN backup: %w", err)
	}
	tr := tar.NewReader(io.LimitReader(gz, maxArchive))
	c := &Contents{Files: map[string][]byte{}}
	var haveManifest bool
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("damaged backup: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxArchive))
		if err != nil {
			return nil, err
		}
		switch name := path.Clean(h.Name); {
		case name == "manifest.json":
			if err := json.Unmarshal(b, &c.Manifest); err != nil {
				return nil, fmt.Errorf("manifest: %w", err)
			}
			haveManifest = true
		case name == "snapshot.json":
			c.Snapshot = b
		case strings.HasPrefix(name, "files/") && !strings.Contains(name[6:], "/"):
			c.Files[name[6:]] = b
		}
	}
	if !haveManifest || c.Snapshot == nil {
		return nil, errors.New("not an MPVPN backup (manifest or snapshot missing)")
	}
	if c.Manifest.Format > Format {
		return nil, fmt.Errorf("backup format %d is newer than this MPVPN (%d) – update MPVPN first", c.Manifest.Format, Format)
	}
	return c, nil
}

// NewKeyPair creates a post-quantum hybrid age key pair (ML-KEM-768 +
// X25519): the identity to keep offline and the recipient for backups.
func NewKeyPair() (identity, recipient string, err error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", "", err
	}
	return id.String(), id.Recipient().String(), nil
}
