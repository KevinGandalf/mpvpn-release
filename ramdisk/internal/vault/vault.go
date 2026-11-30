// Package vault provides the encrypted state bundle for MPVPN ramdisk systems.
//
// Encryption: XChaCha20-Poly1305 (AEAD, 24-byte nonce, 256-bit key)
// KDF: Argon2id (time=4, memory=128MB, threads=4, keylen=32)
//
// Bundle format (.vault file):
//
//	[4 bytes]  Magic: "MPVN"
//	[1 byte]   Version: 0x01
//	[16 bytes] Salt (for Argon2id)
//	[24 bytes] Nonce (for XChaCha20-Poly1305)
//	[N bytes]  Encrypted payload (tar.gz)
//	[16 bytes] Poly1305 authentication tag (appended by AEAD)
//
// Payload entries are paths relative to the filesystem root
// ("etc/mpvpn/config.vault", "var/lib/mpvpn/mpvpn.db", ...). Bundles written by
// older tools hold bare file names ("config.yaml", "mpvpn.db");
// ImportTree maps those to their standard locations.
package vault

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	argonTime    = 4
	argonMemory  = 128 * 1024 // 128 MB
	argonThreads = 4
	argonKeyLen  = 32

	saltLen  = 16
	nonceLen = chacha20poly1305.NonceSizeX // 24 bytes

	magic   = "MPVN"
	version = 0x01

	// maxPayload guards extraction against absurd archives (decrypted data is
	// authenticated, but a typo'd -i pointing at a huge file should not OOM).
	maxPayload = 1 << 30
)

var (
	ErrBadMagic   = errors.New("vault: invalid file (bad magic)")
	ErrBadVersion = errors.New("vault: unsupported version")
	ErrDecrypt    = errors.New("vault: decryption failed (wrong passphrase?)")
	ErrUnsafePath = errors.New("vault: unsafe path in bundle")
)

// DefaultIncludes is the state a ramdisk system needs to come back after a reboot.
// Paths are relative to the root passed to ExportTree.
var DefaultIncludes = []string{
	"etc/mpvpn",              // config.vault/.yaml, vault.env, master.key
	"var/lib/mpvpn",          // SQLite DB, TLS certificate
	"etc/network/interfaces", // NIC setup (optional)
	"etc/hostname",
	"etc/shadow", // root password, if one was set
}

// DefaultAllowed are the path prefixes ImportTree writes to.
var DefaultAllowed = []string{
	"etc/mpvpn/",
	"var/lib/mpvpn/",
	"etc/network/interfaces",
	"etc/hostname",
	"etc/shadow",
}

// legacyNames maps bare names of v1 bundles to their location.
var legacyNames = map[string]string{
	"config.yaml":  "etc/mpvpn/config.yaml",
	"config.vault": "etc/mpvpn/config.vault",
	"master.key":   "etc/mpvpn/master.key",
	"vault.env":    "etc/mpvpn/vault.env",
	"mpvpn.db":     "var/lib/mpvpn/mpvpn.db",
}

// Entry is one file inside a bundle.
type Entry struct {
	Name string // slash-separated, relative
	Mode fs.FileMode
	Data []byte
}

// Seal encrypts the given files into a .vault bundle (name -> content, mode 0600).
func Seal(files map[string][]byte, passphrase string) ([]byte, error) {
	entries := make([]Entry, 0, len(files))
	for n, d := range files {
		entries = append(entries, Entry{Name: n, Mode: 0600, Data: d})
	}
	return SealEntries(entries, passphrase)
}

// SealEntries encrypts entries into a .vault bundle.
func SealEntries(entries []Entry, passphrase string) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("vault: empty passphrase")
	}
	payload, err := createTarGz(entries)
	if err != nil {
		return nil, fmt.Errorf("vault: tar.gz: %w", err)
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(deriveKey(passphrase, salt))
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.WriteString(magic)
	buf.WriteByte(version)
	buf.Write(salt)
	buf.Write(nonce)
	buf.Write(aead.Seal(nil, nonce, payload, nil))
	return buf.Bytes(), nil
}

// Open decrypts a .vault bundle and returns the contained files (name -> content).
func Open(data []byte, passphrase string) (map[string][]byte, error) {
	entries, err := OpenEntries(data, passphrase)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(entries))
	for _, e := range entries {
		files[e.Name] = e.Data
	}
	return files, nil
}

// OpenEntries decrypts a .vault bundle.
func OpenEntries(data []byte, passphrase string) ([]Entry, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("vault: empty passphrase")
	}
	headerLen := len(magic) + 1 + saltLen + nonceLen
	if len(data) < headerLen+1 || string(data[:4]) != magic {
		return nil, ErrBadMagic
	}
	if data[4] != version {
		return nil, ErrBadVersion
	}
	salt := data[5 : 5+saltLen]
	nonce := data[5+saltLen : headerLen]

	aead, err := chacha20poly1305.NewX(deriveKey(passphrase, salt))
	if err != nil {
		return nil, err
	}
	payload, err := aead.Open(nil, nonce, data[headerLen:], nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return extractTarGz(payload)
}

// ExportFiles reads files from disk and seals them under their base names
// (legacy layout, kept for compatibility).
func ExportFiles(paths []string, passphrase string) ([]byte, error) {
	files := make(map[string][]byte, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		files[filepath.Base(p)] = data
	}
	return Seal(files, passphrase)
}

// CollectTree gathers the regular files below root/include for every include
// (file or directory). Missing includes are skipped; sockets, devices and
// symlinks are ignored.
func CollectTree(root string, includes []string) ([]Entry, error) {
	var entries []Entry
	seen := map[string]bool{}
	for _, inc := range includes {
		inc = strings.Trim(path.Clean("/"+filepath.ToSlash(inc)), "/")
		if inc == "" {
			continue
		}
		base := filepath.Join(root, filepath.FromSlash(inc))
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(rel)
			if seen[name] {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			seen[name] = true
			entries = append(entries, Entry{Name: name, Mode: info.Mode().Perm(), Data: data})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("collect %s: %w", inc, err)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

// ExportTree collects the given includes below root and seals them.
func ExportTree(root string, includes []string, passphrase string) ([]byte, []Entry, error) {
	entries, err := CollectTree(root, includes)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) == 0 {
		return nil, nil, errors.New("vault: nothing to export")
	}
	data, err := SealEntries(entries, passphrase)
	return data, entries, err
}

// ImportFiles decrypts a bundle and writes every entry below destDir
// (legacy layout: bare names end up directly in destDir).
func ImportFiles(vaultData []byte, passphrase, destDir string) error {
	entries, err := OpenEntries(vaultData, passphrase)
	if err != nil {
		return err
	}
	for _, e := range entries {
		rel, err := safeRel(e.Name)
		if err != nil {
			return err
		}
		if err := writeFile(destDir, rel, e.Data, 0600); err != nil {
			return err
		}
	}
	return nil
}

// ImportTree decrypts a bundle and restores it below root. Entries outside the
// allowed prefixes are rejected; legacy bare names are mapped to their standard
// location. Returns the restored relative paths.
func ImportTree(vaultData []byte, passphrase, root string, allowed []string) ([]string, error) {
	entries, err := OpenEntries(vaultData, passphrase)
	if err != nil {
		return nil, err
	}
	if allowed == nil {
		allowed = DefaultAllowed
	}
	// Validate everything before writing anything.
	rels := make([]string, len(entries))
	for i, e := range entries {
		name := e.Name
		if mapped, ok := legacyNames[name]; ok {
			name = mapped
		}
		rel, err := safeRel(name)
		if err != nil {
			return nil, err
		}
		if !isAllowed(rel, allowed) {
			return nil, fmt.Errorf("%w: %s not in allowed paths", ErrUnsafePath, rel)
		}
		rels[i] = rel
	}
	for i, e := range entries {
		mode := e.Mode.Perm()
		if mode == 0 || rels[i] != "etc/hostname" && rels[i] != "etc/network/interfaces" {
			mode = 0600 // state is secret by default
		}
		if err := writeFile(root, rels[i], e.Data, mode); err != nil {
			return nil, err
		}
	}
	return rels, nil
}

// BackupSuffixes are the names the previous version of a file is kept under
// by WriteAtomic: ".prev" (ramdisk model, rollback after a failed vault-sync)
// and ".bak" (kept for tools and sticks of older images).
var BackupSuffixes = []string{".prev", ".bak"}

// WriteAtomic writes data to dst via dst.tmp + fsync + rename, keeping the
// previous file as dst.prev and dst.bak, so a power loss or a USB key pulled
// during the write never leaves a half-written file behind: either the old or
// the new version is complete, and the old one stays readable as .prev.
func WriteAtomic(dst string, data []byte) error {
	return WriteAtomicKeep(dst, data, BackupSuffixes...)
}

// WriteAtomicKeep is WriteAtomic with explicit backup suffixes (none: no backup).
func WriteAtomicKeep(dst string, data []byte, backups ...string) error {
	dir := filepath.Dir(dst)
	tmpName := dst + ".tmp"
	_ = os.Remove(tmpName) // stale leftover of an interrupted write
	tmp, err := os.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		for _, suf := range backups {
			if err := keepCopy(dst, dst+suf); err != nil {
				return fmt.Errorf("keep previous version %s: %w", dst+suf, err)
			}
		}
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDir(dir)
}

// keepCopy makes bak a copy of src: a hard link where possible, otherwise
// (vfat) a full copy written via bak.tmp + fsync + rename.
func keepCopy(src, bak string) error {
	_ = os.Remove(bak + ".tmp")
	if err := os.Link(src, bak+".tmp"); err != nil {
		old, rerr := os.ReadFile(src)
		if rerr != nil {
			return rerr
		}
		f, ferr := os.OpenFile(bak+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if ferr != nil {
			return ferr
		}
		if _, werr := f.Write(old); werr != nil {
			f.Close()
			return werr
		}
		if serr := f.Sync(); serr != nil {
			f.Close()
			return serr
		}
		if cerr := f.Close(); cerr != nil {
			return cerr
		}
	}
	return os.Rename(bak+".tmp", bak)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil // best effort (some filesystems cannot open directories)
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}

// CopyAtomic copies src to dst with WriteAtomic semantics (tmp + fsync +
// rename, previous version kept as .prev/.bak). Used by vault-sync for the
// raw key files (config.vault, vault.env, master.key) on the LUKS USB key.
func CopyAtomic(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, data) {
		return nil // unchanged: keep the existing .prev as rollback point
	}
	return WriteAtomic(dst, data)
}

func isAllowed(rel string, allowed []string) bool {
	for _, a := range allowed {
		if strings.HasSuffix(a, "/") {
			if strings.HasPrefix(rel, a) {
				return true
			}
		} else if rel == a {
			return true
		}
	}
	return false
}

// safeRel turns a bundle entry name into a clean relative path that cannot
// escape the target directory.
func safeRel(name string) (string, error) {
	n := filepath.ToSlash(name)
	if n == "" || strings.HasPrefix(n, "/") || strings.Contains(n, "\x00") {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}
	clean := path.Clean(n)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}
	return clean, nil
}

func writeFile(root, rel string, data []byte, mode fs.FileMode) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	// Do not follow a symlink planted at the destination.
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	return os.Chmod(p, mode)
}

func deriveKey(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

func createTarGz(entries []Entry) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		mode := e.Mode.Perm()
		if mode == 0 {
			mode = 0600
		}
		hdr := &tar.Header{Name: e.Name, Mode: int64(mode), Size: int64(len(e.Data)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.Data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func extractTarGz(data []byte) ([]Entry, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gr.Close()

	tr := tar.NewReader(io.LimitReader(gr, maxPayload))
	var entries []Entry
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue // only regular files are restored
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{Name: hdr.Name, Mode: fs.FileMode(hdr.Mode).Perm(), Data: content})
	}
	return entries, nil
}
