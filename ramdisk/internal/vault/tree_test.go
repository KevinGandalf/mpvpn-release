package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mkfile(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestExportImportTreeRoundTrip(t *testing.T) {
	src := t.TempDir()
	mkfile(t, src, "etc/mpvpn/config.vault", "cfg", 0600)
	mkfile(t, src, "etc/mpvpn/master.key", "mk", 0600)
	mkfile(t, src, "etc/mpvpn/vault.env", "MPVPN_VAULT_PASSWORD=x", 0600)
	mkfile(t, src, "var/lib/mpvpn/mpvpn.db", "SQLite format 3\x00", 0600)
	mkfile(t, src, "var/lib/mpvpn/tls-cert.pem", "pem", 0644)
	mkfile(t, src, "etc/hostname", "gw1\n", 0644)
	mkfile(t, src, "etc/passwd", "must-not-be-exported", 0644)
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "etc/mpvpn/link")); err != nil {
		t.Fatal(err)
	}

	data, entries, err := ExportTree(src, DefaultIncludes, "pass phrase with spaces")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 6 {
		t.Fatalf("exported %d entries, want 6: %+v", len(entries), entries)
	}

	dst := t.TempDir()
	rels, err := ImportTree(data, "pass phrase with spaces", dst, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rels) != 6 {
		t.Fatalf("restored %d, want 6", len(rels))
	}
	got, err := os.ReadFile(filepath.Join(dst, "etc/mpvpn/master.key"))
	if err != nil || string(got) != "mk" {
		t.Fatalf("master.key = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "etc/passwd")); err == nil {
		t.Fatal("etc/passwd must not be exported")
	}
	if _, err := os.Lstat(filepath.Join(dst, "etc/mpvpn/link")); err == nil {
		t.Fatal("symlinks must not be exported")
	}
	fi, _ := os.Stat(filepath.Join(dst, "var/lib/mpvpn/tls-cert.pem"))
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("state files must be restored 0600, got %v", fi.Mode().Perm())
	}
}

func TestImportTreeLegacyNames(t *testing.T) {
	data, err := Seal(map[string][]byte{
		"config.yaml": []byte("tun: {}"),
		"mpvpn.db":    []byte("db"),
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if _, err := ImportTree(data, "pw", dst, nil); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"etc/mpvpn/config.yaml", "var/lib/mpvpn/mpvpn.db"} {
		if _, err := os.Stat(filepath.Join(dst, rel)); err != nil {
			t.Errorf("%s missing: %v", rel, err)
		}
	}
}

func TestImportRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../evil", "etc/mpvpn/../../evil", "/etc/mpvpn/x", "etc/cron.d/evil"} {
		data, err := SealEntries([]Entry{{Name: name, Mode: 0600, Data: []byte("x")}}, "pw")
		if err != nil {
			t.Fatal(err)
		}
		dst := t.TempDir()
		if _, err := ImportTree(data, "pw", dst, nil); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ImportTree(%q) = %v, want ErrUnsafePath", name, err)
		}
		if err := ImportFiles(data, "pw", dst); (name == "../evil" || name == "/etc/mpvpn/x") && !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ImportFiles(%q) = %v, want ErrUnsafePath", name, err)
		}
	}
}

func TestWriteAtomicKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.vault")
	if err := WriteAtomic(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(p, []byte("two")); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(p)
	bak, _ := os.ReadFile(p + ".bak")
	if !bytes.Equal(cur, []byte("two")) || !bytes.Equal(bak, []byte("one")) {
		t.Fatalf("cur=%q bak=%q", cur, bak)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".vault-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestWriteAtomicKeepsPrev(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "config.vault")
	if err := WriteAtomic(dst, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst + ".prev"); err == nil {
		t.Fatal("first write must not create .prev")
	}
	if err := WriteAtomic(dst, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	for suf, want := range map[string]string{"": "v2", ".prev": "v1", ".bak": "v1"} {
		got, err := os.ReadFile(dst + suf)
		if err != nil || string(got) != want {
			t.Errorf("%s%s = %q, %v; want %q", dst, suf, got, err, want)
		}
	}
	if _, err := os.Stat(dst + ".tmp"); err == nil {
		t.Error(".tmp must not be left behind")
	}
	fi, err := os.Stat(dst)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
	// .prev survives the next write as the version before it.
	if err := WriteAtomic(dst, []byte("v3")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst + ".prev"); string(got) != "v2" {
		t.Errorf(".prev = %q, want v2", got)
	}
	// .prev is an independent file: rewriting dst again must not change it in place.
	if got, _ := os.ReadFile(dst + ".bak"); string(got) != "v2" {
		t.Errorf(".bak = %q, want v2", got)
	}
}

func TestWriteAtomicStaleTmp(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "state.vault")
	if err := os.WriteFile(dst+".tmp", []byte("half-written"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(dst, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "ok" {
		t.Fatalf("dst = %q", got)
	}
}

func TestCopyAtomicUnchangedKeepsPrev(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "vault.env")
	mkfile(t, dir, "src", "a", 0600)
	if err := CopyAtomic(src, dst); err != nil {
		t.Fatal(err)
	}
	mkfile(t, dir, "src", "b", 0600)
	if err := CopyAtomic(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := CopyAtomic(src, dst); err != nil { // unchanged
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst + ".prev"); string(got) != "a" {
		t.Fatalf(".prev = %q, want a (an unchanged copy must not rotate it)", got)
	}
	if !bytes.Equal(mustRead(t, dst), []byte("b")) {
		t.Fatal("dst content")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
