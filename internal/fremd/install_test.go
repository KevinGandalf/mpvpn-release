package fremd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		typ := byte(tar.TypeReg)
		if strings.HasSuffix(name, "/") {
			typ = tar.TypeDir
		}
		if strings.HasPrefix(body, "->") {
			typ = tar.TypeSymlink
		}
		h := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: typ}
		if typ != tar.TypeReg {
			h.Size = 0
			h.Linkname = strings.TrimPrefix(body, "->")
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			_, _ = tw.Write([]byte(body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func arArchive(members map[string][]byte, order []string) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, n := range order {
		data := members[n]
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", n, "0", "0", "0", "100644", len(data))
		b.Write(data)
		if len(data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestInstall(t *testing.T) {
	dir := t.TempDir()
	oldBin, oldMusl := BinDir, isMusl
	BinDir, isMusl = dir, func() bool { return false }
	defer func() { BinDir, isMusl = oldBin, oldMusl }()

	tarball := tgz(t, map[string]string{"pkg-1/": "", "pkg-1/adguardvpn-cli": "#!/bin/sh\necho ag\n", "pkg-1/adguardvpn-cli.sig": "sig"})
	data := tgz(t, map[string]string{
		"./usr/": "", "./usr/sbin/": "", "./usr/sbin/nordvpnd": "daemon", "./usr/bin/nordvpn": "cli",
		"./usr/lib/systemd/system/nordvpn.service": "->/dev/null", "./var/lib/nordvpn/data/servers.dat": "srv",
		"./etc/init.d/nordvpn": "init", "../evil": "x",
	})
	deb := arArchive(map[string][]byte{"debian-binary": []byte("2.0\n"), "control.tar.gz": tgz(t, map[string]string{"./control": "x"}), "data.tar.gz": data},
		[]string{"debian-binary", "control.tar.gz", "data.tar.gz"})
	bin := []byte("\x7fELF dausos")
	files := map[string][]byte{"/ag.tgz": tarball, "/n.deb": deb, "/d": bin, "/bad": []byte("tampered")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	arch := runtime.GOARCH
	ctx := context.Background()
	nop := func(string, string) {}

	ag := &Package{Preset: "adguard", Version: "9.9", Kind: "tgz", Member: "adguardvpn-cli", Arch: map[string]Artifact{arch: {URL: srv.URL + "/ag.tgz", SHA256: sum(tarball)}}}
	if err := Install(ctx, ag, nop); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "adguardvpn-cli")); string(b) != "#!/bin/sh\necho ag\n" {
		t.Fatalf("adguard: %q", b)
	}
	if v := installed(ag); v != "9.9" {
		t.Fatalf("installed version %q", v)
	}

	nord := &Package{Preset: "nordvpn", Version: "6", Kind: "deb", Dir: "nordvpn", Arch: map[string]Artifact{arch: {URL: srv.URL + "/n.deb", SHA256: sum(deb)}}}
	if err := Install(ctx, nord, nop); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nordvpn", "usr", "sbin", "nordvpnd")); string(b) != "daemon" {
		t.Fatalf("nordvpnd: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nordvpn", "var", "lib", "nordvpn", "data", "servers.dat")); string(b) != "srv" {
		t.Fatalf("servers.dat: %q", b)
	}
	for _, p := range []string{"nordvpn/etc", "nordvpn/usr/lib/systemd/system/nordvpn.service", "evil", "../evil"} {
		if _, err := os.Lstat(filepath.Join(dir, p)); err == nil {
			t.Fatalf("%s was installed", p)
		}
	}
	if installed(nord) != "6" {
		t.Fatal("nordvpn not reported installed")
	}
	// a second install replaces the tree
	if err := Install(ctx, nord, nop); err != nil {
		t.Fatal(err)
	}

	ss := &Package{Preset: "surfshark", Version: "1", Kind: "bin", Member: "dausos-cli", Arch: map[string]Artifact{arch: {URL: srv.URL + "/d", SHA256: sum(bin)}}}
	if err := Install(ctx, ss, nop); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "dausos-cli")); err != nil || st.Mode()&0o111 == 0 {
		t.Fatalf("dausos-cli: %v", err)
	}

	bad := &Package{Preset: "x", Version: "1", Kind: "bin", Member: "evil", Arch: map[string]Artifact{arch: {URL: srv.URL + "/bad", SHA256: sum(bin)}}}
	if err := Install(ctx, bad, nop); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("tampered download: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
		t.Fatal("tampered file installed")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".download-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

func TestInstallMuslDeps(t *testing.T) {
	dir := t.TempDir()
	oldBin, oldMusl, oldApk, oldShim := BinDir, isMusl, apkAdd, buildShim
	defer func() { BinDir, isMusl, apkAdd, buildShim = oldBin, oldMusl, oldApk, oldShim }()
	BinDir, isMusl = dir, func() bool { return true }
	var apk []string
	apkAdd = func(_ context.Context, p ...string) error { apk = append(apk, p...); return nil }
	shimBuilt := false
	buildShim = func(context.Context) error {
		shimBuilt = true
		return os.WriteFile(filepath.Join(dir, ShimName), []byte("so"), 0o644)
	}
	data := tgz(t, map[string]string{"./usr/sbin/nordvpnd": "d"})
	deb := arArchive(map[string][]byte{"debian-binary": []byte("2.0\n"), "data.tar.gz": data}, []string{"debian-binary", "data.tar.gz"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(deb) }))
	defer srv.Close()
	p := *Packages["nordvpn"]
	p.Arch = map[string]Artifact{runtime.GOARCH: {URL: srv.URL, SHA256: sum(deb)}}
	if err := Install(context.Background(), &p, func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(apk, " ") != "gcompat libgcc libidn2 libnl3 sqlite-libs libxslt" || !shimBuilt {
		t.Fatalf("apk %v shim %v", apk, shimBuilt)
	}
	if ShimPath() != filepath.Join(dir, ShimName) {
		t.Fatalf("shim path %q", ShimPath())
	}
}

func TestStartInstallState(t *testing.T) {
	dir := t.TempDir()
	oldBin, oldMusl, oldPk := BinDir, isMusl, Packages["surfshark"]
	defer func() { BinDir, isMusl, Packages["surfshark"] = oldBin, oldMusl, oldPk }()
	BinDir, isMusl = dir, func() bool { return false }
	bin := []byte("dausos")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = w.Write(bin)
	}))
	defer srv.Close()
	p := *oldPk
	p.Arch = map[string]Artifact{runtime.GOARCH: {URL: srv.URL, SHA256: sum(bin)}}
	Packages["surfshark"] = &p
	done := make(chan string, 1)
	OnInstalled = func(preset string) { done <- preset }
	defer func() { OnInstalled = nil }()
	if runtime.GOOS != "linux" {
		t.Skip("installs only on Linux")
	}
	if err := StartInstall("surfshark"); err != nil {
		t.Fatal(err)
	}
	if st := State("surfshark"); !st.Busy {
		t.Fatalf("not busy: %+v", st)
	}
	select {
	case got := <-done:
		if got != "surfshark" {
			t.Fatal(got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("install did not finish")
	}
	st := State("surfshark")
	if st.Busy || st.Installed != p.Version || st.Error != "" {
		t.Fatalf("state %+v", st)
	}
	if err := StartInstall("expressvpn"); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

// The pinned downloads must cover the CPUs the RAM-disk image is built for.
func TestPackagesPinned(t *testing.T) {
	for k, p := range Packages {
		if p.Preset != k {
			t.Fatalf("%s: preset %q", k, p.Preset)
		}
		for _, a := range []string{"amd64", "arm64"} {
			art, ok := p.Arch[a]
			if !ok {
				t.Fatalf("%s: no %s download", k, a)
			}
			if len(art.SHA256) != 64 || !strings.HasPrefix(art.URL, "https://") || !strings.Contains(art.URL, p.Version) {
				t.Fatalf("%s/%s: %+v", k, a, art)
			}
		}
	}
}
