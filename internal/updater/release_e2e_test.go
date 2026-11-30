package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/update"
)

type env struct {
	dir  string // the release directory (like the assets of a GitHub release)
	url  string
	sign func([]byte) string
}

// newEnv: a static release directory over HTTP and a fresh release key.
func newEnv(t *testing.T) *env {
	t.Helper()
	relPub, relPriv, _ := ed25519.GenerateKey(rand.Reader)
	t.Cleanup(update.UseReleaseKey(base64.StdEncoding.EncodeToString(relPub)))
	e := &env{dir: t.TempDir(), sign: func(b []byte) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(relPriv, b))
	}}
	hs := httptest.NewServer(http.FileServer(http.Dir(e.dir)))
	t.Cleanup(hs.Close)
	e.url = hs.URL
	t.Setenv("MPVPN_STATE_DIR", t.TempDir())
	return e
}

// publish writes a signed release with the given files into the release
// directory (replacing the previous one).
func (e *env) publish(t *testing.T, version string, files map[string][]byte, bin, iso string) *update.Release {
	t.Helper()
	rel := update.Release{Version: version, Commit: "abc1234", Changelog: "- new feature\n- bug fix", Files: map[string]update.FileInfo{}}
	for n, b := range files {
		sum := sha256.Sum256(b)
		rel.Files[n] = update.FileInfo{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
		if err := os.WriteFile(filepath.Join(e.dir, n), b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if bin != "" {
		rel.Binary = map[string]string{"linux/amd64": bin, "linux/arm64": bin}
	}
	if iso != "" {
		rel.Image = map[string]string{"iso": iso}
	}
	raw, _ := json.MarshalIndent(rel, "", "  ")
	_ = os.WriteFile(filepath.Join(e.dir, "manifest.json"), raw, 0644)
	_ = os.WriteFile(filepath.Join(e.dir, "manifest.json.sig"), []byte(e.sign(raw)+"\n"), 0644)
	return &rel
}

func fakeBinary(version string) []byte {
	return []byte("#!/bin/sh\necho \"mpvpn-pro " + version + " (test)\"\n")
}

func newUpdater(t *testing.T, e *env, current string) *Updater {
	u := New(current, Config{Check: true, URL: e.url})
	u.HintFile = filepath.Join(t.TempDir(), "hint")
	u.verify = filepath.Join(t.TempDir(), "image-verify") // absent: normal install
	exe := filepath.Join(t.TempDir(), "mpvpn-pro")
	if err := os.WriteFile(exe, fakeBinary(current), 0755); err != nil {
		t.Fatal(err)
	}
	u.exe = exe
	u.detectMode()
	return u
}

func TestBinaryUpdate(t *testing.T) {
	e := newEnv(t)
	u := newUpdater(t, e, "2026.11.08.1")
	var restarted atomic.Bool
	u.Restart = func() { restarted.Store(true) }

	// nothing published yet
	if _, err := u.CheckNow(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("want 'HTTP 404', got %v", err)
	}
	e.publish(t, "2026.11.08.2", map[string][]byte{"mpvpn-pro-linux-amd64": fakeBinary("2026.11.08.2")}, "mpvpn-pro-linux-amd64", "")
	st, err := u.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Available || st.Latest != "2026.11.08.2" || !strings.Contains(st.Changelog, "bug fix") || st.Mode != ModeBinary {
		t.Fatalf("state %+v", st)
	}
	hint, _ := os.ReadFile(u.HintFile)
	if !strings.Contains(string(hint), "latest=2026.11.08.2") || !strings.Contains(string(hint), "- new feature") {
		t.Fatalf("hint: %s", hint)
	}
	if err := u.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(u.exe)
	if !bytes.Equal(got, fakeBinary("2026.11.08.2")) {
		t.Fatal("binary not replaced")
	}
	if old, _ := os.ReadFile(u.exe + ".old"); !bytes.Equal(old, fakeBinary("2026.11.08.1")) {
		t.Fatal("no backup of the old binary")
	}
	time.Sleep(2500 * time.Millisecond)
	if !restarted.Load() {
		t.Fatal("service not restarted")
	}
	if st := u.State(); st.Installed != "2026.11.08.2" || st.Available || !st.RestartNeeded {
		t.Fatalf("after install %+v", st)
	}
	// same version again: nothing to do
	if _, err := u.CheckNow(context.Background()); err != nil || u.State().Available {
		t.Fatalf("installed version offered again: %+v %v", u.State(), err)
	}
}

func TestBinaryUpdateRefusesBadFiles(t *testing.T) {
	e := newEnv(t)
	u := newUpdater(t, e, "2026.11.08.1")
	u.Restart = func() { t.Error("restart after a failed update") }
	// binary that reports another version (wrong build) is refused
	e.publish(t, "2026.11.08.3", map[string][]byte{"mpvpn-pro-linux-amd64": fakeBinary("1.0")}, "mpvpn-pro-linux-amd64", "")
	if err := u.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "another version") {
		t.Fatalf("want version mismatch, got %v", err)
	}
	if got, _ := os.ReadFile(u.exe); !bytes.Equal(got, fakeBinary("2026.11.08.1")) {
		t.Fatal("binary replaced despite failure")
	}
	// file changed on the server after publishing: checksum mismatch
	e.publish(t, "2026.11.08.4", map[string][]byte{"mpvpn-pro-linux-amd64": fakeBinary("2026.11.08.4")}, "mpvpn-pro-linux-amd64", "")
	_ = os.WriteFile(filepath.Join(e.dir, "mpvpn-pro-linux-amd64"), fakeBinary("2026.11.08.X"), 0644)
	if err := u.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("want sha256 mismatch, got %v", err)
	}
	// manifest signed with another key: refused
	_ = os.WriteFile(filepath.Join(e.dir, "manifest.json.sig"), []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))), 0644)
	if _, err := u.CheckNow(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("want signature error, got %v", err)
	}
}

// fakeDisk lays out /sys/class/block for disk "fd" with partition "fd1".
func fakeDisk(t *testing.T, u *Updater, sectors int, ro bool) string {
	sys := t.TempDir()
	disk := filepath.Join(sys, "devices", "fd")
	_ = os.MkdirAll(filepath.Join(disk, "fd1"), 0755)
	_ = os.WriteFile(filepath.Join(disk, "size"), []byte(itoa(sectors)+"\n"), 0644)
	r := "0"
	if ro {
		r = "1"
	}
	_ = os.WriteFile(filepath.Join(disk, "ro"), []byte(r+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(disk, "fd1", "partition"), []byte("1\n"), 0644)
	_ = os.Symlink(disk, filepath.Join(sys, "fd"))
	_ = os.Symlink(filepath.Join(disk, "fd1"), filepath.Join(sys, "fd1"))
	u.sysBlock = sys
	dev := filepath.Join(t.TempDir(), "disk.img")
	_ = os.WriteFile(dev, make([]byte, sectors*512), 0644)
	old := openDevice
	openDevice = func(path string) (*os.File, error) {
		if path != "/dev/fd" {
			t.Errorf("opened %s, want /dev/fd", path)
		}
		return os.OpenFile(dev, os.O_RDWR, 0)
	}
	t.Cleanup(func() { openDevice = old })
	return dev
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestImageUpdate(t *testing.T) {
	e := newEnv(t)
	u := newUpdater(t, e, "2026.11.08.1")
	u.tmpDir = t.TempDir()
	dev := fakeDisk(t, u, 64, false)
	iso := bytes.Repeat([]byte("MPVPNISO"), 2048) // 16 KiB
	e.publish(t, "2026.11.08.2", map[string][]byte{"mpvpn-x86_64.iso": iso, "mpvpn-pro-linux-amd64": fakeBinary("2026.11.08.2")}, "mpvpn-pro-linux-amd64", "mpvpn-x86_64.iso")

	// unsigned/private image: never overwritten
	_ = os.WriteFile(u.verify, []byte("status=unsigned\ndevice=/dev/fd1\n"), 0644)
	st, _ := u.CheckNow(context.Background())
	if st.Mode != ModeManual || !st.Available {
		t.Fatalf("unsigned image: %+v", st)
	}
	if err := u.Apply(context.Background()); err == nil {
		t.Fatal("unsigned image overwritten")
	}
	// CD: manual
	_ = os.WriteFile(u.verify, []byte("status=ok\ndevice=/dev/sr0\n"), 0644)
	_ = os.Symlink(filepath.Join(u.sysBlock, "devices", "fd"), filepath.Join(u.sysBlock, "sr0"))
	if st, _ := u.CheckNow(context.Background()); st.Mode != ModeManual || !strings.Contains(st.Note, "CD") {
		t.Fatalf("cd: %+v", st)
	}
	// signed image on a USB stick (partition fd1 → disk fd)
	_ = os.WriteFile(u.verify, []byte("status=ok\ndevice=/dev/fd1\nversion=2026.11.08.1\n"), 0644)
	st, _ = u.CheckNow(context.Background())
	if st.Mode != ModeImage || st.Target != "/dev/fd" {
		t.Fatalf("usb: %+v", st)
	}
	if err := u.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dev)
	if !bytes.Equal(got[:len(iso)], iso) {
		t.Fatal("image not written")
	}
	if st := u.State(); st.Installed != "2026.11.08.2" || !st.RebootNeeded || st.Available {
		t.Fatalf("after image write: %+v", st)
	}
	// binary untouched on the RAM-disk
	if b, _ := os.ReadFile(u.exe); !bytes.Equal(b, fakeBinary("2026.11.08.1")) {
		t.Fatal("binary replaced on the RAM-disk")
	}
}

func TestImageTooSmall(t *testing.T) {
	e := newEnv(t)
	u := newUpdater(t, e, "2026.11.08.1")
	u.tmpDir = t.TempDir()
	fakeDisk(t, u, 8, false) // 4 KiB
	e.publish(t, "2026.11.08.2", map[string][]byte{"mpvpn-x86_64.iso": bytes.Repeat([]byte("x"), 16384)}, "", "mpvpn-x86_64.iso")
	_ = os.WriteFile(u.verify, []byte("status=ok\ndevice=/dev/fd\n"), 0644)
	if err := u.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "too small") {
		t.Fatalf("want too small, got %v", err)
	}
}

func TestAutoInstall(t *testing.T) {
	e := newEnv(t)
	u := newUpdater(t, e, "2026.11.08.1")
	done := make(chan struct{})
	u.Restart = func() { close(done) }
	e.publish(t, "2026.11.09.1", map[string][]byte{"mpvpn-pro-linux-amd64": fakeBinary("2026.11.09.1")}, "mpvpn-pro-linux-amd64", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u.Start(ctx)
	u.Configure(Config{Check: true, Auto: true, URL: e.url}) // wakes the loop
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("auto install did not happen: %+v", u.State())
	}
	if b, _ := os.ReadFile(u.exe); !bytes.Equal(b, fakeBinary("2026.11.09.1")) {
		t.Fatal("not installed")
	}
}
