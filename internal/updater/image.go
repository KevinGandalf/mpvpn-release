package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/KevinGandalf/mpvpn-Full/internal/update"
)

// readKV reads a key=value file (mpvpn-verify result).
func readKV(path string) map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok {
			m[k] = v
		}
	}
	return m
}

// RAM-disk: the image (and with it this binary) is replaced on the boot
// medium; elsewhere the executable itself.
func (u *Updater) detectMode() {
	mode, target, note := ModeBinary, u.exe, ""
	if kv := readKV(u.verify); kv != nil {
		mode, target, note = u.imageTarget(kv)
	} else if fileExists(u.packaged) {
		// The binary belongs to a package: replacing it behind the package
		// manager's back would be undone or mixed up by the next upgrade.
		mode, target, note = ModeManual, "", "installed as an OpenWrt package – install the new mpvpn package"
	} else if dir := filepath.Dir(u.exe); !writableDir(dir) {
		mode, note = ModeManual, dir+" is not writable"
	}
	u.set(func(s *State) { s.Mode, s.Target, s.Note = mode, target, note })
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return p != "" && err == nil
}

func writableDir(dir string) bool {
	f, err := os.CreateTemp(dir, ".mpvpn-update-probe-")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	_ = os.Remove(name)
	return true
}

func (u *Updater) imageTarget(kv map[string]string) (string, string, string) {
	dev := kv["device"]
	switch {
	case kv["status"] != "ok":
		return ModeManual, "", "boot medium not verified as a signed release image (" + kv["status"] + ") – a private or network image is never overwritten; download the new image yourself"
	case dev == "":
		return ModeManual, "", "booted without medium (PXE) – replace vmlinuz/initramfs on the boot server"
	}
	disk, err := u.wholeDisk(dev)
	if err != nil {
		return ModeManual, "", err.Error()
	}
	name := filepath.Base(disk)
	if strings.HasPrefix(name, "sr") {
		return ModeManual, "", "booted from CD/ISO (" + disk + ", read-only) – attach the new ISO"
	}
	if ro, _ := os.ReadFile(filepath.Join(u.sysBlock, name, "ro")); strings.TrimSpace(string(ro)) == "1" {
		return ModeManual, "", disk + " is read-only"
	}
	return ModeImage, disk, "new image is written to " + disk + ", active after a reboot"
}

// wholeDisk maps a partition (sda1) to its disk (sda); a disk maps to itself.
func (u *Updater) wholeDisk(dev string) (string, error) {
	name := filepath.Base(dev)
	sys := filepath.Join(u.sysBlock, name)
	if _, err := os.Stat(sys); err != nil {
		return "", fmt.Errorf("boot device %s unknown", dev)
	}
	if _, err := os.Stat(filepath.Join(sys, "partition")); err == nil {
		real, err := filepath.EvalSymlinks(sys)
		if err != nil {
			return "", err
		}
		name = filepath.Base(filepath.Dir(real))
	}
	return "/dev/" + name, nil
}

func (u *Updater) diskSize(disk string) int64 {
	b, err := os.ReadFile(filepath.Join(u.sysBlock, filepath.Base(disk), "size"))
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n * 512
}

// memAvailable from /proc/meminfo (the image is downloaded into RAM).
func memAvailable() int64 {
	kv, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(string(kv), "\n") {
		if strings.HasPrefix(l, "MemAvailable:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				n, _ := strconv.ParseInt(f[1], 10, 64)
				return n << 10
			}
		}
	}
	return -1
}

// openDevice is replaced in tests (a file stands in for the disk).
var openDevice = func(path string) (*os.File, error) {
	// O_EXCL: refuse a block device that is mounted or otherwise in use.
	return os.OpenFile(path, os.O_RDWR|syscall.O_EXCL, 0)
}

func (u *Updater) applyImage(ctx context.Context, rel *update.Release) error {
	name := rel.Image["iso"]
	if name == "" {
		return fmt.Errorf("release %s has no image", rel.Version)
	}
	st := u.State()
	disk := st.Target
	size := rel.Files[name].Size
	if ds := u.diskSize(disk); ds > 0 && ds < size {
		return fmt.Errorf("%s is too small for the new image (%d < %d bytes)", disk, ds, size)
	}
	if m := memAvailable(); m >= 0 && m < size+(64<<20) {
		return fmt.Errorf("not enough free RAM to download the image (%d MB needed, %d MB free)", (size+(64<<20))>>20, m>>20)
	}
	tmp, err := os.CreateTemp(u.tmpDir, "mpvpn-image-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpName)
	if err := u.download(ctx, rel, name, tmpName); err != nil {
		return err
	}
	u.set(func(s *State) { s.Busy, s.Done, s.Total = "installing", 0, size })
	if err := writeImage(tmpName, disk, rel.Files[name].SHA256, size, func(n int64) {
		u.set(func(s *State) { s.Done = n })
	}); err != nil {
		return err
	}
	u.set(func(s *State) {
		s.Installed, s.Available, s.RebootNeeded = rel.Version, false, true
	})
	slog.Info("update: new image written – reboot to start it", "version", rel.Version, "device", disk)
	return nil
}

// writeImage copies src onto the device, flushes it and reads it back.
func writeImage(src, disk, wantSHA string, size int64, prog func(int64)) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := openDevice(disk)
	if err != nil {
		return fmt.Errorf("open %s: %w (mounted or in use?)", disk, err)
	}
	defer out.Close()
	buf := make([]byte, 4<<20)
	var n int64
	for {
		k, rerr := in.Read(buf)
		if k > 0 {
			if _, err := out.WriteAt(buf[:k], n); err != nil {
				return fmt.Errorf("write %s at %d: %w – the boot medium is now INCOMPLETE, rewrite it before rebooting", disk, n, err)
			}
			n += int64(k)
			prog(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if n != size {
		return fmt.Errorf("wrote %d of %d bytes", n, size)
	}
	if err := out.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", disk, err)
	}
	dropCache(out)
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(out, 0, size)); err != nil {
		return fmt.Errorf("read back %s: %w", disk, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("read back of %s does not match the image – do NOT reboot, retry the update", disk)
	}
	return nil
}
