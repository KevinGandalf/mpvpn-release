package fremd

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Installing the providers' clients from the admin UI (docs/fremd-client.md).
//
// MPVPN downloads a fixed version of each client from the provider's own
// release location and checks it against a SHA-256 written into MPVPN. The
// sums were taken from the provider's signed release data when the version
// was added: AdGuard's PGP signature of the program (key 28645AC9…235E2EC6),
// NordVPN's signed Debian repository (InRelease, key BC5480EF…5C964CA1 →
// Packages → SHA256), Surfshark's SHA256SUMS of the dausos-cli release. A
// file that does not match is not installed. New versions come with MPVPN
// updates.

// Artifact is one download of a package for one CPU.
type Artifact struct {
	URL    string
	SHA256 string
}

// Package is a client MPVPN can install.
type Package struct {
	Preset  string
	Name    string // shown in the admin UI
	Version string
	// Kind: "tgz" (one program from a .tar.gz), "deb" (Debian package,
	// unpacked below BinDir/<Dir>), "bin" (the program itself).
	Kind   string
	Member string // tgz/bin: the program's file name
	Dir    string // deb: directory below BinDir
	// Glibc: the program is linked against glibc; on musl (Alpine) it needs
	// gcompat and the Alpine packages in Apk.
	Glibc bool
	Apk   []string
	Shim  bool // needs the glibc shim (nordvpn)
	Arch  map[string]Artifact
}

// Packages are the clients MPVPN can install, by preset.
var Packages = map[string]*Package{
	"adguard": {
		Preset: "adguard", Name: "AdGuard VPN CLI", Version: "1.9.3", Kind: "tgz", Member: "adguardvpn-cli",
		Arch: map[string]Artifact{
			"amd64": {URL: "https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/v1.9.3/adguardvpn-cli-1.9.3-linux-x86_64.tar.gz", SHA256: "4ef1033eba2dfbfdafd80e6835048aac867a475ad01d11094dd6aefc032d1320"},
			"arm64": {URL: "https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/v1.9.3/adguardvpn-cli-1.9.3-linux-aarch64.tar.gz", SHA256: "98672fbe6c6f419063eeedd0a78a5c4c8ae661c485d3614f3f4b78848f8a3300"},
			"arm":   {URL: "https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/v1.9.3/adguardvpn-cli-1.9.3-linux-armv7.tar.gz", SHA256: "68ba21fa4b30d6ab01cb5a8550ae94c23bcc5af432b2f6cf683d556ba6c4ce36"},
		},
	},
	"nordvpn": {
		Preset: "nordvpn", Name: "NordVPN", Version: "6.2.0", Kind: "deb", Dir: "nordvpn", Glibc: true, Shim: true,
		Apk: []string{"gcompat", "libgcc", "libidn2", "libnl3", "sqlite-libs", "libxslt"},
		Arch: map[string]Artifact{
			"amd64": {URL: "https://repo.nordvpn.com/deb/nordvpn/debian/pool/main/n/nordvpn/nordvpn_6.2.0_amd64.deb", SHA256: "5391fdf10fe5fcf4044e12379c9dcea7856585c952841caf69f17a6292bd1899"},
			"arm64": {URL: "https://repo.nordvpn.com/deb/nordvpn/debian/pool/main/n/nordvpn/nordvpn_6.2.0_arm64.deb", SHA256: "a4846b45923dda5163b82ffc34ba7291604d12e34db5e866d166a9791bcda25b"},
		},
	},
	"surfshark": {
		Preset: "surfshark", Name: "Surfshark Dausos (dausos-cli)", Version: "1.1.0", Kind: "bin", Member: "dausos-cli", Glibc: true,
		Apk: []string{"gcompat"},
		Arch: map[string]Artifact{
			"amd64": {URL: "https://github.com/surfshark/dausos-cli/releases/download/v1.1.0/dausos-cli-v1.1.0-linux-amd64", SHA256: "282fb9ae571b9f2ed625cc8c4b5fe38facb3ff33384eca054ddd387808bb644a"},
			"arm64": {URL: "https://github.com/surfshark/dausos-cli/releases/download/v1.1.0/dausos-cli-v1.1.0-linux-arm64", SHA256: "143a947b995a1478b0a925ee86d21551d8642371026fe81a7a2ba18bc959e8cb"},
		},
	},
}

// maxDownload caps a download (the NordVPN package is about 45 MB).
const maxDownload = 200 << 20

// PackageState is what the admin UI shows for one client.
type PackageState struct {
	Preset    string `json:"preset"`
	Name      string `json:"name"`
	Version   string `json:"version"`             // the version MPVPN installs
	Installed string `json:"installed,omitempty"` // installed version ("unknown": installed by hand)
	Supported bool   `json:"supported"`           // a download exists for this CPU
	Busy      bool   `json:"busy,omitempty"`
	Step      string `json:"step,omitempty"`
	Error     string `json:"error,omitempty"`
}

var inst = struct {
	sync.Mutex
	busy map[string]string // preset → step
	errs map[string]string
}{busy: map[string]string{}, errs: map[string]string{}}

// OnInstalled is called after a client was installed (main: retry the
// uplinks that could not start without it).
var OnInstalled func(preset string)

// installed reports the installed version of a package ("" = none).
func installed(p *Package) string {
	var prog string
	switch p.Kind {
	case "deb":
		prog = filepath.Join(BinDir, p.Dir, "usr", "sbin", "nordvpnd")
	default:
		prog = filepath.Join(BinDir, p.Member)
	}
	if !fileExists(prog) {
		return ""
	}
	if b, err := os.ReadFile(versionFile(p)); err == nil {
		return strings.TrimSpace(string(b))
	}
	return "unknown"
}

func versionFile(p *Package) string { return filepath.Join(BinDir, "."+p.Preset+".version") }

// States lists the installable clients.
func States() []PackageState {
	out := []PackageState{}
	for _, k := range []string{"adguard", "nordvpn", "surfshark"} {
		out = append(out, State(k))
	}
	return out
}

// State of one installable client.
func State(preset string) PackageState {
	p := Packages[preset]
	if p == nil {
		return PackageState{Preset: preset}
	}
	_, ok := p.Arch[runtime.GOARCH]
	st := PackageState{Preset: preset, Name: p.Name, Version: p.Version, Installed: installed(p), Supported: ok && runtime.GOOS == "linux"}
	inst.Lock()
	if s, b := inst.busy[preset]; b {
		st.Busy, st.Step = true, s
	}
	st.Error = inst.errs[preset]
	inst.Unlock()
	return st
}

func setStep(preset, step string) {
	inst.Lock()
	inst.busy[preset] = step
	inst.Unlock()
	slog.Info("client install", "preset", preset, "step", step)
}

// StartInstall installs a client in the background; State reports progress.
func StartInstall(preset string) error {
	p := Packages[preset]
	if p == nil {
		return fmt.Errorf("no installer for %q", preset)
	}
	if _, ok := p.Arch[runtime.GOARCH]; !ok || runtime.GOOS != "linux" {
		return fmt.Errorf("%s: no download for %s/%s", p.Name, runtime.GOOS, runtime.GOARCH)
	}
	inst.Lock()
	if _, b := inst.busy[preset]; b {
		inst.Unlock()
		return nil
	}
	inst.busy[preset] = "start"
	delete(inst.errs, preset)
	inst.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		err := Install(ctx, p, setStep)
		inst.Lock()
		delete(inst.busy, preset)
		if err != nil {
			inst.errs[preset] = err.Error()
		}
		inst.Unlock()
		if err != nil {
			slog.Error("client install failed", "preset", preset, "error", err)
			return
		}
		slog.Info("client installed", "preset", preset, "version", p.Version)
		if OnInstalled != nil {
			OnInstalled(preset)
		}
	}()
	return nil
}

// httpClient downloads the clients (a variable for tests).
var httpClient = &http.Client{Timeout: 15 * time.Minute}

// Install downloads, checks and installs a package (synchronously).
func Install(ctx context.Context, p *Package, step func(preset, step string)) error {
	a, ok := p.Arch[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("%s: no download for %s", p.Name, runtime.GOARCH)
	}
	if err := os.MkdirAll(BinDir, 0o755); err != nil {
		return err
	}
	if p.Glibc && isMusl() {
		step(p.Preset, "apk")
		if err := apkAdd(ctx, p.Apk...); err != nil {
			return fmt.Errorf("installing %s: %w", strings.Join(p.Apk, " "), err)
		}
	}
	step(p.Preset, "download")
	tmp, err := download(ctx, a)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	step(p.Preset, "install")
	switch p.Kind {
	case "tgz":
		err = installFromTgz(tmp, p.Member, filepath.Join(BinDir, p.Member))
	case "bin":
		err = installFile(tmp, filepath.Join(BinDir, p.Member))
	case "deb":
		err = installDeb(tmp, filepath.Join(BinDir, p.Dir))
	default:
		err = fmt.Errorf("unknown package kind %q", p.Kind)
	}
	if err != nil {
		return err
	}
	if p.Shim && isMusl() && ShimPath() == "" {
		step(p.Preset, "shim")
		if err := buildShim(ctx); err != nil {
			return fmt.Errorf("glibc shim: %w", err)
		}
	}
	return os.WriteFile(versionFile(p), []byte(p.Version+"\n"), 0o644)
}

// download fetches a.URL into a temporary file and checks its SHA-256.
func download(ctx context.Context, a Artifact) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "mpvpn")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", a.URL, resp.StatusCode)
	}
	f, err := os.CreateTemp(BinDir, ".download-*")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxDownload+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxDownload {
		err = errors.New("download too large")
	}
	if err == nil {
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, a.SHA256) {
			err = fmt.Errorf("checksum mismatch for %s: got %s, want %s – not installed", path.Base(a.URL), got, a.SHA256)
		}
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// installFile copies src to dst (mode 0755) through a temporary file.
func installFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeAtomic(dst, in, 0o755)
}

func writeAtomic(dst string, r io.Reader, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".new-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(r, maxDownload))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), mode)
	}
	if err == nil {
		err = os.Rename(f.Name(), dst)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// installFromTgz installs the file named member (in any directory of the
// archive) to dst.
func installFromTgz(archive, member, dst string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s not in the archive", member)
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg && path.Base(h.Name) == member {
			return writeAtomic(dst, tr, 0o755)
		}
	}
}

// installDeb unpacks the usr/ and var/ trees of a Debian package's data.tar.gz
// into dir (replacing an older copy). Links and devices are skipped.
func installDeb(deb, dir string) error {
	f, err := os.Open(deb)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := arMember(bufio.NewReader(f), "data.tar.gz")
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(data)
	if err != nil {
		return err
	}
	tmp := dir + ".new"
	_ = os.RemoveAll(tmp)
	if err := untar(tar.NewReader(gz), tmp, []string{"usr/", "var/"}); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	old := dir + ".old"
	_ = os.RemoveAll(old)
	if _, err := os.Stat(dir); err == nil {
		if err := os.Rename(dir, old); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	_ = os.RemoveAll(old)
	return nil
}

// arMember returns the reader positioned at the named member of an ar archive.
func arMember(r *bufio.Reader, name string) (io.Reader, error) {
	magic := make([]byte, 8)
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != "!<arch>\n" {
		return nil, errors.New("not a Debian package")
	}
	hdr := make([]byte, 60)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			return nil, fmt.Errorf("%s not in the package", name)
		}
		n := strings.TrimRight(strings.TrimSpace(string(hdr[0:16])), "/")
		var size int64
		if _, err := fmt.Sscan(strings.TrimSpace(string(hdr[48:58])), &size); err != nil || size < 0 {
			return nil, errors.New("broken Debian package")
		}
		if n == name {
			return io.LimitReader(r, size), nil
		}
		if _, err := r.Discard(int(size + size%2)); err != nil {
			return nil, err
		}
	}
}

// untar writes the regular files and directories below the given prefixes.
func untar(tr *tar.Reader, dir string, prefixes []string) error {
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if name == "." || strings.HasPrefix(name, "../") || name == ".." || path.IsAbs(name) {
			continue
		}
		keep := false
		for _, p := range prefixes {
			if strings.HasPrefix(name+"/", p) {
				keep = true
			}
		}
		if !keep {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			if err := writeAtomic(dst, tr, mode); err != nil {
				return err
			}
		}
	}
}

// isMusl: the system C library is musl (Alpine).
var isMusl = func() bool {
	m, _ := filepath.Glob("/lib/ld-musl-*.so.1")
	return len(m) > 0
}

// apkAdd installs Alpine packages (already installed ones are kept).
var apkAdd = func(ctx context.Context, pkgs ...string) error {
	if len(pkgs) == 0 {
		return nil
	}
	out, err := exec.CommandContext(ctx, "apk", append([]string{"add", "--no-interactive"}, pkgs...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("apk add: %v: %s", err, lastLine(string(out)))
	}
	return nil
}

// ShimPath is the installed glibc shim ("" = none).
func ShimPath() string {
	for _, p := range []string{filepath.Join(BinDir, ShimName), filepath.Join("/usr/lib/mpvpn", ShimName)} {
		if fileExists(p) {
			return p
		}
	}
	return ""
}

// buildShim compiles the glibc shim (glibcShimSource) with the system's C
// compiler; gcc and musl-dev are added for that and removed again.
var buildShim = func(ctx context.Context) error {
	src := filepath.Join(BinDir, ".glibcshim.c")
	if err := os.WriteFile(src, []byte(glibcShimSource), 0o644); err != nil {
		return err
	}
	defer os.Remove(src)
	added := false
	if _, err := exec.LookPath("gcc"); err != nil {
		if out, err := exec.CommandContext(ctx, "apk", "add", "--no-interactive", "--virtual", ".mpvpn-shim-build", "gcc", "musl-dev").CombinedOutput(); err != nil {
			return fmt.Errorf("apk add gcc musl-dev: %v: %s", err, lastLine(string(out)))
		}
		added = true
	}
	out, err := exec.CommandContext(ctx, "gcc", "-shared", "-fPIC", "-O2", "-o", filepath.Join(BinDir, ShimName), src).CombinedOutput()
	if added {
		_ = exec.Command("apk", "del", "--no-interactive", ".mpvpn-shim-build").Run()
	}
	if err != nil {
		return fmt.Errorf("gcc: %v: %s", err, lastLine(string(out)))
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
