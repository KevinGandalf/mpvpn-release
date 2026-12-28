// Package updater checks the signed releases (GitHub, or a mirror) for
// a newer signed release, shows it (admin UI, CLI, login) and installs it:
//
//   - normal install: replace the mpvpn-pro binary, restart the service
//   - RAM-disk image booted from a writable medium (USB stick, qcow2): write
//     the new image to the boot device, active after the next reboot
//   - otherwise (CD, PXE, private/unsigned image): show the update only
//
// Every manifest is checked against the release key (Ed25519) and every file
// against the SHA-256 in that signed manifest before anything is replaced.
package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/update"
)

// DefaultURL is the newest release of the open-source project: GitHub serves
// every asset of the latest release under this path. Only signed releases are
// installed (manifest.json.sig, per-file SHA-256).
const DefaultURL = "https://github.com/KevinGandalf/mpvpn-release/releases/latest/download"

// Config is the updates section (live: Configure).
type Config struct {
	Check    bool          // look for new versions
	Auto     bool          // install them without asking
	URL      string        // release directory ("" = DefaultURL)
	Interval time.Duration // between checks (default 6h)
}

// Modes of installing.
const (
	ModeBinary = "binary" // replace the executable
	ModeImage  = "image"  // write the RAM-disk image to the boot device
	ModeManual = "manual" // only show the update
)

// State is what the admin UI, CLI and login hint show.
type State struct {
	Enabled       bool      `json:"enabled"`
	Auto          bool      `json:"auto"`
	Current       string    `json:"current"`
	Latest        string    `json:"latest,omitempty"`
	Available     bool      `json:"available"`
	Published     string    `json:"published,omitempty"`
	Commit        string    `json:"commit,omitempty"`
	Changelog     string    `json:"changelog,omitempty"`
	CheckedAt     time.Time `json:"checked_at,omitzero"`
	Error         string    `json:"error,omitempty"`
	Busy          string    `json:"busy,omitempty"` // checking | downloading | verifying | installing
	Done          int64     `json:"done,omitempty"`
	Total         int64     `json:"total,omitempty"`
	Mode          string    `json:"mode"`
	Target        string    `json:"target,omitempty"`
	Note          string    `json:"note,omitempty"`
	Installed     string    `json:"installed,omitempty"` // version written, waiting for restart/reboot
	RebootNeeded  bool      `json:"reboot_needed,omitempty"`
	RestartNeeded bool      `json:"restart_needed,omitempty"`
	// RolledBack: this version was installed but did not start and was
	// rolled back; it is not installed automatically again.
	RolledBack string `json:"rolled_back,omitempty"`
}

// Updater is safe for concurrent use.
type Updater struct {
	mu  sync.Mutex
	st  State
	cfg Config
	rel *update.Release

	// Restart is called after a binary was replaced (main: SIGTERM, the
	// service manager starts the new binary).
	Restart func()
	// HintFile receives a short status for the login hint ("": none).
	HintFile string
	// Watch starts the rollback watchdog after a binary update (nil: none).
	Watch func(exe, version string)

	exe      string
	verify   string // RAM-disk image check result (/run/mpvpn/image-verify)
	sysBlock string
	packaged string // exists when a distribution package owns the binary
	tmpDir   string
	client   *http.Client
	applying sync.Mutex
	wake     chan struct{}
}

// New prepares an updater for the running version.
func New(current string, cfg Config) *Updater {
	exe, _ := os.Executable()
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	u := &Updater{cfg: cfg, exe: exe, verify: "/run/mpvpn/image-verify", sysBlock: "/sys/class/block", packaged: "/usr/lib/mpvpn/packaged",
		tmpDir: os.TempDir(), client: &http.Client{}, wake: make(chan struct{}, 1), HintFile: "/run/mpvpn-update"}
	u.st = State{Current: current, Enabled: cfg.Check, Auto: cfg.Auto, RolledBack: LastRollback(exe)}
	u.detectMode()
	return u
}

// Configure applies changed settings (live).
func (u *Updater) Configure(cfg Config) {
	u.mu.Lock()
	changed := cfg.Check && (!u.cfg.Check || cfg.URL != u.cfg.URL || (cfg.Auto && !u.cfg.Auto))
	u.cfg = cfg
	u.st.Enabled, u.st.Auto = cfg.Check, cfg.Auto
	if !cfg.Check {
		u.st.Available, u.st.Latest, u.st.Changelog, u.st.Error = false, "", "", ""
		u.rel = nil
	}
	autoNow := cfg.Auto && u.st.Available && u.st.Latest != u.st.RolledBack
	u.mu.Unlock()
	u.writeHint()
	if changed || autoNow {
		select {
		case u.wake <- struct{}{}:
		default:
		}
	}
}

// State returns a copy of the current state.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.st
}

func (u *Updater) set(f func(*State)) {
	u.mu.Lock()
	f(&u.st)
	u.mu.Unlock()
}

func (u *Updater) base() string {
	u.mu.Lock()
	url := u.cfg.URL
	u.mu.Unlock()
	if url == "" {
		url = DefaultURL
	}
	return strings.TrimRight(url, "/")
}

// get fetches name from the release directory (base/manifest.json,
// base/manifest.json.sig, base/<file>). Releases are static files – GitHub
// release assets by default – and need no account, key or machine ID.
func (u *Updater) get(ctx context.Context, name string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base()+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update server unreachable: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("update server: %s: HTTP %d", name, resp.StatusCode)
	}
	return resp, nil
}

func (u *Updater) readSmall(ctx context.Context, name string) ([]byte, error) {
	resp, err := u.get(ctx, name)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// CheckNow asks the update server for the current release.
func (u *Updater) CheckNow(ctx context.Context) (State, error) {
	u.set(func(s *State) {
		if s.Busy == "" {
			s.Busy = "checking"
		}
	})
	rel, err := u.fetchManifest(ctx)
	u.mu.Lock()
	if u.st.Busy == "checking" {
		u.st.Busy = ""
	}
	u.st.CheckedAt = time.Now().UTC()
	if err != nil {
		u.st.Error = err.Error()
	} else {
		u.st.Error = ""
		u.rel = rel
		u.st.Latest, u.st.Published, u.st.Commit, u.st.Changelog = rel.Version, rel.Published, rel.Commit, rel.Changelog
		u.st.Available = update.Newer(rel.Version, u.st.Current) && u.st.Installed != rel.Version
	}
	st := u.st
	u.mu.Unlock()
	u.detectMode()
	u.writeHint()
	if err == nil && st.Available {
		slog.Info("update: new version available", "current", st.Current, "latest", st.Latest, "mode", u.State().Mode)
	}
	return u.State(), err
}

func (u *Updater) fetchManifest(ctx context.Context) (*update.Release, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := u.readSmall(ctx, "manifest.json")
	if err != nil {
		return nil, err
	}
	sig, err := u.readSmall(ctx, "manifest.json.sig")
	if err != nil {
		return nil, err
	}
	return update.ParseRelease(raw, strings.TrimSpace(string(sig)))
}

// Apply installs the newest release (checking first if needed).
func (u *Updater) Apply(ctx context.Context) error {
	if !u.applying.TryLock() {
		return errors.New("an update is already being installed")
	}
	defer u.applying.Unlock()
	err := u.apply(ctx)
	u.set(func(s *State) {
		s.Busy, s.Done, s.Total = "", 0, 0
		if err != nil {
			s.Error = err.Error()
		} else {
			s.Error = ""
		}
	})
	u.writeHint()
	if err != nil {
		slog.Warn("update: install failed", "error", err)
	}
	return err
}

func (u *Updater) apply(ctx context.Context) error {
	if _, err := u.CheckNow(ctx); err != nil {
		return err
	}
	u.mu.Lock()
	rel, st := u.rel, u.st
	u.mu.Unlock()
	if !st.Available {
		return fmt.Errorf("no newer version (installed %s, latest %s)", st.Current, st.Latest)
	}
	switch st.Mode {
	case ModeBinary:
		return u.applyBinary(ctx, rel)
	case ModeImage:
		return u.applyImage(ctx, rel)
	default:
		return fmt.Errorf("no automatic install here: %s", st.Note)
	}
}

// download fetches name into dst and checks it against the signed manifest.
func (u *Updater) download(ctx context.Context, rel *update.Release, name, dst string) error {
	fi := rel.Files[name]
	u.set(func(s *State) { s.Busy, s.Done, s.Total = "downloading", 0, fi.Size })
	resp, err := u.get(ctx, name)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	pw := &progress{u: u}
	_, err = io.Copy(io.MultiWriter(f, pw), io.LimitReader(resp.Body, fi.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	u.set(func(s *State) { s.Busy = "verifying" })
	return rel.CheckFile(name, dst)
}

type progress struct{ u *Updater }

func (p *progress) Write(b []byte) (int, error) {
	p.u.set(func(s *State) { s.Done += int64(len(b)) })
	return len(b), nil
}

func (u *Updater) applyBinary(ctx context.Context, rel *update.Release) error {
	name := rel.Binary[runtime.GOOS+"/"+runtime.GOARCH]
	if name == "" {
		return fmt.Errorf("release %s has no binary for %s/%s", rel.Version, runtime.GOOS, runtime.GOARCH)
	}
	newPath := u.exe + ".new"
	defer os.Remove(newPath)
	if err := u.download(ctx, rel, name, newPath); err != nil {
		return err
	}
	if err := os.Chmod(newPath, 0755); err != nil {
		return err
	}
	// The new binary must start (right architecture, not truncated).
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	out, err := exec.CommandContext(tctx, newPath, "-version").CombinedOutput()
	cancel()
	if err != nil || !strings.Contains(string(out), rel.Version) {
		return fmt.Errorf("new binary does not run or reports another version: %v %s", err, strings.TrimSpace(string(out)))
	}
	u.set(func(s *State) { s.Busy = "installing" })
	old := u.exe + ".old"
	_ = os.Remove(old)
	if err := os.Link(u.exe, old); err != nil {
		slog.Warn("update: no backup of the old binary", "error", err)
	}
	u.mu.Lock()
	from := u.st.Current
	u.mu.Unlock()
	if err := writePending(u.exe, rel.Version, from); err != nil {
		slog.Warn("update: cannot arm the rollback", "error", err)
	}
	if err := os.Rename(newPath, u.exe); err != nil {
		_ = os.Remove(pendingPath(u.exe))
		return fmt.Errorf("replace %s: %w", u.exe, err)
	}
	u.set(func(s *State) {
		s.Installed, s.Available, s.RestartNeeded = rel.Version, false, true
	})
	slog.Info("update: binary replaced", "version", rel.Version, "path", u.exe, "backup", old)
	if u.Watch != nil {
		u.Watch(u.exe, rel.Version)
	}
	if u.Restart != nil {
		go func() {
			time.Sleep(2 * time.Second) // let the API answer reach the browser
			u.Restart()
		}()
	}
	return nil
}

// Start runs the periodic check (and auto-install) until ctx ends.
func (u *Updater) Start(ctx context.Context) {
	u.writeHint()
	go func() {
		delay := time.Minute // uplinks and license come up first
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			case <-u.wake:
			}
			u.mu.Lock()
			cfg := u.cfg
			u.mu.Unlock()
			delay = cfg.Interval
			if delay <= 0 {
				delay = 6 * time.Hour
			}
			delay += time.Duration(rand.Int64N(int64(delay / 10))) // spread the boxes
			if !cfg.Check {
				continue
			}
			st, err := u.CheckNow(ctx)
			if err != nil {
				slog.Debug("update: check failed", "error", err)
				continue
			}
			if cfg.Auto && st.Available && st.Mode != ModeManual && st.Busy == "" && st.Latest != st.RolledBack {
				slog.Info("update: installing automatically", "version", st.Latest, "mode", st.Mode)
				_ = u.Apply(ctx)
			}
		}
	}()
}

// writeHint keeps the login hint file in sync (key=value, changelog last).
func (u *Updater) writeHint() {
	if u.HintFile == "" {
		return
	}
	st := u.State()
	if !st.Available && st.Installed == "" {
		_ = os.Remove(u.HintFile)
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "current=%s\nlatest=%s\nmode=%s\ninstalled=%s\nreboot=%v\nnote=%s\n", st.Current, st.Latest, st.Mode, st.Installed, st.RebootNeeded, st.Note)
	if st.Changelog != "" {
		b.WriteString("changelog:\n" + st.Changelog + "\n")
	}
	tmp := u.HintFile + ".tmp"
	if os.WriteFile(tmp, []byte(b.String()), 0644) == nil {
		_ = os.Rename(tmp, u.HintFile)
	}
}
