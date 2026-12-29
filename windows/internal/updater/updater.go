// Package updater looks for a newer signed version of MPVPN Lite, shows it and
// installs it. The manifest is checked against MPVPN's release key and the
// installer against the manifest, so the server it comes from is not trusted.
package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/update"
)

// URL holds manifest.json, manifest.json.sig and the installer. The release
// has a fixed name: "latest" belongs to MPVPN itself.
const URL = "https://github.com/KevinGandalf/mpvpn-release/releases/download/windows-lite"

const (
	every     = 24 * time.Hour
	firstWait = 2 * time.Minute
	maxSize   = 200 << 20
	imageKey  = "windows" // manifest: "image": {"windows": "<installer>"}
)

// State is what the page shows.
type State struct {
	Current   string    `json:"current"`
	Latest    string    `json:"latest,omitempty"`
	Available bool      `json:"available"`
	Changelog string    `json:"changelog,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	Error     string    `json:"error,omitempty"`
	Busy      string    `json:"busy,omitempty"` // checking, downloading, installing
	Done      int64     `json:"done"`
	Total     int64     `json:"total"`
}

// Updater is safe for concurrent use.
type Updater struct {
	// Auto says whether to look by itself right now.
	Auto func() bool
	// Install starts the checked installer; it ends this program.
	Install func(file string) error

	url    string
	dir    string
	client *http.Client
	busy   sync.Mutex // one check or installation at a time

	mu  sync.Mutex
	st  State
	rel *update.Release
}

// New prepares an updater. dir is a folder only administrators can write to:
// nobody may swap the installer between check and start.
func New(current, dir string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Updater {
	return &Updater{url: URL, dir: filepath.Join(dir, "update"), st: State{Current: current},
		client: &http.Client{
			Transport: &http.Transport{DialContext: dial, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second, DisableKeepAlives: true},
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				if r.URL.Scheme != "https" || len(via) > 5 {
					return errors.New("redirect refused")
				}
				return nil
			},
		}}
}

// State returns a copy.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.st
}

func (u *Updater) set(f func(s *State)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	f(&u.st)
}

// Run looks once a day.
func (u *Updater) Run(ctx context.Context) {
	os.RemoveAll(u.dir) // the installer of the last update
	last := time.Time{}
	t := time.NewTicker(firstWait)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if u.Auto != nil && u.Auto() && time.Since(last) >= every {
			if err := u.Check(ctx); err != nil {
				slog.Warn("update check", "error", err)
				last = time.Now().Add(time.Hour - every) // again in an hour
				continue
			}
			last = time.Now()
		}
	}
}

func (u *Updater) get(ctx context.Context, name string) (io.ReadCloser, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.url+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "mpvpn")
	resp, err := u.client.Do(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
	}
	return resp.Body, nil
}

func (u *Updater) small(ctx context.Context, name string) ([]byte, error) {
	b, err := u.get(ctx, name)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	return io.ReadAll(io.LimitReader(b, 1<<20))
}

var errBusy = errors.New("Es läuft schon eine Suche oder ein Update")

// Check looks for a newer version.
func (u *Updater) Check(ctx context.Context) error {
	if !u.busy.TryLock() {
		return errBusy
	}
	defer u.busy.Unlock()
	return u.check(ctx)
}

func (u *Updater) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	u.set(func(s *State) { s.Busy, s.Error = "checking", "" })
	rel, err := u.fetch(ctx)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.st.Busy = ""
	if err != nil {
		err = fmt.Errorf("Die Suche nach Updates ist fehlgeschlagen: %w", err)
		u.st.Error = err.Error()
		return err
	}
	u.rel = rel
	u.st.CheckedAt = time.Now().UTC().Truncate(time.Second)
	u.st.Latest, u.st.Changelog = rel.Version, rel.Changelog
	u.st.Available = update.Newer(rel.Version, u.st.Current)
	return nil
}

func (u *Updater) fetch(ctx context.Context) (*update.Release, error) {
	raw, err := u.small(ctx, "manifest.json")
	if err != nil {
		return nil, err
	}
	sig, err := u.small(ctx, "manifest.json.sig")
	if err != nil {
		return nil, err
	}
	rel, err := update.ParseRelease(raw, string(sig))
	if err != nil {
		return nil, err
	}
	// The same key signs MPVPN for Linux; its manifest is not one for us.
	if f := rel.Files[rel.Image[imageKey]]; f.Size <= 0 || f.Size > maxSize {
		return nil, errors.New("the manifest names no installer for Windows")
	}
	return rel, nil
}

// Apply downloads the newest version, checks it and starts its installer.
func (u *Updater) Apply(ctx context.Context) error {
	if !u.busy.TryLock() {
		return errBusy
	}
	defer u.busy.Unlock()
	// again: the files may have been replaced since the last look
	if err := u.check(ctx); err != nil {
		return err
	}
	u.mu.Lock()
	rel, available := u.rel, u.st.Available
	u.mu.Unlock()
	if !available {
		return errors.New("Du hast schon die neueste Version")
	}
	err := u.install(ctx, rel)
	if err != nil {
		err = fmt.Errorf("Das Update ist fehlgeschlagen, die bisherige Version läuft weiter: %w", err)
		u.set(func(s *State) { s.Busy, s.Error = "", err.Error() })
	}
	return err
}

func (u *Updater) install(ctx context.Context, rel *update.Release) error {
	name := rel.Image[imageKey]
	u.set(func(s *State) { s.Busy, s.Done, s.Total = "downloading", 0, rel.Files[name].Size })
	if err := os.MkdirAll(u.dir, 0o700); err != nil {
		return err
	}
	file := filepath.Join(u.dir, name)
	if err := u.download(ctx, name, file, rel.Files[name].Size); err != nil {
		os.Remove(file)
		return err
	}
	if err := rel.CheckFile(name, file); err != nil {
		os.Remove(file)
		return err
	}
	u.set(func(s *State) { s.Busy = "installing" })
	slog.Info("update", "from", u.State().Current, "to", rel.Version)
	return u.Install(file)
}

func (u *Updater) download(ctx context.Context, name, file string, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	b, err := u.get(ctx, name)
	if err != nil {
		return err
	}
	defer b.Close()
	f, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.TeeReader(io.LimitReader(b, size+1), counter{u}))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

type counter struct{ u *Updater }

func (c counter) Write(p []byte) (int, error) {
	c.u.set(func(s *State) { s.Done += int64(len(p)) })
	return len(p), nil
}
