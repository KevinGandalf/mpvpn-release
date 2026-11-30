package backup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Auto are the automatic backups. They are locked with public keys only: a
// passphrase would have to be stored on the gateway next to the backups.
type Auto struct {
	Enabled    bool     `json:"enabled"`
	Interval   string   `json:"interval"` // "daily" or "weekly"
	Hour       int      `json:"hour"`     // local hour to run, 0-23
	Keep       int      `json:"keep"`     // newest backups kept
	Recipients []string `json:"recipients"`
}

// Normalise fills defaults and checks the configuration.
func (a *Auto) Normalise() error {
	if a.Interval == "" {
		a.Interval = "daily"
	}
	if a.Interval != "daily" && a.Interval != "weekly" {
		return errors.New("interval: daily or weekly")
	}
	if a.Hour < 0 || a.Hour > 23 {
		return errors.New("hour: 0-23")
	}
	if a.Keep <= 0 {
		a.Keep = 7
	}
	if a.Keep > 365 {
		return errors.New("keep: at most 365 backups")
	}
	_, norm, err := ParseRecipients(a.Recipients)
	if err != nil {
		return err
	}
	a.Recipients = norm
	if a.Enabled && len(norm) == 0 {
		return errors.New("automatic backups need a public key (they never store a passphrase)")
	}
	return nil
}

// FileInfo is one stored backup.
type FileInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Created time.Time `json:"created"`
}

var nameRe = regexp.MustCompile(`^mpvpn-backup-\d{8}-\d{6}\.age$`)

// ValidName reports whether name is a backup file name written by MPVPN (no
// paths, so a request can never reach another file).
func ValidName(name string) bool { return nameRe.MatchString(name) }

// FileName is the name of a backup made at t.
func FileName(t time.Time) string { return "mpvpn-backup-" + t.Format("20060102-150405") + ".age" }

// Scheduler writes automatic backups into Dir.
type Scheduler struct {
	Dir  string
	Make func(lock Lock, comment string) ([]byte, error)
	mu   sync.Mutex
	cfg  Auto
	last error
	fail time.Time // last failed attempt: retried after an hour
	now  func() time.Time
}

func NewScheduler(dir string, mk func(Lock, string) ([]byte, error)) *Scheduler {
	return &Scheduler{Dir: dir, Make: mk, now: time.Now}
}

// Set changes the configuration (already normalised).
func (s *Scheduler) Set(a Auto) {
	s.mu.Lock()
	s.cfg = a
	s.mu.Unlock()
}

// Status is shown in the admin UI.
type Status struct {
	Auto      Auto       `json:"auto"`
	Dir       string     `json:"dir"`
	Next      *time.Time `json:"next,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	Files     []FileInfo `json:"files"`
}

func (s *Scheduler) Status() Status {
	s.mu.Lock()
	a, last := s.cfg, s.last
	s.mu.Unlock()
	st := Status{Auto: a, Dir: s.Dir, Files: s.List()}
	if last != nil {
		st.LastError = last.Error()
	}
	if a.Enabled {
		n := s.next(a, st.Files)
		st.Next = &n
	}
	return st
}

// List returns the stored backups, newest first.
func (s *Scheduler) List() []FileInfo {
	out := []FileInfo{}
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !ValidName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		t, err := time.ParseInLocation("20060102-150405", strings.TrimSuffix(strings.TrimPrefix(e.Name(), "mpvpn-backup-"), ".age"), time.Local)
		if err != nil {
			t = info.ModTime()
		}
		out = append(out, FileInfo{Name: e.Name(), Size: info.Size(), Created: t})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// next is the time of the next automatic backup: the configured hour, one
// interval after the newest backup (now, when that time has passed).
func (s *Scheduler) next(a Auto, files []FileInfo) time.Time {
	now := s.now()
	at := func(d time.Time) time.Time {
		return time.Date(d.Year(), d.Month(), d.Day(), a.Hour, 0, 0, 0, d.Location())
	}
	var t time.Time
	if len(files) == 0 {
		t = at(now)
	} else {
		days := 1
		if a.Interval == "weekly" {
			days = 7
		}
		t = at(files[0].Created.In(now.Location()).AddDate(0, 0, days))
	}
	if t.Before(now) {
		return now
	}
	return t
}

// RunNow writes one backup (automatic configuration's keys) and prunes.
func (s *Scheduler) RunNow(comment string) (FileInfo, error) {
	s.mu.Lock()
	a := s.cfg
	s.mu.Unlock()
	if len(a.Recipients) == 0 {
		return FileInfo{}, errors.New("no public key set for automatic backups")
	}
	b, err := s.Make(Lock{Recipients: a.Recipients}, comment)
	if err == nil {
		err = os.MkdirAll(s.Dir, 0o700)
	}
	var fi FileInfo
	if err == nil {
		t := s.now()
		name := FileName(t)
		p := filepath.Join(s.Dir, name)
		tmp := p + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, p)
		}
		fi = FileInfo{Name: name, Size: int64(len(b)), Created: t}
	}
	s.mu.Lock()
	s.last = err
	if err != nil {
		s.fail = s.now()
	}
	s.mu.Unlock()
	if err != nil {
		return FileInfo{}, fmt.Errorf("backup: %w", err)
	}
	s.prune(a.Keep)
	return fi, nil
}

func (s *Scheduler) prune(keep int) {
	files := s.List()
	for i := keep; i < len(files); i++ {
		_ = os.Remove(filepath.Join(s.Dir, files[i].Name))
	}
}

// Run checks every minute whether a backup is due.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		a, fail := s.cfg, s.fail
		s.mu.Unlock()
		if !a.Enabled || len(a.Recipients) == 0 || s.now().Sub(fail) < time.Hour {
			continue
		}
		if s.now().Before(s.next(a, s.List())) {
			continue
		}
		if fi, err := s.RunNow("automatic"); err != nil {
			slog.Warn("backup: automatic backup failed", "error", err)
		} else {
			slog.Info("backup: automatic backup written", "file", fi.Name, "bytes", fi.Size)
		}
	}
}
