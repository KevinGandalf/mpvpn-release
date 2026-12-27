package osupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
)

// Modes.
const (
	ModeOff    = "off"    // never look on its own
	ModeNotify = "notify" // look once a day and show what waits
	ModeAuto   = "auto"   // install in the planned maintenance window
)

// Config is the updates.os section (live: Configure).
type Config struct {
	Mode     string
	Schedule Schedule
	Days     string // as configured, for the UI
	Time     string
	Security bool // install security updates only
	Reboot   bool // reboot after a planned update when needed
}

// State is what the admin UI and the shell show.
type State struct {
	OS        OS        `json:"os"`
	Supported bool      `json:"supported"`
	Mode      string    `json:"mode"`
	Days      string    `json:"days"`
	Time      string    `json:"time"`
	Security  bool      `json:"security"`
	Reboot    bool      `json:"reboot_auto"`
	Next      time.Time `json:"next,omitzero"`
	Planned   time.Time `json:"planned,omitzero"`
	// Now and Zone: the box's clock, which all plans refer to.
	Now    string `json:"now"`
	Zone   string `json:"zone"`
	Notice string `json:"notice,omitempty"` // last planned run that did not start
	// RebootBlock: why a planned update does not reboot this box.
	RebootBlock string  `json:"reboot_block,omitempty"`
	Last        *Last   `json:"last,omitempty"`
	Result      *Result `json:"result"`
}

// Last is the outcome of the last install; it survives a reboot.
type Last struct {
	At       time.Time `json:"at"`
	Count    int       `json:"count"`
	Error    string    `json:"error,omitempty"`
	Rebooted bool      `json:"rebooted,omitempty"`
}

// Manager runs in the service: it starts jobs, on request or as planned.
type Manager struct {
	// Hold returns why a planned run has to wait ("" = go), e.g. while MPVPN
	// updates itself.
	Hold func() string
	// RebootBlock returns why the box must not reboot on its own.
	RebootBlock func() string
	// Image installs the MPVPN image (RAM-disk; nil otherwise).
	Image func(ctx context.Context) error
	// Audit records installs.
	Audit func(msg string)
	// HintFile receives the login hint ("" = none).
	HintFile string

	os      OS
	runFile string
	dir     string // planned one-off run and last result
	spawn   func(Job) error
	now     func() time.Time

	mu       sync.Mutex
	cfg      Config
	next     time.Time
	started  time.Time // job started, its first report still missing
	startErr string
	notice   string
	seen     time.Time // Finished of the last evaluated install
}

// NewManager prepares the manager for this system.
func NewManager(cfg Config) *Manager {
	m := &Manager{os: Detect("/"), runFile: RunFile, dir: statedir.Dir(), spawn: spawn, now: time.Now, HintFile: "/run/mpvpn-osupdate"}
	if l := m.last(); l != nil {
		m.seen = l.At
	}
	m.Configure(cfg)
	return m
}

// Configure applies changed settings (live).
func (m *Manager) Configure(cfg Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg.Mode != m.cfg.Mode {
		m.notice = ""
	}
	m.cfg = cfg
	m.next = time.Time{}
	if cfg.Mode == ModeAuto {
		m.next = cfg.Schedule.Next(m.now())
	}
}

func (m *Manager) lastFile() string { return filepath.Join(m.dir, "osupdate-last.json") }

func (m *Manager) last() *Last {
	var l Last
	if b, err := os.ReadFile(m.lastFile()); err != nil || json.Unmarshal(b, &l) != nil {
		return nil
	}
	return &l
}

func (m *Manager) planned() time.Time {
	t, _ := ReadPlan(m.dir)
	return t
}

// ReadPlan returns the one-off run stored in the state directory.
func ReadPlan(dir string) (time.Time, error) {
	b, err := os.ReadFile(filepath.Join(dir, "osupdate-plan"))
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
}

// WritePlan stores a one-off run (zero time: none). The running service looks
// at the file every few seconds.
func WritePlan(dir string, t time.Time) error {
	p := filepath.Join(dir, "osupdate-plan")
	if t.IsZero() {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(t.Format(time.RFC3339)+"\n"), 0o600)
}

// Plan stores a one-off run at the box-local time at ("" = none).
func (m *Manager) Plan(at string) error {
	if strings.TrimSpace(at) == "" {
		return WritePlan(m.dir, time.Time{})
	}
	if err := m.installable(); err != nil {
		return err
	}
	t, err := ParsePlan(at, m.now())
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.notice = ""
	m.mu.Unlock()
	return WritePlan(m.dir, t)
}

func (m *Manager) installable() error {
	if m.os.Kind == KindManual || m.os.Kind == KindImage && m.Image == nil {
		return errors.New("updates cannot be installed on this system")
	}
	return nil
}

// result reads the job's report; a job that died is reported as such.
func (m *Manager) result() Result {
	r := readResult(m.runFile)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started.IsZero() {
		switch {
		case !r.Started.Before(m.started):
			m.started = time.Time{}
		case m.now().Sub(m.started) > 30*time.Second:
			m.started, m.startErr = time.Time{}, "the update process did not start"
		default:
			r.Busy, r.Error = "checking", ""
		}
	}
	if r.PID != 0 && !alive(r.PID) {
		r.PID, r.Busy, r.Error = 0, "", "the update process ended unexpectedly – run it again"
	}
	if m.startErr != "" {
		r.Error = m.startErr
	}
	return r
}

func alive(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

// State returns the current state.
func (m *Manager) State() State {
	r := m.result()
	m.evaluate(r) // the UI asks more often than Run looks
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := State{OS: m.os, Supported: m.os.Supported(now), Mode: m.cfg.Mode, Days: m.cfg.Days, Time: m.cfg.Time, Security: m.cfg.Security,
		Reboot: m.cfg.Reboot, Next: m.next, Planned: m.planned(), Now: now.Format("2006-01-02T15:04"), Zone: now.Format("MST -07:00"), Notice: m.notice, Result: &r}
	if m.os.Kind == KindManual {
		st.Next = time.Time{}
	}
	if m.RebootBlock != nil {
		st.RebootBlock = m.RebootBlock()
	}
	st.Last = m.last()
	return st
}

// Start runs a job now (check, install or reboot) and returns at once.
func (m *Manager) Start(j Job) error {
	if j.Kind == JobInstall {
		if err := m.installable(); err != nil {
			return err
		}
	}
	if m.result().Busy != "" {
		return errRunning
	}
	if m.os.Kind == KindImage && j.Kind != JobReboot {
		if m.Image == nil {
			return errors.New("updates cannot be installed on this system")
		}
		if j.Kind == JobInstall {
			go func() {
				if err := m.Image(context.Background()); err != nil {
					slog.Warn("os update: image", "error", err)
				}
			}()
		}
		return nil
	}
	m.mu.Lock()
	j.Security = m.cfg.Security
	m.started, m.startErr = m.now(), ""
	m.mu.Unlock()
	slog.Info("os update: starting", "job", j.String(), "system", m.os.Name)
	if err := m.spawn(j); err != nil {
		m.mu.Lock()
		m.started, m.startErr = time.Time{}, "the update process did not start: "+err.Error()
		m.mu.Unlock()
		return err
	}
	return nil
}

// Run watches the clock until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	up := m.now()
	for {
		m.tick(m.now(), m.now().Sub(up) > 3*time.Minute) // uplinks come up first
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// tick starts what is due.
func (m *Manager) tick(now time.Time, checkOK bool) {
	r := m.result()
	m.evaluate(r)
	m.writeHint(r)
	if m.os.Kind == KindManual && m.os.Manager == "" {
		return
	}
	m.mu.Lock()
	cfg, next := m.cfg, m.next
	if cfg.Mode == ModeAuto {
		// the clock was set back (no RTC, first NTP sync): earlier run
		if n := cfg.Schedule.Next(now); next.IsZero() || n.Before(next) {
			next, m.next = n, n
		}
	}
	m.mu.Unlock()
	if m.os.Kind != KindManual {
		if p := m.planned(); !p.IsZero() && !now.Before(p) {
			if m.due(now, p, r) {
				if err := WritePlan(m.dir, time.Time{}); err != nil {
					// it would start again every few seconds
					slog.Error("os update: planned run not started, its plan cannot be removed", "error", err)
					return
				}
			}
			return
		}
		if cfg.Mode == ModeAuto && !now.Before(next) {
			if m.due(now, next, r) {
				m.mu.Lock()
				m.next = m.cfg.Schedule.Next(now)
				m.mu.Unlock()
			}
			return
		}
	}
	if checkOK && cfg.Mode != ModeOff && m.os.Kind != KindImage && r.Busy == "" && now.Sub(r.CheckedAt) >= 24*time.Hour && now.Sub(r.Started) >= time.Hour {
		if err := m.Start(Job{Kind: JobCheck}); err != nil {
			slog.Warn("os update: check not started", "error", err)
		}
	}
}

// due starts the run planned for at; true when it is dealt with (started or
// skipped), false when it has to wait.
func (m *Manager) due(now, at time.Time, r Result) bool {
	if now.Sub(at) > Grace {
		msg := "the update planned for " + at.Format("2006-01-02 15:04") + " was skipped (box off or busy at that time)"
		slog.Warn("os update: " + msg)
		m.mu.Lock()
		m.notice = msg
		m.mu.Unlock()
		return true
	}
	if r.Busy != "" {
		return false
	}
	if m.Hold != nil {
		if why := m.Hold(); why != "" {
			slog.Debug("os update: waiting", "reason", why)
			return false
		}
	}
	m.mu.Lock()
	reboot := m.cfg.Reboot
	m.notice = ""
	m.mu.Unlock()
	if reboot && m.RebootBlock != nil {
		if why := m.RebootBlock(); why != "" {
			slog.Warn("os update: no automatic reboot", "reason", why)
			reboot = false
		}
	}
	if m.Audit != nil {
		m.Audit("planned operating system update started")
	}
	if err := m.Start(Job{Kind: JobInstall, Reboot: reboot, Retry: true}); err != nil {
		slog.Warn("os update: planned run not started", "error", err)
	}
	return true
}

// evaluate records a finished install once.
func (m *Manager) evaluate(r Result) {
	m.mu.Lock()
	fresh := r.Job == JobInstall && !r.Finished.IsZero() && r.Finished.After(m.seen)
	if fresh {
		m.seen = r.Finished
	}
	m.mu.Unlock()
	if !fresh {
		return
	}
	l := Last{At: r.Finished, Count: len(r.Installed), Error: r.Error, Rebooted: r.Busy == "rebooting"}
	if err := writeFile(m.lastFile(), l); err != nil {
		slog.Warn("os update: result not stored", "error", err)
	}
	msg := fmt.Sprintf("operating system update: %d packages installed", l.Count)
	if r.Error != "" {
		msg = "operating system update failed: " + r.Error
		slog.Warn("os update: failed", "error", r.Error)
	} else {
		slog.Info("os update: done", "packages", l.Count, "reboot_needed", len(r.Reboot) > 0)
	}
	if m.Audit != nil {
		m.Audit(msg)
	}
}

func (m *Manager) writeHint(r Result) {
	if m.HintFile == "" {
		return
	}
	s := ""
	if n, sec := Count(r.Packages); n > 0 {
		s = fmt.Sprintf("%d operating system updates waiting", n)
		if sec > 0 {
			s += fmt.Sprintf(" (%d security)", sec)
		}
		s += "   install: mpvpn-pro -os-update-apply\n"
	}
	if len(r.Reboot) > 0 {
		s += "reboot needed to finish the operating system update\n"
	}
	if s == "" {
		_ = os.Remove(m.HintFile)
		return
	}
	if old, _ := os.ReadFile(m.HintFile); string(old) != s {
		_ = os.WriteFile(m.HintFile, []byte(s), 0o644)
	}
}

// Count returns the number of updates and of security updates.
func Count(ps []Package) (n, security int) {
	for _, p := range ps {
		if p.Security {
			security++
		}
	}
	return len(ps), security
}

// spawn starts the helper process outside the service.
func spawn(j Job) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// after a binary update the running file is "<exe> (deleted)" or .old
	exe = strings.TrimSuffix(exe, " (deleted)")
	args := []string{"-os-update-job", j.String()}
	if systemd() {
		// a transient unit: not bound by the sandbox of mpvpn.service
		run := append([]string{"--unit=mpvpn-os-update-" + fmt.Sprint(time.Now().Unix()), "--collect", "--quiet", exe}, args...)
		out, err := exec.Command("systemd-run", run...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemd-run: %w %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	cmd := exec.Command(exe, args...)
	cmd.Dir, cmd.SysProcAttr = "/", detached()
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
