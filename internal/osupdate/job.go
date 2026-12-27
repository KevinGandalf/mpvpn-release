package osupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RunFile is where a job reports its progress and result (tmpfs).
const RunFile = "/run/mpvpn-osupdate.json"

var errRunning = errors.New("an operating system update is already running")

// Job kinds.
const (
	JobCheck   = "check"
	JobInstall = "install"
	JobReboot  = "reboot"
)

// Job is one run of the helper process.
type Job struct {
	Kind     string
	Security bool // only security updates (where the distribution marks them)
	Reboot   bool // reboot afterwards when needed
	Retry    bool // planned run: try the download again after a network error
}

// String is the argument of -os-update-job; ParseJob reads it.
func (j Job) String() string {
	s := j.Kind
	for _, f := range []struct {
		on   bool
		name string
	}{{j.Security, "security"}, {j.Reboot, "reboot"}, {j.Retry, "retry"}} {
		if f.on {
			s += "," + f.name
		}
	}
	return s
}

// ParseJob is the reverse of Job.String.
func ParseJob(s string) (Job, error) {
	f := strings.Split(s, ",")
	j := Job{Kind: f[0]}
	if j.Kind != JobCheck && j.Kind != JobInstall && j.Kind != JobReboot {
		return j, fmt.Errorf("unknown job %q", s)
	}
	for _, o := range f[1:] {
		switch o {
		case "security":
			j.Security = true
		case "reboot":
			j.Reboot = true
		case "retry":
			j.Retry = true
		default:
			return j, fmt.Errorf("unknown job option %q", o)
		}
	}
	return j, nil
}

// Result is the content of RunFile.
type Result struct {
	Job         string    `json:"job,omitempty"`
	PID         int       `json:"pid,omitempty"`
	Busy        string    `json:"busy,omitempty"` // checking, installing, rebooting
	Started     time.Time `json:"started,omitzero"`
	Finished    time.Time `json:"finished,omitzero"`
	Error       string    `json:"error,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitzero"`
	Packages    []Package `json:"packages,omitempty"`  // waiting
	Installed   []Package `json:"installed,omitempty"` // by the last install job
	InstalledAt time.Time `json:"installed_at,omitzero"`
	Reboot      []Reason  `json:"reboot,omitempty"` // why a reboot is needed
	Log         []string  `json:"log,omitempty"`
}

func readResult(path string) Result {
	var r Result
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &r)
	}
	return r
}

func writeFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

const maxLog = 300

// Worker runs jobs: in the helper process started by the service, or in the
// foreground for the shell commands (Out set).
type Worker struct {
	OS      OS
	Root    string // "/"
	RunFile string
	Out     io.Writer // progress for the terminal, may be nil

	mu     sync.Mutex
	res    Result
	saved  time.Time
	run    runner                          // tests
	reboot func(ctx context.Context) error // tests
	pause  time.Duration                   // between two download attempts
	free   func(string) int64
}

// NewWorker prepares a worker for this system.
func NewWorker() *Worker {
	w := &Worker{OS: Detect("/"), Root: "/", RunFile: RunFile, pause: time.Minute, free: freeMB}
	w.run, w.reboot = w.exec, w.rebootNow
	return w
}

// Result returns the state after Run.
func (w *Worker) Result() Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.res
}

func (w *Worker) update(f func(*Result)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(&w.res)
	w.save()
}

func (w *Worker) save() {
	w.saved = time.Now()
	if err := writeFile(w.RunFile, w.res); err != nil && w.Out != nil {
		fmt.Fprintln(w.Out, "warning:", err)
	}
}

// Run executes j and records the result in RunFile.
func (w *Worker) Run(ctx context.Context, j Job) error {
	l, err := lock(w.RunFile + ".lock")
	if err != nil {
		return err
	}
	defer l.Close()
	busy := map[string]string{JobCheck: "checking", JobInstall: "checking", JobReboot: "rebooting"}[j.Kind]
	w.res = readResult(w.RunFile) // keep what earlier jobs found
	w.update(func(r *Result) {
		r.Job, r.PID, r.Busy, r.Started, r.Finished, r.Error, r.Log = j.Kind, os.Getpid(), busy, time.Now(), time.Time{}, "", nil
	})
	reboot := false
	switch {
	case j.Kind == JobReboot:
		reboot = true
	case w.OS.Kind == KindImage:
		err = fmt.Errorf("the system is part of the MPVPN image – update MPVPN")
	default:
		reboot, err = w.packages(ctx, j)
	}
	w.update(func(r *Result) {
		r.PID, r.Busy, r.Finished = 0, "", time.Now()
		if err != nil {
			r.Error = err.Error()
		}
		if reboot {
			r.Busy = "rebooting"
		}
	})
	if !reboot {
		return err
	}
	if err := w.reboot(ctx); err != nil {
		w.update(func(r *Result) { r.Busy, r.Error = "", "reboot failed: "+err.Error() })
		return err
	}
	return nil
}

func (w *Worker) packages(ctx context.Context, j Job) (reboot bool, err error) {
	security := j.Security && w.OS.SecurityInfo
	for try := 0; ; try++ {
		if err = refresh(ctx, w.OS, w.run); err == nil || !j.Retry || try == 4 {
			break
		}
		select {
		case <-ctx.Done():
			return false, err
		case <-time.After(w.pause):
		}
	}
	if err != nil {
		return false, err
	}
	ps, err := pending(ctx, w.OS, security, w.run)
	if err != nil {
		return false, fmt.Errorf("updates could not be listed: %w", err)
	}
	w.update(func(r *Result) { r.Packages, r.CheckedAt = ps, time.Now() })
	asked := false
	todo := filter(ps, security)
	if j.Kind == JobInstall {
		if w.OS.Kind != KindPackages {
			return false, fmt.Errorf("updates cannot be installed on this system")
		}
		if len(todo) > 0 {
			if err := w.checkSpace(todo); err != nil {
				return false, err
			}
			w.update(func(r *Result) { r.Busy = "installing" })
			asked, err = install(ctx, w.OS, security, todo, w.run)
			// what is left tells what was done, also after an error
			left, lerr := pending(ctx, w.OS, security, w.run)
			w.update(func(r *Result) {
				if lerr == nil {
					r.Packages, r.Installed, r.InstalledAt = left, without(todo, left), time.Now()
				}
			})
		} else {
			w.update(func(r *Result) { r.Installed, r.InstalledAt = nil, time.Now() })
		}
	}
	w.mu.Lock()
	inst, before := w.res.Installed, w.res.Reboot
	w.mu.Unlock()
	rs := rebootReasons(w.Root, kernelRelease(), inst)
	if len(rs) == 0 && (asked || hasSystem(before)) {
		rs = []Reason{{Code: "system"}} // only a reboot clears it
	}
	w.update(func(r *Result) { r.Reboot = rs })
	return err == nil && j.Kind == JobInstall && j.Reboot && len(rs) > 0, err
}

func hasSystem(rs []Reason) bool {
	for _, r := range rs {
		if r.Code == "system" {
			return true
		}
	}
	return false
}

// without returns the packages of ps that are not in left.
func without(ps, left []Package) []Package {
	still := map[string]bool{}
	for _, p := range left {
		still[p.Name+" "+p.New] = true
	}
	var out []Package
	for _, p := range ps {
		if !still[p.Name+" "+p.New] {
			out = append(out, p)
		}
	}
	return out
}

// checkSpace refuses an upgrade that would fill the disk half way through.
func (w *Worker) checkSpace(ps []Package) error {
	need := map[string]int64{"/": 200, "/var": 100}
	for _, p := range ps {
		if kernelPkg.MatchString(p.Name) {
			need["/boot"] = 60
		}
	}
	for dir, mb := range need {
		if free := w.free(filepath.Join(w.Root, dir)); free >= 0 && free < mb {
			return fmt.Errorf("not enough free space on %s: %d MB, needs %d MB", dir, free, mb)
		}
	}
	return nil
}

// exec is the real runner: no questions, plain English output, everything the
// command says goes into the log except the long simulation lists.
func (w *Worker) exec(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none",
		"NEEDRESTART_MODE=a", "ZYPP_LOCK_TIMEOUT=300")
	var out bytes.Buffer
	log := &lineWriter{w: w}
	cmd.Stdout, cmd.Stderr = &out, log
	w.mu.Lock()
	installing := w.res.Busy == "installing"
	w.mu.Unlock()
	if installing {
		log.add("# " + name + " " + strings.Join(args, " "))
		cmd.Stdout = io.MultiWriter(&out, log)
	}
	err := cmd.Run()
	log.flush()
	if err != nil {
		if exitCode(err) < 100 { // 100…: informational codes of dnf and zypper
			if d := errorLine(log.tail, out.String()); d != "" {
				err = fmt.Errorf("%s: %w: %s", name, err, d)
			} else {
				err = fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return out.String(), err
}

// errorLine picks the line that explains a failure.
func errorLine(stderr []string, stdout string) string {
	lines := append(strings.Split(strings.TrimSpace(stdout), "\n"), stderr...)
	last := ""
	for _, l := range lines {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		last = l
		if strings.HasPrefix(l, "E: ") || strings.HasPrefix(strings.ToUpper(l), "ERROR") {
			break
		}
	}
	if len(last) > 300 {
		last = last[:300]
	}
	return last
}

// lineWriter appends output to the log of the result.
type lineWriter struct {
	w    *Worker
	mu   sync.Mutex // stdout and stderr are copied by two goroutines
	buf  []byte
	tail []string
}

func (l *lineWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, b...)
	for {
		i := bytes.IndexAny(l.buf, "\n\r")
		if i < 0 {
			return len(b), nil
		}
		l.add(string(l.buf[:i]))
		l.buf = l.buf[i+1:]
	}
}

func (l *lineWriter) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.add(string(l.buf))
		l.buf = nil
	}
}

func (l *lineWriter) add(s string) {
	s = strings.TrimSpace(strings.ToValidUTF8(s, "?"))
	if s == "" {
		return
	}
	l.tail = append(l.tail, s)
	w := l.w
	w.mu.Lock()
	defer w.mu.Unlock()
	w.res.Log = append(w.res.Log, s)
	if n := len(w.res.Log); n > maxLog {
		w.res.Log = w.res.Log[n-maxLog:]
	}
	if w.Out != nil {
		fmt.Fprintln(w.Out, s)
	}
	if time.Since(w.saved) > time.Second {
		w.save()
	}
}

// rebootNow restarts the box; the pause lets the service store the result.
func (w *Worker) rebootNow(ctx context.Context) error {
	if w.Out == nil {
		time.Sleep(15 * time.Second)
	}
	syncDisks()
	for _, c := range [][]string{{"systemctl", "reboot"}, {"reboot"}} {
		if c[0] == "systemctl" && !systemd() {
			continue
		}
		p, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		return exec.CommandContext(ctx, p, c[1:]...).Run()
	}
	return errors.New("no reboot command found")
}

func systemd() bool { _, err := os.Stat("/run/systemd/system"); return err == nil }
