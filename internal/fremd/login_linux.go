//go:build linux

package fremd

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Logging in from the admin UI: the client's login command runs in the
// namespace, prints a link, and waits until the user logged in with it in a
// browser (AdGuard VPN: "adguardvpn-cli login").

// LoginState is shown in the admin UI.
type LoginState struct {
	State   string    `json:"state"` // starting, waiting (URL shown), done, failed
	URL     string    `json:"url,omitempty"`
	Error   string    `json:"error,omitempty"`
	Started time.Time `json:"started"`
}

type loginRun struct {
	mu sync.Mutex
	st LoginState
}

func (l *loginRun) state() LoginState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.st
}

func (l *loginRun) set(f func(*LoginState)) {
	l.mu.Lock()
	f(&l.st)
	l.mu.Unlock()
}

var loginURLRe = regexp.MustCompile(`https://[^\s"'<>]+`)

// loginTimeout ends a login nobody finished.
var loginTimeout = 15 * time.Minute

// StartLogin starts the client's login (or returns the one under way).
func (i *Instance) StartLogin() (LoginState, error) {
	if len(i.plan.Login) == 0 {
		return LoginState{}, errors.New("this client is not logged in from the admin UI")
	}
	i.mu.Lock()
	if l := i.login; l != nil {
		if st := l.state(); st.State == "starting" || st.State == "waiting" {
			i.mu.Unlock()
			return st, nil
		}
	}
	l := &loginRun{st: LoginState{State: "starting", Started: time.Now()}}
	i.login = l
	i.mu.Unlock()
	cmd, err := i.cmd(i.plan.Login)
	if err != nil {
		return LoginState{}, err
	}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	cmd.Stdin = nil
	var tail []string
	var tailMu sync.Mutex
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 16<<10), 16<<10)
		for sc.Scan() {
			line := redact(sc.Text(), i.plan.Secret)
			tailMu.Lock()
			tail = append(tail, line)
			if len(tail) > 5 {
				tail = tail[1:]
			}
			tailMu.Unlock()
			if u := loginURLRe.FindString(line); u != "" {
				l.set(func(s *LoginState) {
					if s.URL == "" {
						s.URL, s.State = strings.TrimRight(u, ".,;)"), "waiting"
					}
				})
			}
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	go func() {
		timer := time.AfterFunc(loginTimeout, func() {
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		})
		stop := make(chan struct{})
		go func() {
			select {
			case <-i.stop:
				if cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
			case <-stop:
			}
		}()
		err := i.ns.Run(cmd, nil)
		close(stop)
		timer.Stop()
		pw.Close()
		time.Sleep(50 * time.Millisecond) // let the reader take the last lines
		tailMu.Lock()
		out := strings.Join(tail, " | ")
		tailMu.Unlock()
		if err != nil {
			slog.Warn("client uplink: login failed", "uplink", i.name, "error", err, "out", out)
			l.set(func(s *LoginState) {
				s.State, s.Error = "failed", strings.TrimSpace(err.Error()+": "+out)
			})
			return
		}
		slog.Info("client uplink: logged in", "uplink", i.name)
		// a fresh login may come with fresh client settings (AdGuard VPN CLI
		// starts over when it cannot read its old ones): set them up again
		_ = os.Remove(setupStamp(i.name))
		l.set(func(s *LoginState) { s.State = "done" })
		i.mu.Lock()
		i.needLogin = false
		i.lastErr = ""
		p := i.proc
		i.mu.Unlock()
		if p != nil {
			// a client that waits without login: start it afresh
			_ = syscall.Kill(-p.Pid, syscall.SIGTERM)
		}
		select {
		case i.kick <- struct{}{}:
		default:
		}
	}()
	// give the client a moment to print its link
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if st := l.state(); st.State != "starting" {
			return st, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return l.state(), nil
}

// Login returns the state of the last login ("" State: none).
func (i *Instance) Login() LoginState {
	i.mu.Lock()
	l := i.login
	i.mu.Unlock()
	if l == nil {
		return LoginState{}
	}
	return l.state()
}
