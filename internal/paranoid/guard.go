package paranoid

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config of the paranoid mode (config section paranoid:, admin UI).
type Config struct {
	Enabled    bool
	Interval   time.Duration // a valid knock is needed at least this often
	StartGrace time.Duration // after a (re)start: time to knock before it fires
	Protocols  []string      // imap, imaps, smtp, submission, dns
	Bind       string        // IPv4 address to listen on ("" = all)
	Ports      map[string]int
	Key        []byte
}

// Status for the admin UI.
type Status struct {
	Enabled   bool      `json:"enabled"`
	Interval  string    `json:"interval"`
	Grace     string    `json:"start_grace"`
	Listening []string  `json:"listening,omitempty"`
	Errors    []string  `json:"errors,omitempty"`
	LastBeat  time.Time `json:"last_beat,omitzero"`
	LastFrom  string    `json:"last_from,omitempty"`
	Deadline  time.Time `json:"deadline,omitzero"`
	Fired     bool      `json:"fired,omitempty"`
	HasKey    bool      `json:"has_key"`
}

// Guard runs the listeners and the timer.
type Guard struct {
	mu       sync.Mutex
	cfg      Config
	ver      *verifier
	lns      []*listener
	errs     []string
	started  time.Time
	enabled  time.Time
	lastBeat time.Time
	lastFrom string
	fired    bool
	resumed  bool // lastBeat came from the stamp of a running period
	looping  bool
	fire     func()
	stamp    string
	cert     *tls.Certificate
	wake     chan struct{}
	now      func() time.Time
	tick     time.Duration
}

// New prepares the guard; stateDir keeps the last knock across restarts.
// fire runs the emergency action (once).
func New(stateDir string, cert *tls.Certificate, fire func()) *Guard {
	g := &Guard{fire: fire, stamp: filepath.Join(stateDir, "paranoid.lastbeat"), cert: cert,
		wake: make(chan struct{}, 1), now: time.Now, tick: 5 * time.Second}
	g.started = g.now()
	if b, err := os.ReadFile(g.stamp); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			g.lastBeat = time.Unix(n, 0)
			g.resumed = true
		}
	}
	return g
}

// Configure applies a (changed) configuration live: listeners are reopened,
// switching on starts a fresh period, switching off removes the stamp.
func (g *Guard) Configure(cfg Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.looping {
		g.looping = true
		go g.loop()
	}
	wasOn := g.cfg.Enabled
	for _, l := range g.lns {
		l.close()
	}
	g.lns, g.errs = nil, nil
	g.cfg = cfg
	if !cfg.Enabled || len(cfg.Key) == 0 || cfg.Interval <= 0 {
		g.ver = nil
		if g.resumed && !cfg.Enabled {
			_ = os.Remove(g.stamp) // off now: a stale stamp must not fire later
			g.lastBeat = time.Time{}
		}
		g.resumed = false
		if wasOn {
			_ = os.Remove(g.stamp)
			g.lastBeat, g.lastFrom = time.Time{}, ""
			slog.Info("paranoid mode off")
		}
		g.cfg.Enabled = cfg.Enabled && len(cfg.Key) > 0 && cfg.Interval > 0
		if cfg.Enabled && len(cfg.Key) == 0 {
			g.errs = append(g.errs, "no knock key – generate one first")
		}
		return
	}
	if !wasOn {
		g.enabled = g.now()
		if g.resumed {
			// restart inside a running period: the period continues (only
			// StartGrace is added), a reboot does not buy time
			g.lastFrom = "before restart"
		} else {
			g.lastBeat, g.lastFrom = g.now(), "switched on"
			g.writeStamp()
		}
		slog.Info("paranoid mode on", "interval", cfg.Interval, "protocols", cfg.Protocols, "deadline", g.deadline().UTC().Format(time.RFC3339))
	}
	g.resumed = false
	g.ver = newVerifier(cfg.Key)
	bind := cfg.Bind
	for _, p := range cfg.Protocols {
		port := cfg.Ports[p]
		if port == 0 {
			port = Protocols[p]
		}
		addr := net.JoinHostPort(bind, strconv.Itoa(port))
		l, err := serve(p, addr, g.ver, g.cert, g.beat)
		if err != nil {
			g.errs = append(g.errs, fmt.Sprintf("%s %s: %v", p, addr, err))
			slog.Warn("paranoid: cannot listen", "protocol", p, "addr", addr, "error", err)
			continue
		}
		g.lns = append(g.lns, l)
	}
	g.signal()
}

func (g *Guard) signal() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// beat records a valid knock.
func (g *Guard) beat(from string) {
	g.mu.Lock()
	g.lastBeat, g.lastFrom = g.now(), from
	g.writeStamp()
	g.mu.Unlock()
	slog.Info("paranoid: heartbeat", "from", from)
	g.signal()
}

func (g *Guard) writeStamp() {
	tmp := g.stamp + ".tmp"
	if os.WriteFile(tmp, []byte(strconv.FormatInt(g.lastBeat.Unix(), 10)+"\n"), 0o600) == nil {
		_ = os.Rename(tmp, g.stamp)
	}
}

// deadline: the later of last knock + interval and start + grace (a reboot
// gives the owner StartGrace to knock; it never extends a running period
// beyond that).
func (g *Guard) deadline() time.Time {
	d := g.lastBeat.Add(g.cfg.Interval)
	if s := g.started.Add(g.cfg.StartGrace); g.cfg.StartGrace > 0 && s.After(d) {
		d = s
	}
	return d
}

// Status reports the current state.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := Status{Enabled: g.cfg.Enabled, Interval: FormatDuration(g.cfg.Interval), Grace: FormatDuration(g.cfg.StartGrace),
		Errors: append([]string(nil), g.errs...), Fired: g.fired, HasKey: len(g.cfg.Key) > 0}
	for _, l := range g.lns {
		st.Listening = append(st.Listening, l.proto+" "+l.addr)
	}
	sort.Strings(st.Listening)
	if g.cfg.Enabled {
		st.LastBeat, st.LastFrom, st.Deadline = g.lastBeat, g.lastFrom, g.deadline()
	}
	return st
}

func (g *Guard) tickEvery() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tick
}

func (g *Guard) loop() {
	for {
		select {
		case <-time.After(g.tickEvery()):
		case <-g.wake:
		}
		g.mu.Lock()
		due := g.cfg.Enabled && !g.fired && !g.lastBeat.IsZero() && g.now().After(g.deadline())
		if due {
			g.fired = true
		}
		last, interval := g.lastBeat, g.cfg.Interval
		g.mu.Unlock()
		if due {
			slog.Warn("paranoid mode: no heartbeat in time – emergency lockdown", "interval", interval, "last", last.UTC().Format(time.RFC3339))
			g.fire()
		}
	}
}

// FormatDuration prints 90m as "1h30m", 72h as "3d".
func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d%(24*time.Hour) == 0 {
		return strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
