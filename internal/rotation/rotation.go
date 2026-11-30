// Package rotation changes which VPN connections carry the traffic – by hand
// or on a timer (Netz-Fingerprint, Pro). Two levels:
//
//   - Uplink rotation: from a pool of uplinks only "Active" are switched on at
//     a time; each rotation picks another set (random or in turn). Websites and
//     the ISP see the exit IPs and endpoints change.
//   - Endpoint rotation: a WireGuard uplink can carry alternative servers of
//     the same provider in a [Rotation] section (Peer = PUBKEY, host:port); a
//     rotation moves it to another one.
//
// The engine works on the admin database through Backend and asks for a live
// apply afterwards; it never touches uplinks outside the pool.
package rotation

import (
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config of the rotation (config section rotation:, admin UI, -set).
type Config struct {
	Enabled   bool
	Auto      bool              // rotate on the timer (else only by hand)
	Interval  time.Duration     // auto: time between rotations (±10 %)
	Pool      []string          // uplinks to rotate among (empty: all)
	Active    int               // how many units of the pool are on at a time (0: all – only servers change)
	Order     string            // random | sequential
	Endpoints bool              // also rotate WireGuard endpoints ([Rotation] peers)
	Unit      string            // uplink (default) | provider: rotate whole provider groups
	Groups    map[string]string // uplink name → provider group (overrides the name prefix)
}

// ProviderOf is the provider group of an uplink: the explicit group, else the
// part of the name before the first "-" ("mullvad-fra" → "mullvad").
func ProviderOf(name string, groups map[string]string) string {
	if g := strings.TrimSpace(groups[name]); g != "" {
		return strings.ToLower(g)
	}
	n := strings.ToLower(name)
	if i := strings.IndexAny(n, "-_ ."); i > 0 {
		return n[:i]
	}
	return n
}

// Uplink as the backend sees it.
type Uplink struct {
	Name    string
	Enabled bool
	Conf    string
	OpenVPN bool // not WireGuard (OpenVPN or IPsec/IKEv2): no peer list to rotate
}

// Backend is the admin database plus live apply.
type Backend interface {
	Uplinks() ([]Uplink, error)
	Update(name string, enabled bool, conf string) error
	Apply()
}

// Event is one rotation (kept in RAM only).
type Event struct {
	Time      time.Time         `json:"time"`
	Reason    string            `json:"reason"`
	Active    []string          `json:"active"`
	Endpoints map[string]string `json:"endpoints,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// State for the admin UI.
type State struct {
	Enabled  bool              `json:"enabled"`
	Auto     bool              `json:"auto"`
	Interval string            `json:"interval,omitempty"`
	Pool     []string          `json:"pool"`
	Active   []string          `json:"active"`
	Count    int               `json:"count"`
	Order    string            `json:"order"`
	Last     time.Time         `json:"last,omitzero"`
	Next     time.Time         `json:"next,omitzero"`
	History  []Event           `json:"history,omitempty"`
	Error    string            `json:"error,omitempty"`
	Unit     string            `json:"unit"`
	All      bool              `json:"all,omitempty"` // Active 0: every pool member stays on
	Groups   map[string]string `json:"groups"`        // uplink → provider group (every uplink)
}

// Rotator is safe for concurrent use.
type Rotator struct {
	mu       sync.Mutex
	cfg      Config
	be       Backend
	last     time.Time
	next     time.Time
	seq      int
	history  []Event
	err      string
	wake     chan struct{}
	now      func() time.Time
	rotating sync.Mutex
}

// New prepares a rotator.
func New(be Backend) *Rotator {
	return &Rotator{be: be, wake: make(chan struct{}, 1), now: time.Now}
}

// Configure applies the settings live.
func (r *Rotator) Configure(c Config) {
	if c.Order != "sequential" {
		c.Order = "random"
	}
	if c.Unit != "provider" {
		c.Unit = "uplink"
	}
	if c.Interval < time.Minute {
		c.Interval = 6 * time.Hour
	}
	r.mu.Lock()
	changed := c.Auto != r.cfg.Auto || c.Interval != r.cfg.Interval || c.Enabled != r.cfg.Enabled
	r.cfg = c
	if c.Enabled && c.Auto && (changed || r.next.IsZero()) {
		r.next = r.now().Add(jitter(c.Interval))
	}
	if !c.Enabled || !c.Auto {
		r.next = time.Time{}
	}
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func jitter(d time.Duration) time.Duration {
	j := int64(d / 10)
	if j <= 0 {
		return d
	}
	return d - time.Duration(j) + time.Duration(rand.Int64N(2*j))
}

// State reports the rotation for the UI (reads the current uplinks).
func (r *Rotator) State() State {
	r.mu.Lock()
	st := State{Enabled: r.cfg.Enabled, Auto: r.cfg.Auto, Count: r.cfg.Active, Order: r.cfg.Order, Unit: r.cfg.Unit, All: r.cfg.Active == 0, Groups: map[string]string{},
		Last: r.last, Next: r.next, History: slices.Clone(r.history), Error: r.err}
	if r.cfg.Auto {
		st.Interval = r.cfg.Interval.String()
	}
	cfg := r.cfg
	r.mu.Unlock()
	ups, err := r.be.Uplinks()
	if err == nil {
		for _, u := range ups {
			st.Groups[u.Name] = ProviderOf(u.Name, cfg.Groups)
		}
		pool := poolOf(cfg, ups)
		for _, u := range pool {
			st.Pool = append(st.Pool, u.Name)
			if u.Enabled {
				st.Active = append(st.Active, u.Name)
			}
		}
	}
	return st
}

func poolOf(cfg Config, ups []Uplink) []Uplink {
	if len(cfg.Pool) == 0 {
		return ups
	}
	var out []Uplink
	for _, name := range cfg.Pool {
		for _, u := range ups {
			if u.Name == name {
				out = append(out, u)
			}
		}
	}
	return out
}

// RotateNow switches to the next set (and endpoints); reason is "manual",
// "auto" or "shell".
func (r *Rotator) RotateNow(reason string) (Event, error) {
	if !r.rotating.TryLock() {
		return Event{}, errors.New("a rotation is already running")
	}
	defer r.rotating.Unlock()
	r.mu.Lock()
	cfg := r.cfg
	seq := r.seq
	r.mu.Unlock()
	ev := Event{Time: r.now().UTC(), Reason: reason}
	err := r.rotate(cfg, seq, &ev)
	r.mu.Lock()
	if err != nil {
		ev.Error = err.Error()
		r.err = err.Error()
	} else {
		r.err = ""
		r.seq++
		r.last = r.now()
		if cfg.Enabled && cfg.Auto {
			r.next = r.last.Add(jitter(cfg.Interval))
		}
	}
	r.history = append([]Event{ev}, r.history...)
	if len(r.history) > 20 {
		r.history = r.history[:20]
	}
	r.mu.Unlock()
	if err != nil {
		slog.Warn("rotation failed", "reason", reason, "error", err)
	} else {
		slog.Info("rotation", "reason", reason, "active", ev.Active, "endpoints", len(ev.Endpoints))
	}
	return ev, err
}

func (r *Rotator) rotate(cfg Config, seq int, ev *Event) error {
	if !cfg.Enabled {
		return errors.New("rotation is off")
	}
	ups, err := r.be.Uplinks()
	if err != nil {
		return err
	}
	pool := poolOf(cfg, ups)
	if len(pool) == 0 {
		return errors.New("no uplinks in the rotation pool")
	}
	// units: single uplinks, or provider groups (all uplinks of a provider
	// switch together)
	unitOf := func(u Uplink) string {
		if cfg.Unit == "provider" {
			return ProviderOf(u.Name, cfg.Groups)
		}
		return u.Name
	}
	var units []Uplink
	var cur []string
	for _, u := range pool {
		k := unitOf(u)
		if !slices.ContainsFunc(units, func(x Uplink) bool { return x.Name == k }) {
			units = append(units, Uplink{Name: k})
		}
		if u.Enabled && !slices.Contains(cur, k) {
			cur = append(cur, k)
		}
	}
	n := cfg.Active
	if n < 1 || n > len(units) {
		n = len(units) // 0 = all: only the servers change
	}
	pick := pickSet(units, n, cfg.Order, seq, cur)
	var next []string
	for _, u := range pool {
		if slices.Contains(pick, unitOf(u)) {
			next = append(next, u.Name)
		}
	}
	if n == len(units) && !(cfg.Endpoints && hasEndpoints(pool)) && len(units) > 0 {
		// nothing would change
		return errors.New("all of the pool stays active and no uplink has alternative servers – nothing to rotate")
	}
	ev.Active = next
	ev.Endpoints = map[string]string{}
	for _, u := range pool {
		on := slices.Contains(next, u.Name)
		conf := u.Conf
		if on && cfg.Endpoints && !u.OpenVPN {
			if c, ep, ok := nextEndpoint(conf, cfg.Order, seq); ok {
				conf = c
				ev.Endpoints[u.Name] = ep
			}
		}
		if on == u.Enabled && conf == u.Conf {
			continue
		}
		if err := r.be.Update(u.Name, on, conf); err != nil {
			return fmt.Errorf("%s: %w", u.Name, err)
		}
	}
	r.be.Apply()
	return nil
}

func hasEndpoints(pool []Uplink) bool {
	for _, u := range pool {
		if p, _ := Peers(u.Conf); !u.OpenVPN && len(p) > 1 {
			return true
		}
	}
	return false
}

// pickSet chooses n uplinks: sequential slides a window through the pool,
// random picks a set that differs from the current one when possible.
func pickSet(pool []Uplink, n int, order string, seq int, cur []string) []string {
	names := make([]string, len(pool))
	for i, u := range pool {
		names[i] = u.Name
	}
	if order == "sequential" {
		start := ((seq + 1) * n) % len(names)
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, names[(start+i)%len(names)])
		}
		return out
	}
	same := func(a []string) bool {
		if len(a) != len(cur) {
			return false
		}
		for _, x := range a {
			if !slices.Contains(cur, x) {
				return false
			}
		}
		return true
	}
	var out []string
	for try := 0; try < 8; try++ {
		p := slices.Clone(names)
		rand.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
		out = p[:n]
		if !same(out) || len(names) == n {
			break
		}
	}
	slices.Sort(out)
	return out
}

// Start runs the timer until stop is closed.
func (r *Rotator) Start(stop <-chan struct{}) {
	go func() {
		for {
			r.mu.Lock()
			next := r.next
			r.mu.Unlock()
			wait := time.Minute
			if !next.IsZero() {
				if d := time.Until(next); d < wait {
					wait = max(d, time.Second)
				}
			}
			select {
			case <-stop:
				return
			case <-r.wake:
				continue
			case <-time.After(wait):
			}
			r.mu.Lock()
			due := r.cfg.Enabled && r.cfg.Auto && !r.next.IsZero() && !r.now().Before(r.next)
			if due {
				// try again later on failure; a success sets the next time
				r.next = r.now().Add(r.cfg.Interval)
			}
			r.mu.Unlock()
			if due {
				_, _ = r.RotateNow("auto")
			}
		}
	}()
}

// --- WireGuard endpoint alternatives ----------------------------------------

// Peer is one alternative server of a WireGuard uplink.
type Peer struct {
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
}

// Peers reads the [Rotation] section (Peer = PUBKEY, host:port) and the index
// of the server in use (Current = n, default -1: the [Peer] as written).
func Peers(conf string) ([]Peer, int) {
	var out []Peer
	cur := -1
	in := false
	for _, l := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			in = strings.EqualFold(t, "[rotation]")
			continue
		}
		if !in || t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "peer":
			pk, ep, ok := strings.Cut(strings.TrimSpace(v), ",")
			if ok && strings.TrimSpace(pk) != "" && strings.TrimSpace(ep) != "" {
				out = append(out, Peer{PublicKey: strings.TrimSpace(pk), Endpoint: strings.TrimSpace(ep)})
			}
		case "current":
			fmt.Sscanf(strings.TrimSpace(v), "%d", &cur)
		}
	}
	return out, cur
}

// SetPeers writes the [Rotation] section (nil removes it).
func SetPeers(conf string, peers []Peer, current int) string {
	conf = stripSection(conf, "rotation")
	if len(peers) == 0 {
		return conf
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(conf, "\n") + "\n\n[Rotation]\n")
	for _, p := range peers {
		fmt.Fprintf(&b, "Peer = %s, %s\n", p.PublicKey, p.Endpoint)
	}
	if current >= 0 {
		fmt.Fprintf(&b, "Current = %d\n", current)
	}
	return b.String()
}

// nextEndpoint moves the [Peer] to the next alternative.
func nextEndpoint(conf, order string, seq int) (string, string, bool) {
	peers, cur := Peers(conf)
	if len(peers) < 2 {
		return conf, "", false
	}
	idx := (cur + 1) % len(peers)
	if order != "sequential" {
		for try := 0; try < 8; try++ {
			idx = rand.IntN(len(peers))
			if idx != cur {
				break
			}
		}
	}
	p := peers[idx]
	out := setPeerKV(conf, "PublicKey", p.PublicKey)
	out = setPeerKV(out, "Endpoint", p.Endpoint)
	out = SetPeers(out, peers, idx)
	return out, p.Endpoint, true
}

// setPeerKV replaces key in the first [Peer] section.
func setPeerKV(conf, key, val string) string {
	lines := strings.Split(conf, "\n")
	in, done := false, false
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			if in && !done {
				lines = append(lines[:i], append([]string{key + " = " + val}, lines[i:]...)...)
				done = true
				break
			}
			in = strings.EqualFold(t, "[peer]") && !done
			continue
		}
		if in && !done {
			if k, _, ok := strings.Cut(t, "="); ok && strings.EqualFold(strings.TrimSpace(k), key) {
				lines[i] = key + " = " + val
				done = true
			}
		}
	}
	if in && !done {
		lines = append(lines, key+" = "+val)
	}
	return strings.Join(lines, "\n")
}

func stripSection(conf, name string) string {
	var out []string
	skip := false
	for _, l := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			skip = strings.EqualFold(strings.Trim(t, "[]"), name)
		}
		if !skip {
			out = append(out, l)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

// ParsePeerLines reads alternative servers, one per line:
// "PUBLICKEY, host:port" (empty lines and # comments are skipped).
func ParsePeerLines(text string) ([]Peer, error) {
	var peers []Peer
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		pk, ep, ok := strings.Cut(l, ",")
		pk, ep = strings.TrimSpace(pk), strings.TrimSpace(ep)
		if !ok || len(pk) != 44 || !strings.HasSuffix(pk, "=") || !strings.Contains(ep, ":") {
			return nil, fmt.Errorf("line %q: expected PUBLICKEY, host:port", l)
		}
		peers = append(peers, Peer{PublicKey: pk, Endpoint: ep})
	}
	return peers, nil
}
