package sinkhole

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxListBytes = 64 << 20 // one download
	maxEntries   = 4 << 20  // all lists together: 32 MB of RAM
	retryAfter   = 5 * time.Minute
	retryUplink  = 20 * time.Second // the tunnels are still coming up
)

// ErrNoUplink is what dial returns while no tunnel is up.
var ErrNoUplink = errors.New("no uplink is up")

// set is a sorted list of name hashes: 8 bytes per name. The hash is seeded
// at random, so nobody can prepare a name that collides with a listed one.
type set []uint64

func (s set) has(h uint64) bool { _, ok := slices.BinarySearch(s, h); return ok }

var seed = maphash.MakeSeed()

func hash(name string, exact bool) uint64 {
	h := maphash.String(seed, name)
	if exact {
		h ^= 0x9e3779b97f4a7c15
	}
	return h
}

func seal(s set) set { slices.Sort(s); return slices.Clip(slices.Compact(s)) }

type loaded struct {
	name  string
	names set
}

// Policy is what applies to one client: an immutable snapshot used by the
// queries. A nil Policy blocks nothing.
type Policy struct {
	allow, deny set
	lists       []loaded
}

// Verdict is the decision about one name.
type Verdict struct {
	Blocked bool `json:"blocked"`
	// Allowed: an own exception matches.
	Allowed bool `json:"allowed,omitempty"`
	// Rule is the entry that matched (the name or a parent domain).
	Rule string `json:"rule,omitempty"`
	// List names the block list ("" = own entry).
	List string `json:"list,omitempty"`
}

// Check: own entries win over the lists, among them the most specific one,
// and an exception over a block entry of the same name.
func (p *Policy) Check(name string) Verdict {
	if p == nil {
		return Verdict{}
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for q, ok := name, true; ok; q, ok = parentName(q) {
		h := hash(q, false)
		if p.allow.has(h) {
			return Verdict{Allowed: true, Rule: q}
		}
		if p.deny.has(h) {
			return Verdict{Blocked: true, Rule: q}
		}
	}
	for _, l := range p.lists {
		if l.names.has(hash(name, true)) {
			return Verdict{Blocked: true, Rule: name, List: l.name}
		}
		for q, ok := name, true; ok; q, ok = parentName(q) {
			if l.names.has(hash(q, false)) {
				return Verdict{Blocked: true, Rule: q, List: l.name}
			}
		}
	}
	return Verdict{}
}

func parentName(s string) (string, bool) {
	_, p, ok := strings.Cut(s, ".")
	return p, ok
}

type netPolicy struct {
	net netip.Prefix
	p   *Policy
}

// compiled holds the policies in force. An entry with a nil Policy means
// "off for this client".
type compiled struct {
	general *Policy
	host    bool
	vlan    map[int]*Policy
	ip      map[netip.Addr]*Policy
	mac     map[string]*Policy
	nets    []netPolicy // smallest subnet first
}

// meta describes a cached list (<id>.json beside <id>.gz).
type meta struct {
	URL       string    `json:"url"`
	ETag      string    `json:"etag,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
	Entries   int       `json:"entries"`
}

type listState struct {
	meta
	names   set
	lastTry time.Time
	retry   time.Duration // after lastTry, when err is set
	err     string
}

// Engine holds the lists. A nil *Engine never blocks.
type Engine struct {
	dir string
	// dial connects through a tunnel; nil: no downloads.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// client is replaced in tests.
	client *http.Client

	c      atomic.Pointer[compiled]
	paused atomic.Int64 // unix seconds; 0 = not paused
	wake   chan struct{}

	mu    sync.Mutex // cfg, lists, force, busy
	cfg   Config
	lists map[string]*listState
	force bool
	busy  bool

	macs  macTable
	stats stats
}

// New makes an engine that caches its lists in dir and downloads through dial.
func New(dir string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Engine {
	e := &Engine{dir: dir, dial: dial, lists: map[string]*listState{}, wake: make(chan struct{}, 1)}
	e.c.Store(&compiled{})
	e.macs.read = readARP
	e.client = &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			DialContext:         func(ctx context.Context, network, addr string) (net.Conn, error) { return e.dial(ctx, network, addr) },
			TLSHandshakeTimeout: 15 * time.Second,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > 5 {
				return errors.New("redirect refused")
			}
			return nil
		},
	}
	return e
}

// Configure applies the settings. Own names work at once; lists that are new
// are loaded by Run in the background.
func (e *Engine) Configure(c Config) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.cfg = c
	want := map[string]bool{}
	for _, s := range c.sources() {
		want[s.id] = true
	}
	for id := range e.lists {
		if !want[id] {
			delete(e.lists, id)
		}
	}
	e.publish()
	e.mu.Unlock()
	e.poke()
}

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// publish installs the policies anew; e.mu is held.
func (e *Engine) publish() {
	own := map[string]set{} // pasted lists, hashed once
	allowAll, deny := hashAll(e.cfg.Allow), hashAll(e.cfg.Deny)
	build := func(refs, allow []string) *Policy {
		p := &Policy{allow: allowAll, deny: deny}
		if len(allow) > 0 {
			p.allow = seal(append(slices.Clone(allowAll), hashAll(allow)...))
		}
		for _, ref := range refs {
			s, ok := e.cfg.resolve(ref)
			if !ok {
				continue
			}
			var names set
			if s.url == "" {
				if names, ok = own[s.id]; !ok {
					names = hashAll(s.names)
					own[s.id] = names
				}
			} else if l := e.lists[s.id]; l != nil {
				names = l.names
			}
			if len(names) > 0 {
				p.lists = append(p.lists, loaded{s.name, names})
			}
		}
		return p
	}
	c := &compiled{host: e.cfg.Host, vlan: map[int]*Policy{}, ip: map[netip.Addr]*Policy{}, mac: map[string]*Policy{}}
	if e.cfg.Enabled {
		c.general = build(e.cfg.ListIDs(), nil)
	}
	for _, t := range e.cfg.Targets {
		var p *Policy
		if t.Enabled {
			p = build(e.cfg.listsOf(t), t.Allow)
		}
		switch w := parseTarget(t.Target); w.kind {
		case targetVLAN:
			c.vlan[w.vlan] = p
		case targetIP:
			c.ip[w.net.Addr()] = p
		case targetMAC:
			c.mac[w.mac] = p
		case targetNet:
			c.nets = append(c.nets, netPolicy{w.net, p})
		}
	}
	slices.SortFunc(c.nets, func(a, b netPolicy) int { return b.net.Bits() - a.net.Bits() })
	e.c.Store(c)
}

func hashAll(names []string) set {
	s := make(set, 0, len(names))
	for _, n := range names {
		s = append(s, hash(n, false))
	}
	return seal(s)
}

// Policy returns what applies to a client: its own entry (MAC, then address),
// else the one of its subnet or VLAN (0 = none), else the general one; nil = nothing is
// blocked. host marks queries of the box itself.
func (e *Engine) Policy(src netip.Addr, vlanID int, host bool) *Policy {
	if e == nil || !e.Paused().IsZero() {
		return nil
	}
	c := e.c.Load()
	if host && !c.host {
		return nil
	}
	return c.find(src, vlanID, &e.macs)
}

func (c *compiled) find(src netip.Addr, vlanID int, macs *macTable) *Policy {
	src = src.Unmap()
	if len(c.mac) > 0 {
		if m := macs.lookup(src); m != "" {
			if p, ok := c.mac[m]; ok {
				return p
			}
		}
	}
	if p, ok := c.ip[src]; ok {
		return p
	}
	for _, n := range c.nets {
		if n.net.Contains(src) {
			return n.p
		}
	}
	if p, ok := c.vlan[vlanID]; ok && vlanID != 0 {
		return p
	}
	return c.general
}

// Paused reports until when blocking is suspended (zero = it is not).
func (e *Engine) Paused() time.Time {
	if e == nil {
		return time.Time{}
	}
	if u := e.paused.Load(); u > time.Now().Unix() {
		return time.Unix(u, 0)
	}
	return time.Time{}
}

// Pause suspends blocking for d (0 = resume). It does not survive a restart.
func (e *Engine) Pause(d time.Duration) {
	if d <= 0 {
		e.paused.Store(0)
		return
	}
	e.paused.Store(time.Now().Add(d).Unix())
}

// Refresh downloads all lists now (in the background).
func (e *Engine) Refresh() {
	e.mu.Lock()
	e.force = true
	e.mu.Unlock()
	e.poke()
}

// Run loads the cached lists, and downloads the missing and old ones, first
// after delay (the tunnels have to come up), until ctx ends.
func (e *Engine) Run(ctx context.Context, delay time.Duration) {
	start := time.Now().Add(delay)
	for {
		e.loadCached()
		wait := time.Until(start)
		if wait <= 0 {
			wait = e.fetchDue(ctx)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-e.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// loadCached reads the selected lists that are not in memory from disk and
// removes the files of lists that are no longer selected.
func (e *Engine) loadCached() {
	e.mu.Lock()
	cfg := e.cfg
	var todo []source
	for _, s := range cfg.sources() {
		if e.lists[s.id] == nil {
			todo = append(todo, s)
		}
	}
	e.mu.Unlock()
	for _, s := range todo {
		st := &listState{}
		if err := e.readCache(s, st); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("dns sinkhole: cached list unreadable, downloading it again", "list", s.name, "error", err)
			*st = listState{}
		}
		e.install(s, st)
	}
	if len(cfg.sources()) > 0 { // switched off: keep the files for the next time
		e.removeStale(cfg)
	}
}

// install puts a list into use unless it was deselected meanwhile.
func (e *Engine) install(s source, st *listState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range e.cfg.sources() {
		if x.id == s.id {
			e.lists[s.id] = st
			e.publish()
			return
		}
	}
}

func (e *Engine) file(id, ext string) string { return filepath.Join(e.dir, id+ext) }

func (e *Engine) readCache(s source, st *listState) error {
	b, err := os.ReadFile(e.file(s.id, ".json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &st.meta); err != nil {
		return err
	}
	if st.URL != s.url {
		return os.ErrNotExist
	}
	f, err := os.Open(e.file(s.id, ".gz"))
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	st.names, err = collect(z, min(max(st.Entries, 0), maxEntries))
	return err
}

func collect(r io.Reader, hint int) (set, error) {
	names := make(set, 0, hint)
	err := readList(r, func(n string, exact bool) error {
		if len(names) >= maxEntries {
			return fmt.Errorf("more than %d names", maxEntries)
		}
		names = append(names, hash(n, exact))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return seal(names), nil
}

func (e *Engine) removeStale(cfg Config) {
	keep := map[string]bool{}
	for _, s := range cfg.sources() {
		keep[s.id] = true
	}
	files, _ := os.ReadDir(e.dir)
	for _, f := range files {
		id, _, _ := strings.Cut(f.Name(), ".")
		// no download is running now, so a temporary file is left from a crash
		if (!keep[id] || strings.Contains(f.Name(), ".tmp")) && (strings.HasPrefix(id, "url-") || strings.HasPrefix(id, "hagezi-")) {
			_ = os.Remove(filepath.Join(e.dir, f.Name()))
		}
	}
}

// fetchDue downloads what is due and returns the time until the next look.
func (e *Engine) fetchDue(ctx context.Context) time.Duration {
	e.mu.Lock()
	srcs, force, every := e.cfg.sources(), e.force, e.cfg.Interval
	e.force = false
	if every < time.Hour {
		every = 24 * time.Hour
	}
	e.busy = len(srcs) > 0
	e.mu.Unlock()
	next := every
	for _, s := range srcs {
		e.mu.Lock()
		st := e.lists[s.id]
		var cur listState
		if st != nil {
			cur = *st
		}
		e.mu.Unlock()
		if st == nil {
			continue // deselected, or added a moment ago: the wake-up is pending
		}
		due := time.Until(cur.FetchedAt.Add(every))
		if due > every { // fetched "in the future": the clock was wrong then
			due = 0
		}
		if cur.err != "" {
			due = max(due, time.Until(cur.lastTry.Add(cur.retry)))
		}
		if due > 0 && !force {
			next = min(next, due)
			continue
		}
		upd, err := e.fetch(ctx, s, cur)
		if ctx.Err() != nil {
			break
		}
		upd.lastTry = time.Now()
		if err != nil {
			upd = cur // a failed download never removes names in use
			upd.lastTry, upd.err = time.Now(), err.Error()
			upd.retry = retryAfter
			if errors.Is(err, ErrNoUplink) {
				upd.retry = retryUplink
			}
			next = min(next, upd.retry)
			slog.Warn("dns sinkhole: download failed, keeping the current list", "list", s.name, "names", len(cur.names), "error", err)
		} else {
			slog.Info("dns sinkhole: list up to date", "list", s.name, "names", len(upd.names))
		}
		e.install(s, &upd)
	}
	e.mu.Lock()
	e.busy = false
	e.mu.Unlock()
	return max(next, time.Second)
}

func (e *Engine) fetch(ctx context.Context, s source, cur listState) (listState, error) {
	if e.dial == nil {
		return cur, ErrNoUplink
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return cur, err
	}
	req.Header.Set("User-Agent", "mpvpn")
	if cur.ETag != "" && len(cur.names) > 0 {
		req.Header.Set("If-None-Match", cur.ETag)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return cur, err
	}
	defer resp.Body.Close()
	now := time.Now().UTC().Truncate(time.Second)
	if resp.StatusCode == http.StatusNotModified && len(cur.names) > 0 {
		cur.FetchedAt, cur.err = now, ""
		e.writeMeta(s, cur.meta)
		return cur, nil
	}
	if resp.StatusCode != http.StatusOK {
		return cur, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body := &capped{r: resp.Body, left: maxListBytes}
	// The text goes to the disk cache while it is read; without a writable
	// disk the list still works, it is just downloaded again after a restart.
	var cache *os.File
	if err := os.MkdirAll(e.dir, 0o700); err == nil {
		cache, _ = os.CreateTemp(e.dir, s.id+".tmp-*")
	}
	var r io.Reader = body
	var z *gzip.Writer
	if cache != nil {
		defer os.Remove(cache.Name()) // gone after the rename
		defer cache.Close()
		z = gzip.NewWriter(cache)
		r = io.TeeReader(body, &quiet{w: z})
	}
	names, err := collect(r, cur.Entries)
	if err != nil {
		return cur, err
	}
	others := 0
	e.mu.Lock()
	for id, l := range e.lists {
		if id != s.id {
			others += len(l.names)
		}
	}
	e.mu.Unlock()
	if len(names)+others > maxEntries {
		return cur, fmt.Errorf("all lists together have more than %d names", maxEntries)
	}
	n := listState{meta: meta{URL: s.url, ETag: resp.Header.Get("ETag"), FetchedAt: now, Entries: len(names)}, names: names}
	if cache != nil && z.Close() == nil && cache.Close() == nil && os.Rename(cache.Name(), e.file(s.id, ".gz")) == nil {
		e.writeMeta(s, n.meta)
	}
	return n, nil
}

func (e *Engine) writeMeta(s source, m meta) {
	b, _ := json.Marshal(m)
	tmp := e.file(s.id, ".json.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, e.file(s.id, ".json"))
	}
}

// capped fails (instead of ending early) when a download is too large.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, fmt.Errorf("larger than %d MB", maxListBytes>>20)
	}
	return n, err
}

// quiet drops write errors (a full disk must not stop the download) and
// remembers them: z.Close then fails too, so no broken file is installed.
type quiet struct {
	w      io.Writer
	failed bool
}

func (q *quiet) Write(p []byte) (int, error) {
	if !q.failed {
		_, err := q.w.Write(p)
		q.failed = err != nil
	}
	return len(p), nil
}

// ListStatus is one list in use as shown in the UI and the shell.
type ListStatus struct {
	ID        string `json:"id"` // as in the configuration
	Name      string `json:"name"`
	Entries   int    `json:"entries"`
	FetchedAt string `json:"fetched_at,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Status is the state of the engine.
type Status struct {
	Active      bool         `json:"active"` // on for at least one client
	Busy        bool         `json:"busy"`
	PausedUntil string       `json:"paused_until,omitempty"`
	Lists       []ListStatus `json:"lists"`
}

// Status reports the lists in use.
func (e *Engine) Status() Status {
	st := Status{Lists: []ListStatus{}}
	if e == nil {
		return st
	}
	if p := e.Paused(); !p.IsZero() {
		st.PausedUntil = p.UTC().Format(time.RFC3339)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st.Active, st.Busy = e.cfg.active(), e.busy
	for _, ref := range e.cfg.refs() {
		s, ok := e.cfg.resolve(ref)
		x := ListStatus{ID: ref, Name: s.name, Entries: len(s.names)}
		if !ok {
			x.Name, x.Error = ref, "unknown list"
		} else if l := e.lists[s.id]; l != nil && s.url != "" {
			x.Entries, x.Error = len(l.names), l.err
			if !l.FetchedAt.IsZero() {
				x.FetchedAt = l.FetchedAt.UTC().Format(time.RFC3339)
			}
		}
		st.Lists = append(st.Lists, x)
	}
	return st
}

// LoadCache reads the selected lists from disk (for the shell commands, which
// run beside the service).
func (e *Engine) LoadCache() {
	e.mu.Lock()
	todo := e.cfg.sources()
	e.mu.Unlock()
	for _, s := range todo {
		st := &listState{}
		if err := e.readCache(s, st); err != nil {
			st = &listState{err: "not downloaded yet"}
		}
		e.install(s, st)
	}
}
