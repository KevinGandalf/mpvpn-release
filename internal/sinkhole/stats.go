package sinkhole

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Statistics of the blocker: how much, when, what and for which device. RAM
// only and bounded; off with the No-Log mode or without Top-Domains, and
// without devices when their history is off (clients.log).

const (
	statNames   = 1000
	statClients = 1000
	statRecent  = 2000
	slotLen     = 30 * time.Minute
	slots       = 48 // 24 hours
)

type stats struct {
	mu      sync.Mutex
	on      bool
	devices bool
	now     func() time.Time

	since          time.Time
	total, blocked uint64
	slot           map[int64]*Slot // by start / slotLen
	names          map[string]*NameCount
	clients        map[netip.Addr]*ClientCount
	recent         []Event // ring
	next           int
}

// Slot is one half hour of the course of the day.
type Slot struct {
	Start   time.Time `json:"start"`
	Total   uint64    `json:"total"`
	Blocked uint64    `json:"blocked"`
}

// NameCount is a blocked name.
type NameCount struct {
	Name  string    `json:"name"`
	Count uint64    `json:"count"`
	Last  time.Time `json:"last"`
	List  string    `json:"list,omitempty"`
}

// ClientCount is a device.
type ClientCount struct {
	IP      netip.Addr `json:"ip"`
	Total   uint64     `json:"total"`
	Blocked uint64     `json:"blocked"`
	Last    time.Time  `json:"last"`
}

// Event is one blocked query.
type Event struct {
	At     time.Time  `json:"at"`
	Name   string     `json:"name"`
	Client netip.Addr `json:"client,omitzero"`
	List   string     `json:"list,omitempty"`
}

// Report is what the admin UI shows.
type Report struct {
	On      bool          `json:"on"`
	Devices bool          `json:"devices"`
	Since   time.Time     `json:"since"`
	Total   uint64        `json:"total"`
	Blocked uint64        `json:"blocked"`
	Slots   []Slot        `json:"slots"`
	Names   []NameCount   `json:"names"`
	Clients []ClientCount `json:"clients"`
	Recent  []Event       `json:"recent"`
}

func (s *stats) time() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *stats) reset() {
	s.since, s.total, s.blocked = s.time(), 0, 0
	s.slot, s.names, s.clients = map[int64]*Slot{}, map[string]*NameCount{}, map[netip.Addr]*ClientCount{}
	s.recent, s.next = nil, 0
}

// SetStats switches counting, and counting per device, on or off. A change
// deletes what was recorded.
func (e *Engine) SetStats(on, devices bool) {
	if e == nil {
		return
	}
	s := &e.stats
	s.mu.Lock()
	defer s.mu.Unlock()
	devices = devices && on
	if on != s.on || devices != s.devices {
		s.on, s.devices = on, devices
		s.reset()
	}
}

// ResetStats clears the counts.
func (e *Engine) ResetStats() {
	e.stats.mu.Lock()
	e.stats.reset()
	e.stats.mu.Unlock()
}

// Count records a query the blocker decided about.
func (e *Engine) Count(name string, client netip.Addr, v Verdict) {
	e.stats.add(name, client.Unmap(), v, true)
}

// CountAlias turns a query already counted as passed into a blocked one: its
// answer led to a listed name.
func (e *Engine) CountAlias(name string, client netip.Addr, v Verdict) {
	e.stats.add(name, client.Unmap(), v, false)
}

func (s *stats) add(name string, client netip.Addr, v Verdict, query bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.on {
		return
	}
	now := s.time()
	k := now.UnixNano() / int64(slotLen)
	sl := s.slot[k]
	if sl == nil {
		for old := range s.slot {
			if old <= k-slots {
				delete(s.slot, old)
			}
		}
		sl = &Slot{}
		s.slot[k] = sl
	}
	var c *ClientCount
	if s.devices && client.IsValid() {
		if c = s.clients[client]; c == nil {
			evict(s.clients, statClients, func(c *ClientCount) time.Time { return c.Last })
			c = &ClientCount{IP: client}
			s.clients[client] = c
		}
		c.Last = now
	}
	if query {
		s.total++
		sl.Total++
		if c != nil {
			c.Total++
		}
	}
	if !v.Blocked {
		return
	}
	s.blocked++
	sl.Blocked++
	if c != nil {
		c.Blocked++
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	n := s.names[name]
	if n == nil {
		evict(s.names, statNames, func(n *NameCount) time.Time { return n.Last })
		n = &NameCount{Name: name}
		s.names[name] = n
	}
	n.Count++
	n.Last, n.List = now, v.List
	ev := Event{At: now, Name: name, List: v.List}
	if s.devices {
		ev.Client = client
	}
	if len(s.recent) < statRecent {
		s.recent = append(s.recent, ev)
	} else {
		s.recent[s.next] = ev
	}
	s.next = (s.next + 1) % statRecent
}

// evict makes room in a full map: the older half goes.
func evict[K comparable, V any](m map[K]V, max int, last func(V) time.Time) {
	if len(m) < max {
		return
	}
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return last(m[keys[i]]).Before(last(m[keys[j]])) })
	for _, k := range keys[:len(keys)/2] {
		delete(m, k)
	}
}

// Report returns the statistics with at most n rows per table. With a client,
// names and recent queries are only that device's, taken from the last 2000
// blocked queries.
func (e *Engine) Report(n int, client netip.Addr) Report {
	r := Report{Slots: []Slot{}, Names: []NameCount{}, Clients: []ClientCount{}, Recent: []Event{}}
	if e == nil {
		return r
	}
	s := &e.stats
	s.mu.Lock()
	defer s.mu.Unlock()
	r.On, r.Devices, r.Since, r.Total, r.Blocked = s.on, s.devices, s.since, s.total, s.blocked
	if !s.on {
		return r
	}
	cur := s.time().UnixNano() / int64(slotLen)
	for k := cur - slots + 1; k <= cur; k++ {
		x := Slot{}
		if sl := s.slot[k]; sl != nil {
			x = *sl
		}
		x.Start = time.Unix(0, k*int64(slotLen)).UTC()
		r.Slots = append(r.Slots, x)
	}
	for _, c := range s.clients {
		r.Clients = append(r.Clients, *c)
	}
	sort.Slice(r.Clients, func(i, j int) bool {
		a, b := r.Clients[i], r.Clients[j]
		return a.Blocked > b.Blocked || a.Blocked == b.Blocked && a.IP.Less(b.IP)
	})
	names := s.names
	if client.IsValid() {
		names = map[string]*NameCount{}
	}
	for i := range s.recent { // newest first
		ev := s.recent[((s.next-1-i)%len(s.recent)+len(s.recent))%len(s.recent)]
		if client.IsValid() {
			if ev.Client != client {
				continue
			}
			c := names[ev.Name]
			if c == nil {
				c = &NameCount{Name: ev.Name, Last: ev.At, List: ev.List}
				names[ev.Name] = c
			}
			c.Count++
		}
		if len(r.Recent) < n {
			r.Recent = append(r.Recent, ev)
		}
	}
	for _, c := range names {
		r.Names = append(r.Names, *c)
	}
	sort.Slice(r.Names, func(i, j int) bool {
		a, b := r.Names[i], r.Names[j]
		return a.Count > b.Count || a.Count == b.Count && a.Name < b.Name
	})
	r.Names = r.Names[:min(n, len(r.Names))]
	r.Clients = r.Clients[:min(n, len(r.Clients))]
	return r
}
