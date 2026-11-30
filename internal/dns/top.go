package dns

import (
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Top counts DNS queries per site (registrable domain: www.netflix.com and
// api.netflix.com both count for netflix.com) and the way each went: an
// uplink name, "direct", "cache" or "local". Counts are kept in memory only
// and are bounded: when the table is full the rarely asked sites are dropped.
type Top struct {
	mu    sync.Mutex
	max   int
	since time.Time
	total uint64
	sites map[string]*topSite
}

type topSite struct {
	n    uint64
	via  map[string]uint64
	last time.Time
}

// TopEntry is one row of the overview.
type TopEntry struct {
	Domain string            `json:"domain"`
	Count  uint64            `json:"count"`
	Via    map[string]uint64 `json:"via"`
	Last   time.Time         `json:"last"`
}

// TopReport is the overview with the time counting started.
type TopReport struct {
	Since   time.Time  `json:"since"`
	Total   uint64     `json:"total"`
	Sites   int        `json:"sites"`
	Domains []TopEntry `json:"domains"`
}

func NewTop(max int) *Top {
	if max <= 0 {
		max = 5000
	}
	return &Top{max: max, since: time.Now(), sites: map[string]*topSite{}}
}

// Site maps a query name to the site it belongs to.
func Site(name string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return ""
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return s
	}
	return name
}

// Add counts one query for name, answered via the given path.
func (t *Top) Add(name, via string) {
	if t == nil {
		return
	}
	s := Site(name)
	if s == "" {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total++
	e := t.sites[s]
	if e == nil {
		if len(t.sites) >= t.max {
			t.prune()
		}
		e = &topSite{via: map[string]uint64{}}
		t.sites[s] = e
	}
	e.n++
	e.last = now
	if via != "" && (len(e.via) < 16 || e.via[via] > 0) {
		e.via[via]++
	}
}

// prune drops the least asked quarter of the table (ties: the oldest).
func (t *Top) prune() {
	type kv struct {
		k string
		e *topSite
	}
	all := make([]kv, 0, len(t.sites))
	for k, e := range t.sites {
		all = append(all, kv{k, e})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].e.n != all[j].e.n {
			return all[i].e.n < all[j].e.n
		}
		return all[i].e.last.Before(all[j].e.last)
	})
	for _, x := range all[:len(all)/4+1] {
		delete(t.sites, x.k)
	}
}

// Report returns the n most asked sites, optionally filtered by a substring.
func (t *Top) Report(n int, filter string) TopReport {
	t.mu.Lock()
	defer t.mu.Unlock()
	filter = strings.ToLower(strings.TrimSpace(filter))
	out := make([]TopEntry, 0, len(t.sites))
	for k, e := range t.sites {
		if filter != "" && !strings.Contains(k, filter) {
			continue
		}
		via := make(map[string]uint64, len(e.via))
		for p, c := range e.via {
			via[p] = c
		}
		out = append(out, TopEntry{Domain: k, Count: e.n, Via: via, Last: e.last})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Domain < out[j].Domain
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return TopReport{Since: t.since, Total: t.total, Sites: len(t.sites), Domains: out}
}

// Reset clears all counts.
func (t *Top) Reset() {
	t.mu.Lock()
	t.sites = map[string]*topSite{}
	t.total = 0
	t.since = time.Now()
	t.mu.Unlock()
}
