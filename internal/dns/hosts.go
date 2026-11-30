package dns

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// maxIPsPerAnswer caps how many addresses of one DNS answer are remembered.
// Legitimate answers carry a handful; a hostile zone can return hundreds.
const maxIPsPerAnswer = 16

// HostIndex maps resolved IPs back to the queried domain so domain-based
// routing rules can match subsequent TCP/UDP flows. It is a bounded LRU: it
// never holds more than maxSize addresses, and every operation is O(1), so a
// client resolving random names cannot grow it or slow down new flows.
type HostIndex struct {
	mu      sync.Mutex
	ip      map[netip.Addr]*list.Element
	order   *list.List // front = most recently remembered
	maxSize int
}

type hostEnt struct {
	ip        netip.Addr
	domain    string
	expiresAt time.Time
}

func NewHostIndex(maxSize int) *HostIndex {
	if maxSize <= 0 {
		maxSize = 4096
	}
	h := &HostIndex{
		ip:      make(map[netip.Addr]*list.Element, maxSize),
		order:   list.New(),
		maxSize: maxSize,
	}
	go h.evictLoop()
	return h
}

func (h *HostIndex) Remember(domain string, ips []netip.Addr, ttl time.Duration) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" || len(ips) == 0 {
		return
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	if len(ips) > maxIPsPerAnswer {
		ips = ips[:maxIPsPerAnswer]
	}
	exp := time.Now().Add(ttl)

	h.mu.Lock()
	defer h.mu.Unlock()
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		if el, ok := h.ip[ip]; ok {
			el.Value = hostEnt{ip: ip, domain: domain, expiresAt: exp}
			h.order.MoveToFront(el)
			continue
		}
		for len(h.ip) >= h.maxSize {
			h.removeLocked(h.order.Back())
		}
		h.ip[ip] = h.order.PushFront(hostEnt{ip: ip, domain: domain, expiresAt: exp})
	}
}

func (h *HostIndex) Lookup(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	el, ok := h.ip[ip]
	if !ok {
		return ""
	}
	ent := el.Value.(hostEnt)
	if time.Now().After(ent.expiresAt) {
		h.removeLocked(el)
		return ""
	}
	return ent.domain
}

func (h *HostIndex) Size() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.ip)
}

func (h *HostIndex) removeLocked(el *list.Element) {
	if el == nil {
		return
	}
	delete(h.ip, el.Value.(hostEnt).ip)
	h.order.Remove(el)
}

func (h *HostIndex) evictLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		h.mu.Lock()
		for el := h.order.Back(); el != nil; {
			prev := el.Prev()
			if now.After(el.Value.(hostEnt).expiresAt) {
				h.removeLocked(el)
			}
			el = prev
		}
		h.mu.Unlock()
	}
}
