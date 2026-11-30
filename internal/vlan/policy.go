// Package vlan applies MPVPN's VLANs: the 802.1Q interfaces on the host
// (link.go) and the routing policy that ties each VLAN's clients to its
// uplinks (this file). docs/vlan.md.
package vlan

import (
	"net/netip"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

// Entry is one VLAN as the data path sees it.
type Entry struct {
	ID       int
	Name     string
	Iface    string
	Parent   string
	Prefix   netip.Prefix // network (masked)
	Gateway  netip.Addr   // MPVPN's address in it
	Uplinks  []string     // pool; empty = all uplinks
	Fallback bool
	Admin    bool
	Isolate  bool
	pool     map[string]bool
}

// Restricted reports whether the VLAN has its own uplink pool.
func (e *Entry) Restricted() bool { return e != nil && len(e.pool) > 0 }

// Allows reports whether name is in the VLAN's pool (always true without a
// pool).
func (e *Entry) Allows(name string) bool {
	if e == nil || len(e.pool) == 0 {
		return true
	}
	return e.pool[name]
}

// Policy is the set of VLANs; replaced as a whole on every change.
type Policy struct {
	entries []*Entry
}

// Named is anything with a name (an uplink).
type Named interface{ Name() string }

// NewPolicy builds the policy from the configuration. VLANs with an invalid
// address are skipped (config validation rejects them earlier). parent
// resolves an empty parent interface.
func NewPolicy(vs []config.VLANConfig, parent func() string) *Policy {
	p := &Policy{}
	for _, v := range vs {
		pfx, err := v.Prefix()
		if err != nil {
			continue
		}
		par := v.Parent
		if par == "" && parent != nil {
			par = parent()
		}
		e := &Entry{ID: v.ID, Name: v.DisplayName(), Iface: config.VLANIface(par, v.ID), Parent: par, Prefix: pfx.Masked(),
			Gateway: pfx.Addr(), Uplinks: append([]string(nil), v.Uplinks...), Fallback: v.Fallback, Admin: v.Admin, Isolate: v.Isolate,
			pool: map[string]bool{}}
		for _, u := range v.Uplinks {
			e.pool[u] = true
		}
		p.entries = append(p.entries, e)
	}
	return p
}

// Entries returns the VLANs (do not modify).
func (p *Policy) Entries() []*Entry {
	if p == nil {
		return nil
	}
	return p.entries
}

// Lookup returns the VLAN whose network contains src (nil = none).
func (p *Policy) Lookup(src netip.Addr) *Entry {
	if p == nil || !src.IsValid() {
		return nil
	}
	src = src.Unmap()
	for _, e := range p.entries {
		if e.Prefix.Contains(src) {
			return e
		}
	}
	return nil
}

// AdminIfaces are the interfaces of the VLANs that may reach the admin UI.
func (p *Policy) AdminIfaces() []string {
	var out []string
	for _, e := range p.Entries() {
		if e.Admin {
			out = append(out, e.Iface)
		}
	}
	return out
}

// AdminAllowed reports whether a client address may reach the admin UI:
// always when no VLAN is marked admin, otherwise only from those VLANs.
func (p *Policy) AdminAllowed(src netip.Addr) bool {
	if len(p.AdminIfaces()) == 0 {
		return true
	}
	if src.IsLoopback() {
		return true
	}
	e := p.Lookup(src)
	return e != nil && e.Admin
}

var current atomic.Pointer[Policy]

// Set installs the policy used by the data path (ingress, DNS).
func Set(p *Policy) { current.Store(p) }

// Current is the policy in force (nil = no VLANs).
func Current() *Policy { return current.Load() }

// Candidates narrows ups to what a flow from src may use. The entry is the
// client's VLAN (nil = not in a VLAN, ups unchanged). An empty result means
// drop: the VLAN's own uplinks are all down and it has no fallback.
func Candidates[T Named](p *Policy, src netip.Addr, ups []T) ([]T, *Entry) {
	e := p.Lookup(src)
	if !e.Restricted() {
		return ups, e
	}
	out := make([]T, 0, len(ups))
	healthy := 0
	for _, u := range ups {
		if e.pool[u.Name()] {
			out = append(out, u)
			if h, ok := any(u).(interface{ Healthy() bool }); !ok || h.Healthy() {
				healthy++
			}
		}
	}
	if healthy == 0 && e.Fallback {
		return ups, e
	}
	return out, e
}
