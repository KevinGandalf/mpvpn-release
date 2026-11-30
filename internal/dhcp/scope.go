package dhcp

import "strings"

// ScopedStore keeps the leases of several servers (the LAN and each VLAN) in
// one lease table: a VLAN's leases are stored under "<scope>|<mac>", the
// LAN's (Scope "") without a prefix. Each server sees only its own.
type ScopedStore struct {
	Store
	Scope string
}

func (s ScopedStore) key(mac string) string {
	if s.Scope == "" {
		return mac
	}
	return s.Scope + "|" + mac
}

func (s ScopedStore) LoadLeases() ([]Lease, error) {
	all, err := s.Store.LoadLeases()
	if err != nil {
		return nil, err
	}
	var out []Lease
	for _, l := range all {
		scope, mac, scoped := strings.Cut(l.MAC, "|")
		switch {
		case s.Scope == "" && !scoped:
			out = append(out, l)
		case s.Scope != "" && scoped && scope == s.Scope:
			l.MAC = mac
			out = append(out, l)
		}
	}
	return out, nil
}

func (s ScopedStore) SaveLease(l Lease) error {
	l.MAC = s.key(l.MAC)
	return s.Store.SaveLease(l)
}

func (s ScopedStore) DeleteLease(mac string) error { return s.Store.DeleteLease(s.key(mac)) }

// MemStore keeps leases in memory only (no admin database).
type MemStore struct{ m map[string]Lease }

func (s *MemStore) LoadLeases() ([]Lease, error) {
	var out []Lease
	for _, l := range s.m {
		out = append(out, l)
	}
	return out, nil
}

func (s *MemStore) SaveLease(l Lease) error {
	if s.m == nil {
		s.m = map[string]Lease{}
	}
	s.m[l.MAC] = l
	return nil
}

func (s *MemStore) DeleteLease(mac string) error { delete(s.m, mac); return nil }
