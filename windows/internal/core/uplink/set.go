package uplink

import "sync"

// Set is a mutex-protected list of uplinks shared by ingress, DNS, admin UI
// and the live-apply controller.
type Set struct {
	mu   sync.RWMutex
	list []Uplink
}

func NewSet(list []Uplink) *Set {
	s := &Set{}
	if len(list) > 0 {
		s.list = append([]Uplink(nil), list...)
	}
	return s
}

func (s *Set) Snapshot() []Uplink {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Uplink, len(s.list))
	copy(out, s.list)
	return out
}

func (s *Set) Replace(list []Uplink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append([]Uplink(nil), list...)
}

// Get returns the uplink called name (nil: none).
func (s *Set) Get(name string) Uplink {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.list {
		if u.Name() == name {
			return u
		}
	}
	return nil
}

func (s *Set) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.list)
}
