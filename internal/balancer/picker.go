package balancer

import (
	"sync"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Picker wraps a Strategy so it can be swapped at runtime (admin live-apply).
type Picker struct {
	mu    sync.RWMutex
	strat Strategy
	name  string
}

func NewPicker(name string, strat Strategy) *Picker {
	return &Picker{strat: strat, name: name}
}

func (p *Picker) Pick(up []uplink.Uplink, f uplink.FlowKey) uplink.Uplink {
	p.mu.RLock()
	s := p.strat
	p.mu.RUnlock()
	if s == nil {
		return nil
	}
	return s.Pick(up, f)
}

func (p *Picker) Swap(name string, strat Strategy) {
	p.mu.Lock()
	p.strat = strat
	p.name = name
	p.mu.Unlock()
}

func (p *Picker) Name() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.name
}

// NewStrategy constructs a balancer strategy by name.
func NewStrategy(name string) Strategy {
	switch name {
	case "wrr":
		return NewWRR()
	case "leastconn":
		return NewLeastConn()
	case "lowest-rtt":
		return NewLowestRTT()
	case "failover":
		return NewFailover()
	case "bandwidth":
		return NewBandwidth()
	default:
		return NewSticky()
	}
}
