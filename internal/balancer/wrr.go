package balancer

import (
	"sync"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// WRR is Nginx-style smooth weighted round-robin, keyed by uplink name so
// membership changes do not skip or double-hit an index.
type WRR struct {
	mu            sync.Mutex
	currentWeight map[string]int
}

func NewWRR() *WRR {
	return &WRR{currentWeight: map[string]int{}}
}

func (w *WRR) Pick(up []uplink.Uplink, _ uplink.FlowKey) uplink.Uplink {
	live := Healthy(up)
	if len(live) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentWeight == nil {
		w.currentWeight = map[string]int{}
	}

	total := 0
	var best uplink.Uplink
	bestCW := 0
	seen := map[string]bool{}
	for _, u := range live {
		name := u.Name()
		seen[name] = true
		wt := weightOf(u)
		w.currentWeight[name] += wt
		total += wt
		if best == nil || w.currentWeight[name] > bestCW {
			best = u
			bestCW = w.currentWeight[name]
		}
	}
	if best == nil || total == 0 {
		return live[0]
	}
	w.currentWeight[best.Name()] -= total
	for name := range w.currentWeight {
		if !seen[name] {
			delete(w.currentWeight, name)
		}
	}
	return best
}
